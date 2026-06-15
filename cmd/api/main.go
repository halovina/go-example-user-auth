package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"authservices/internal/adapters/driven/broker"
	"authservices/internal/adapters/driven/cache"
	dbRepo "authservices/internal/adapters/driven/db"
	"authservices/internal/adapters/driven/notification"
	httpAdapter "authservices/internal/adapters/driving/http"
	"authservices/internal/config"
	"authservices/internal/domain"
	"authservices/internal/ports"
	"authservices/internal/usecases"

	"github.com/redis/go-redis/v9"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// @title Secure Auth Service API
// @version 1.0
// @description API Server for Secure Auth Service (JWT, MFA, OTP, Rate Limiting, Audit Logs).
// @termsOfService http://swagger.io/terms/

// @contact.name API Support
// @contact.url http://www.swagger.io/support
// @contact.email support@swagger.io

// @license.name Apache 2.0
// @license.url http://www.apache.org/licenses/LICENSE-2.0.html

// @host localhost:8080
// @BasePath /

// @securityDefinitions.apikey ApiKeyAuth
// @in header
// @name Authorization
// @description Type "Bearer <your_jwt_token>" to authenticate.

func main() {
	log.Println("Starting Secure Auth Service...")

	// 1. Load configuration
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 2. Connect to Database (Postgres) with Retry
	var db *gorm.DB
	dsn := fmt.Sprintf("host=%s user=%s password=%s dbname=%s port=%s sslmode=%s TimeZone=Asia/Jakarta",
		cfg.DBHost, cfg.DBUser, cfg.DBPassword, cfg.DBName, cfg.DBPort, cfg.DBSSLMode)
	
	for i := 1; i <= 10; i++ {
		log.Printf("Connecting to Postgres (attempt %d/10)...", i)
		db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{})
		if err == nil {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	log.Println("Successfully connected to PostgreSQL database.")

	// Perform AutoMigrate
	log.Println("Running database migrations...")
	err = db.AutoMigrate(&domain.User{}, &domain.LoginLog{})
	if err != nil {
		log.Fatalf("Database migration failed: %v", err)
	}
	log.Println("Database migrations complete.")

	// 3. Connect to Cache (Redis)
	log.Println("Connecting to Redis...")
	rdb := redis.NewClient(&redis.Options{
		Addr:     fmt.Sprintf("%s:%s", cfg.RedisHost, cfg.RedisPort),
		Password: cfg.RedisPassword,
		DB:       0,
	})
	
	err = rdb.Ping(ctx).Err()
	if err != nil {
		log.Fatalf("Failed to connect to Redis: %v", err)
	}
	log.Println("Successfully connected to Redis cache.")

	// 4. Connect to RabbitMQ with Retry
	var eventBroker ports.EventBroker
	for i := 1; i <= 10; i++ {
		log.Printf("Connecting to RabbitMQ (attempt %d/10)...", i)
		eventBroker, err = broker.NewRabbitMQBroker(cfg.RabbitMQUrl)
		if err == nil {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		log.Fatalf("Failed to connect to RabbitMQ broker: %v", err)
	}
	log.Println("Successfully connected to RabbitMQ.")

	// 5. Initialize Driven Adapters (Repositories, Mailer, SMS)
	userRepo := dbRepo.NewPgUserRepository(db)
	cacheRepo := cache.NewRedisRepository(rdb)
	
	mailerPort := notification.ParsePort(cfg.SMTPPort)
	mailer := notification.NewSMTPMailer(cfg.SMTPHost, mailerPort, cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPFrom)
	smsSender := notification.NewMockSMSSender()

	// 6. Initialize Inbound Use Case
	authUseCase := usecases.NewAuthUseCase(
		userRepo,
		cacheRepo,
		eventBroker,
		mailer,
		smsSender,
		cfg.JWTAccessSecret,
		cfg.JWTRefreshSecret,
		cfg.JWTAccessExpiry,
		cfg.JWTRefreshExpiry,
	)

	// 7. Subscribe to RabbitMQ Event Consumer (Asynchronous Worker)
	log.Println("Starting background worker for new device login email alerts...")
	err = eventBroker.SubscribeNewDeviceAlert(context.Background(), func(email, ip, ua string) error {
		log.Printf("[Worker] Sending warning email to user %s (New Device IP: %s, User-Agent: %s)\n", email, ip, ua)
		// Send device warning alert email
		return mailer.SendNewDeviceAlert(context.Background(), email, ip, ua)
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to RabbitMQ consumer queue: %v", err)
	}

	// 8. Initialize HTTP Handler & Router
	handler := httpAdapter.NewHTTPHandler(authUseCase, cfg.JWTAccessSecret)
	router := httpAdapter.NewRouter(cacheRepo, handler, cfg.JWTAccessSecret)

	// 9. Start HTTP Server
	serverAddr := fmt.Sprintf(":%s", cfg.Port)
	server := &http.Server{
		Addr:    serverAddr,
		Handler: router,
	}

	go func() {
		log.Printf("HTTP Server is running on port %s", cfg.Port)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server failed to listen: %v", err)
		}
	}()

	// 10. Graceful Shutdown Implementation
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down server gracefully...")
	
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP Server forced to shutdown: %v\n", err)
	}

	log.Println("Closing broker connection...")
	if err := eventBroker.Close(); err != nil {
		log.Printf("Failed to close broker: %v\n", err)
	}

	log.Println("Closing Cache connection...")
	if err := rdb.Close(); err != nil {
		log.Printf("Failed to close Redis: %v\n", err)
	}

	log.Println("Server exited cleanly.")
}
