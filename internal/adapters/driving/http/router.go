package http

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "authservices/docs"
	"authservices/internal/ports"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	httpSwagger "github.com/swaggo/http-swagger/v2"
)

func NewRouter(
	cacheRepo ports.CacheRepository,
	handler *httpHandler,
	jwtAccessSecret string,
) *chi.Mux {
	r := chi.NewRouter()

	// 1. Basic Middlewares
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(60 * time.Second))

	// 2. CORS Setup (Essential for HttpOnly cookies)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"http://localhost:8080", "http://127.0.0.1:8080"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token", "X-Refresh-Token"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
		MaxAge:           300, // Maximum value not to overload browser CORS checks
	}))

	// 3. Define Rate Limiters
	globalLimiter := RateLimitMiddleware(cacheRepo, 60, time.Minute)      // 60 req/min
	authLimiter := RateLimitMiddleware(cacheRepo, 10, time.Minute)        // 10 req/min for auth actions

	// 4. API Endpoints
	r.Get("/swagger/*", httpSwagger.Handler(
		httpSwagger.URL("/swagger/doc.json"),
	))

	r.Route("/api", func(r chi.Router) {
		r.Use(globalLimiter)

		r.Route("/auth", func(r chi.Router) {
			// Public / High Limit routes
			r.With(authLimiter).Post("/register", handler.Register)
			r.Get("/verify", handler.VerifyAccount)
			r.With(authLimiter).Post("/login", handler.Login)
			
			// MFA pre-auth verify
			r.With(authLimiter).Post("/mfa/verify", handler.VerifyMFA)
			
			// OTP flows
			r.With(authLimiter).Post("/otp/request", handler.RequestOTP)
			r.With(authLimiter).Post("/otp/verify", handler.VerifyOTP)
			
			// Refresh & Logout (can be called publicly as they carry their own cookies/tokens)
			r.Post("/refresh", handler.RefreshToken)
			r.Post("/logout", handler.Logout)

			// Authenticated Routes
			r.Group(func(r chi.Router) {
				r.Use(JWTMiddleware([]byte(jwtAccessSecret)))

				r.Get("/profile", handler.GetProfile)
				r.Post("/mfa/setup", handler.SetupMFA)
				r.Post("/mfa/enable", handler.EnableMFA)
				r.Post("/mfa/disable", handler.DisableMFA)
				r.Get("/audit", handler.GetAuditLogs)
			})
		})
	})

	// 5. Serve Frontend Static Assets
	workDir, _ := os.Getwd()
	filesDir := filepath.Join(workDir, "web")
	FileServer(r, "/", http.Dir(filesDir))

	return r
}

// FileServer conveniently sets up a http.FileServer for a chi router.
func FileServer(r chi.Router, path string, root http.FileSystem) {
	if strings.ContainsAny(path, "{}*") {
		panic("FileServer does not permit any URL parameters.")
	}

	if path != "/" && path[len(path)-1] != '/' {
		r.Get(path, http.RedirectHandler(path+"/", http.StatusMovedPermanently).ServeHTTP)
		path += "/"
	}
	pathPrefix := path

	r.Get(pathPrefix+"*", func(w http.ResponseWriter, r *http.Request) {
		// If the file exists, serve it, otherwise serve index.html (SPA routing support)
		rctx := chi.RouteContext(r.Context())
		pathParams := rctx.URLParam("*")
		
		filePath := filepath.Join(string(root.(http.Dir)), pathParams)
		_, err := os.Stat(filePath)
		if os.IsNotExist(err) {
			// Serve SPA index.html
			http.ServeFile(w, r, filepath.Join(string(root.(http.Dir)), "index.html"))
			return
		}

		fs := http.StripPrefix(pathPrefix, http.FileServer(root))
		fs.ServeHTTP(w, r)
	})
}
