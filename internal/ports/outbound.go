package ports

import (
	"context"
	"time"
	"authservices/internal/domain"
)

type UserRepository interface {
	Create(ctx context.Context, user *domain.User) error
	Update(ctx context.Context, user *domain.User) error
	GetByID(ctx context.Context, id string) (*domain.User, error)
	GetByEmail(ctx context.Context, email string) (*domain.User, error)
	GetByVerificationToken(ctx context.Context, token string) (*domain.User, error)
	CreateLoginLog(ctx context.Context, log *domain.LoginLog) error
	GetLoginLogsByUserID(ctx context.Context, userID string, limit int) ([]domain.LoginLog, error)
	GetLastLoginLog(ctx context.Context, userID string) (*domain.LoginLog, error)
}

type CacheRepository interface {
	SetOTP(ctx context.Context, key, val string, ttl time.Duration) error
	GetOTP(ctx context.Context, key string) (string, error)
	DeleteOTP(ctx context.Context, key string) error

	BlacklistToken(ctx context.Context, tokenID string, ttl time.Duration) error
	IsTokenBlacklisted(ctx context.Context, tokenID string) (bool, error)

	IncrementFailedAttempts(ctx context.Context, key string, ttl time.Duration) (int, error)
	ResetFailedAttempts(ctx context.Context, key string) error
	
	// Rate limiting via generic window / Token bucket
	AcquireToken(ctx context.Context, key string, limit int, window time.Duration) (bool, error)
}

type EventBroker interface {
	PublishNewDeviceAlert(ctx context.Context, email, ipAddress, userAgent string) error
	SubscribeNewDeviceAlert(ctx context.Context, handler func(email, ip, ua string) error) error
	Close() error
}

type Mailer interface {
	SendVerificationEmail(ctx context.Context, email, token string) error
	SendNewDeviceAlert(ctx context.Context, email, ipAddress, userAgent string) error
	SendOTPEmail(ctx context.Context, email, code string) error
}

type SMSSender interface {
	SendSMSOTP(ctx context.Context, phone, code string) error
}
