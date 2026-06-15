package ports

import (
	"context"
	"authservices/internal/domain"
)

type LoginResult struct {
	User        *domain.User      `json:"user"`
	MFAVerifyRequired bool        `json:"mfa_verify_required"`
	TokenPair   *domain.TokenPair `json:"tokens,omitempty"`
}

type AuthUseCase interface {
	Register(ctx context.Context, email, password string) (*domain.User, error)
	VerifyAccount(ctx context.Context, token string) error
	Login(ctx context.Context, email, password, ipAddress, userAgent string) (*LoginResult, error)
	VerifyMFA(ctx context.Context, userID, mfaCode, ipAddress, userAgent string) (*domain.TokenPair, error)
	RequestOTP(ctx context.Context, email string) error
	VerifyOTP(ctx context.Context, email, code, ipAddress, userAgent string) (*domain.User, *domain.TokenPair, error)
	RefreshToken(ctx context.Context, refreshToken string) (*domain.TokenPair, error)
	Logout(ctx context.Context, refreshToken string) error
	SetupMFA(ctx context.Context, userID string) (string, string, error) // Returns secret and QR code data URL
	EnableMFA(ctx context.Context, userID, code string) error
	DisableMFA(ctx context.Context, userID, code string) error
	GetAuditLogs(ctx context.Context, userID string) ([]domain.LoginLog, error)
	GetUserByID(ctx context.Context, userID string) (*domain.User, error)
}
