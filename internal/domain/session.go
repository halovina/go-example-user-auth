package domain

import (
	"github.com/golang-jwt/jwt/v5"
)

type JWTAccessClaims struct {
	UserID     string `json:"user_id"`
	Email      string `json:"email"`
	MFAVerified bool   `json:"mfa_verified"`
	jwt.RegisteredClaims
}

type JWTRefreshClaims struct {
	UserID string `json:"user_id"`
	jwt.RegisteredClaims
}

type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}
