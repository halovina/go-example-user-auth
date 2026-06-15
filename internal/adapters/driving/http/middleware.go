package http

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"authservices/internal/domain"
	"authservices/internal/ports"

	"github.com/golang-jwt/jwt/v5"
)

type contextKey string

const (
	UserIDKey contextKey = "user_id"
	EmailKey  contextKey = "email"
)

func GetUserIDFromContext(ctx context.Context) (string, bool) {
	val, ok := ctx.Value(UserIDKey).(string)
	return val, ok
}

func GetEmailFromContext(ctx context.Context) (string, bool) {
	val, ok := ctx.Value(EmailKey).(string)
	return val, ok
}

func JWTMiddleware(jwtAccessSecret []byte) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var tokenStr string

			// 1. Try reading from cookie first
			cookie, err := r.Cookie("access_token")
			if err == nil {
				tokenStr = cookie.Value
			}

			// 2. Fallback to Authorization header
			if tokenStr == "" {
				authHeader := r.Header.Get("Authorization")
				if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
					tokenStr = strings.TrimPrefix(authHeader, "Bearer ")
				}
			}

			if tokenStr == "" {
				http.Error(w, `{"error": "unauthorized, missing token"}`, http.StatusUnauthorized)
				return
			}

			// Parse claims
			token, err := jwt.ParseWithClaims(tokenStr, &domain.JWTAccessClaims{}, func(t *jwt.Token) (interface{}, error) {
				if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
					return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
				}
				return jwtAccessSecret, nil
			})

			if err != nil || !token.Valid {
				http.Error(w, `{"error": "unauthorized, invalid or expired token"}`, http.StatusUnauthorized)
				return
			}

			claims, ok := token.Claims.(*domain.JWTAccessClaims)
			if !ok {
				http.Error(w, `{"error": "unauthorized, invalid claims"}`, http.StatusUnauthorized)
				return
			}

			// Attach to context
			ctx := context.WithValue(r.Context(), UserIDKey, claims.UserID)
			ctx = context.WithValue(ctx, EmailKey, claims.Email)

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClientIP extracts the client's public IP address.
func ClientIP(r *http.Request) string {
	// Check header options
	if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
		parts := strings.Split(ip, ",")
		return strings.TrimSpace(parts[0])
	}
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	
	// Fallback to RemoteAddr
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func RateLimitMiddleware(cacheRepo ports.CacheRepository, limit int, window time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := ClientIP(r)
			key := fmt.Sprintf("ip:%s", ip)

			allowed, err := cacheRepo.AcquireToken(r.Context(), key, limit, window)
			if err != nil {
				// Log cache error, but fallback to allowing requests to not break availability
				fmt.Printf("Rate limit cache error: %v\n", err)
				next.ServeHTTP(w, r)
				return
			}

			if !allowed {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				w.Write([]byte(`{"error": "too many requests, please try again later"}`))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
