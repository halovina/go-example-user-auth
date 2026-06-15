package usecases

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"time"
	"unicode"

	"authservices/internal/domain"
	"authservices/internal/ports"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

type authUseCase struct {
	userRepo         ports.UserRepository
	cacheRepo        ports.CacheRepository
	broker           ports.EventBroker
	mailer           ports.Mailer
	smsSender        ports.SMSSender
	jwtAccessSecret  []byte
	jwtRefreshSecret []byte
	accessExpiry     time.Duration
	refreshExpiry    time.Duration
}

func NewAuthUseCase(
	userRepo ports.UserRepository,
	cacheRepo ports.CacheRepository,
	broker ports.EventBroker,
	mailer ports.Mailer,
	smsSender ports.SMSSender,
	jwtAccessSecretStr string,
	jwtRefreshSecretStr string,
	accessExpiry time.Duration,
	refreshExpiry time.Duration,
) ports.AuthUseCase {
	return &authUseCase{
		userRepo:         userRepo,
		cacheRepo:        cacheRepo,
		broker:           broker,
		mailer:           mailer,
		smsSender:        smsSender,
		jwtAccessSecret:  []byte(jwtAccessSecretStr),
		jwtRefreshSecret: []byte(jwtRefreshSecretStr),
		accessExpiry:     accessExpiry,
		refreshExpiry:    refreshExpiry,
	}
}

// Password Validation Rule
func validatePassword(password string) error {
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters long")
	}
	var hasUpper, hasLower, hasNumber, hasSymbol bool
	for _, char := range password {
		switch {
		case char >= 'A' && char <= 'Z':
			hasUpper = true
		case char >= 'a' && char <= 'z':
			hasLower = true
		case char >= '0' && char <= '9':
			hasNumber = true
		case unicode.IsPunct(char) || unicode.IsSymbol(char) || char == '@' || char == '#' || char == '$' || char == '%' || char == '^' || char == '&' || char == '*' || char == '-' || char == '_' || char == '+':
			hasSymbol = true
		}
	}
	if !hasUpper {
		return errors.New("password must contain at least one uppercase letter")
	}
	if !hasLower {
		return errors.New("password must contain at least one lowercase letter")
	}
	if !hasNumber {
		return errors.New("password must contain at least one number")
	}
	if !hasSymbol {
		return errors.New("password must contain at least one special character/symbol")
	}
	return nil
}

func (a *authUseCase) Register(ctx context.Context, email, password string) (*domain.User, error) {
	if err := validatePassword(password); err != nil {
		return nil, err
	}

	// Check if user exists
	existing, _ := a.userRepo.GetByEmail(ctx, email)
	if existing != nil {
		return nil, errors.New("email is already registered")
	}

	// Hash password
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	// Generate verification token
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("failed to generate verification token: %w", err)
	}
	verifToken := base64.URLEncoding.EncodeToString(tokenBytes)
	expiry := time.Now().Add(24 * time.Hour)

	user := &domain.User{
		Email:                 email,
		PasswordHash:          string(hashed),
		Status:                domain.UserStatusPending,
		VerificationToken:     verifToken,
		VerificationExpiresAt: &expiry,
	}

	if err := a.userRepo.Create(ctx, user); err != nil {
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	// Send verification email
	if err := a.mailer.SendVerificationEmail(ctx, email, verifToken); err != nil {
		// Log error, but don't fail registration
		fmt.Printf("Error sending verification email to %s: %v\n", email, err)
	}

	return user, nil
}

func (a *authUseCase) VerifyAccount(ctx context.Context, token string) error {
	user, err := a.userRepo.GetByVerificationToken(ctx, token)
	if err != nil {
		return errors.New("invalid verification token")
	}

	if user.VerificationExpiresAt != nil && time.Now().After(*user.VerificationExpiresAt) {
		return errors.New("verification token has expired")
	}

	user.Status = domain.UserStatusActive
	user.VerificationToken = ""
	user.VerificationExpiresAt = nil

	if err := a.userRepo.Update(ctx, user); err != nil {
		return fmt.Errorf("failed to update user status: %w", err)
	}

	return nil
}

func (a *authUseCase) Login(ctx context.Context, email, password, ipAddress, userAgent string) (*ports.LoginResult, error) {
	// First rate limiter lookup (Account/IP level lockout check is handled here)
	user, err := a.userRepo.GetByEmail(ctx, email)
	if err != nil {
		// Generic error to avoid user enumeration
		return nil, errors.New("invalid email or password")
	}

	// Check if account is currently locked out
	if user.IsLocked() {
		return nil, fmt.Errorf("account is locked until %v due to excessive failed attempts", user.LockedUntil.Format(time.RFC1123))
	}

	// Verify Password
	err = bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password))
	if err != nil {
		// Handle failed attempt tracking
		user.FailedLoginAttempts++
		if user.FailedLoginAttempts >= 5 {
			user.Status = domain.UserStatusLocked
			lockedTime := time.Now().Add(15 * time.Minute)
			user.LockedUntil = &lockedTime
		}
		_ = a.userRepo.Update(ctx, user)

		// Audit Log
		_ = a.userRepo.CreateLoginLog(ctx, &domain.LoginLog{
			UserID:        user.ID,
			IPAddress:     ipAddress,
			UserAgent:     userAgent,
			Status:        "FAILED",
			FailureReason: "Invalid credentials",
			CreatedAt:     time.Now(),
		})

		return nil, errors.New("invalid email or password")
	}

	// Validate status
	if user.Status == domain.UserStatusPending {
		return nil, errors.New("please verify your email address before logging in")
	}

	// Password is correct, reset failed login attempts
	user.FailedLoginAttempts = 0
	user.LockedUntil = nil
	user.Status = domain.UserStatusActive
	_ = a.userRepo.Update(ctx, user)

	// If MFA is enabled, require MFA verification
	if user.MFAEnabled {
		// Issue a short-lived pre-auth token (e.g. 5 minutes) containing user ID
		preAuthToken, err := a.generatePreAuthToken(user.ID)
		if err != nil {
			return nil, fmt.Errorf("failed to generate MFA pre-auth token: %w", err)
		}

		return &ports.LoginResult{
			User:              user,
			MFAVerifyRequired: true,
			TokenPair: &domain.TokenPair{
				AccessToken: preAuthToken, // Used to make the next /mfa/verify request
			},
		}, nil
	}

	// Successful login flow without MFA
	tokenPair, err := a.generateTokenPair(user.ID, user.Email, false)
	if err != nil {
		return nil, fmt.Errorf("failed to generate token pair: %w", err)
	}

	// Audit log & New Device detection
	a.logLoginAndCheckDevice(ctx, user, ipAddress, userAgent)

	return &ports.LoginResult{
		User:              user,
		MFAVerifyRequired: false,
		TokenPair:         tokenPair,
	}, nil
}

func (a *authUseCase) VerifyMFA(ctx context.Context, userID, mfaCode, ipAddress, userAgent string) (*domain.TokenPair, error) {
	user, err := a.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, errors.New("user not found")
	}

	if !user.MFAEnabled || user.MFASecret == "" {
		return nil, errors.New("MFA is not enabled for this user")
	}

	// Validate code
	valid := totp.Validate(mfaCode, user.MFASecret)
	if !valid {
		// Log failed MFA audit log
		_ = a.userRepo.CreateLoginLog(ctx, &domain.LoginLog{
			UserID:        user.ID,
			IPAddress:     ipAddress,
			UserAgent:     userAgent,
			Status:        "FAILED",
			FailureReason: "Invalid MFA code",
			CreatedAt:     time.Now(),
		})
		return nil, errors.New("invalid MFA verification code")
	}

	// Success
	tokenPair, err := a.generateTokenPair(user.ID, user.Email, true)
	if err != nil {
		return nil, fmt.Errorf("failed to generate token pair: %w", err)
	}

	// Audit Log & New Device Alert
	a.logLoginAndCheckDevice(ctx, user, ipAddress, userAgent)

	return tokenPair, nil
}

func (a *authUseCase) RequestOTP(ctx context.Context, email string) error {
	_, err := a.userRepo.GetByEmail(ctx, email)
	if err != nil {
		return errors.New("user not found")
	}

	// Generate OTP
	otp, err := generateNumericOTP(6)
	if err != nil {
		return fmt.Errorf("failed to generate OTP: %w", err)
	}

	// Store in cache (Redis) with TTL of 5 minutes
	err = a.cacheRepo.SetOTP(ctx, fmt.Sprintf("otp:%s", email), otp, 5*time.Minute)
	if err != nil {
		return fmt.Errorf("failed to cache OTP: %w", err)
	}

	// Dispatch OTP asynchronously via Email
	if err := a.mailer.SendOTPEmail(ctx, email, otp); err != nil {
		fmt.Printf("Error sending OTP email to %s: %v\n", email, err)
	}

	// Dispatch OTP via SMS Mock
	_ = a.smsSender.SendSMSOTP(ctx, "+1234567890", otp)

	return nil
}

func (a *authUseCase) VerifyOTP(ctx context.Context, email, code, ipAddress, userAgent string) (*domain.User, *domain.TokenPair, error) {
	cachedCode, err := a.cacheRepo.GetOTP(ctx, fmt.Sprintf("otp:%s", email))
	if err != nil || cachedCode != code {
		return nil, nil, errors.New("invalid or expired OTP code")
	}

	// Validated, delete key
	_ = a.cacheRepo.DeleteOTP(ctx, fmt.Sprintf("otp:%s", email))

	user, err := a.userRepo.GetByEmail(ctx, email)
	if err != nil {
		return nil, nil, errors.New("user not found")
	}

	// Success
	tokenPair, err := a.generateTokenPair(user.ID, user.Email, false)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate token pair: %w", err)
	}

	// Log Login
	a.logLoginAndCheckDevice(ctx, user, ipAddress, userAgent)

	return user, tokenPair, nil
}

func (a *authUseCase) RefreshToken(ctx context.Context, refreshToken string) (*domain.TokenPair, error) {
	// Parse Token
	token, err := jwt.ParseWithClaims(refreshToken, &domain.JWTRefreshClaims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return a.jwtRefreshSecret, nil
	})

	if err != nil || !token.Valid {
		return nil, errors.New("invalid refresh token")
	}

	claims, ok := token.Claims.(*domain.JWTRefreshClaims)
	if !ok {
		return nil, errors.New("invalid claims type")
	}

	// Check blacklist in Cache
	blacklisted, err := a.cacheRepo.IsTokenBlacklisted(ctx, claims.ID)
	if err != nil || blacklisted {
		return nil, errors.New("refresh token is blacklisted / logged out")
	}

	// Fetch user details
	user, err := a.userRepo.GetByID(ctx, claims.UserID)
	if err != nil {
		return nil, errors.New("user not found")
	}

	// Re-verify status
	if user.Status != domain.UserStatusActive {
		return nil, errors.New("user status is locked or pending")
	}

	// Generate new token pair
	tokenPair, err := a.generateTokenPair(user.ID, user.Email, user.MFAEnabled)
	if err != nil {
		return nil, err
	}

	// Blacklist the old refresh token to prevent reuse (token rotation)
	remainingTTL := time.Until(claims.ExpiresAt.Time)
	if remainingTTL > 0 {
		_ = a.cacheRepo.BlacklistToken(ctx, claims.ID, remainingTTL)
	}

	return tokenPair, nil
}

func (a *authUseCase) Logout(ctx context.Context, refreshToken string) error {
	token, err := jwt.ParseWithClaims(refreshToken, &domain.JWTRefreshClaims{}, func(t *jwt.Token) (interface{}, error) {
		return a.jwtRefreshSecret, nil
	})
	if err != nil || !token.Valid {
		return errors.New("invalid refresh token")
	}

	claims, ok := token.Claims.(*domain.JWTRefreshClaims)
	if !ok {
		return errors.New("invalid claims")
	}

	// Add old JTI to blacklist
	remainingTTL := time.Until(claims.ExpiresAt.Time)
	if remainingTTL > 0 {
		_ = a.cacheRepo.BlacklistToken(ctx, claims.ID, remainingTTL)
	}

	return nil
}

func (a *authUseCase) SetupMFA(ctx context.Context, userID string) (string, string, error) {
	user, err := a.userRepo.GetByID(ctx, userID)
	if err != nil {
		return "", "", errors.New("user not found")
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "SecureAuthService",
		AccountName: user.Email,
	})
	if err != nil {
		return "", "", fmt.Errorf("failed to generate TOTP key: %w", err)
	}

	user.MFASecret = key.Secret()
	user.MFAEnabled = false // Keep it false until they verify the code successfully
	if err := a.userRepo.Update(ctx, user); err != nil {
		return "", "", fmt.Errorf("failed to save MFA secret: %w", err)
	}

	return key.Secret(), key.URL(), nil
}

func (a *authUseCase) EnableMFA(ctx context.Context, userID, code string) error {
	user, err := a.userRepo.GetByID(ctx, userID)
	if err != nil {
		return errors.New("user not found")
	}

	// If we've already stored the secret but it is not enabled yet
	if user.MFASecret == "" {
		return errors.New("MFA secret must be set up first")
	}

	// Validate TOTP
	valid := totp.Validate(code, user.MFASecret)
	if !valid {
		return errors.New("invalid verification code")
	}

	user.MFAEnabled = true
	if err := a.userRepo.Update(ctx, user); err != nil {
		return fmt.Errorf("failed to enable MFA: %w", err)
	}

	return nil
}

func (a *authUseCase) DisableMFA(ctx context.Context, userID, code string) error {
	user, err := a.userRepo.GetByID(ctx, userID)
	if err != nil {
		return errors.New("user not found")
	}

	if !user.MFAEnabled {
		return errors.New("MFA is not enabled")
	}

	// Validate code
	valid := totp.Validate(code, user.MFASecret)
	if !valid {
		return errors.New("invalid verification code")
	}

	user.MFAEnabled = false
	user.MFASecret = "" // Clear secret

	if err := a.userRepo.Update(ctx, user); err != nil {
		return fmt.Errorf("failed to disable MFA: %w", err)
	}

	return nil
}

func (a *authUseCase) GetAuditLogs(ctx context.Context, userID string) ([]domain.LoginLog, error) {
	return a.userRepo.GetLoginLogsByUserID(ctx, userID, 50)
}

func (a *authUseCase) GetUserByID(ctx context.Context, userID string) (*domain.User, error) {
	return a.userRepo.GetByID(ctx, userID)
}

// ----------------------------------------------------
// Private Helpers
// ----------------------------------------------------

func (a *authUseCase) generatePreAuthToken(userID string) (string, error) {
	claims := jwt.MapClaims{
		"user_id":  userID,
		"pre_auth": true,
		"exp":      time.Now().Add(5 * time.Minute).Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(a.jwtAccessSecret)
}

func (a *authUseCase) generateTokenPair(userID, email string, mfaVerified bool) (*domain.TokenPair, error) {
	// Generate unique JTI for Refresh Token
	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return nil, err
	}
	jti := base64.URLEncoding.EncodeToString(jtiBytes)

	// Access Token
	accessClaims := &domain.JWTAccessClaims{
		UserID:      userID,
		Email:       email,
		MFAVerified: mfaVerified,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(a.accessExpiry)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	accessToken := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims)
	accessStr, err := accessToken.SignedString(a.jwtAccessSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to sign access token: %w", err)
	}

	// Refresh Token
	refreshClaims := &domain.JWTRefreshClaims{
		UserID: userID,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(a.refreshExpiry)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	refreshToken := jwt.NewWithClaims(jwt.SigningMethodHS256, refreshClaims)
	refreshStr, err := refreshToken.SignedString(a.jwtRefreshSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to sign refresh token: %w", err)
	}

	return &domain.TokenPair{
		AccessToken:  accessStr,
		RefreshToken: refreshStr,
	}, nil
}

func (a *authUseCase) logLoginAndCheckDevice(ctx context.Context, user *domain.User, ipAddress, userAgent string) {
	// Grab last login log
	lastLog, _ := a.userRepo.GetLastLoginLog(ctx, user.ID)

	// Log audit trail
	_ = a.userRepo.CreateLoginLog(ctx, &domain.LoginLog{
		UserID:    user.ID,
		IPAddress: ipAddress,
		UserAgent: userAgent,
		Status:    "SUCCESS",
		CreatedAt: time.Now(),
	})

	// Device checking
	if lastLog != nil {
		// Alert if IP or User-Agent changes
		if lastLog.IPAddress != ipAddress || lastLog.UserAgent != userAgent {
			// Trigger AMQP event for new device warning alert
			err := a.broker.PublishNewDeviceAlert(ctx, user.Email, ipAddress, userAgent)
			if err != nil {
				fmt.Printf("Failed to publish new device alert event to broker: %v\n", err)
			}
		}
	}
}

func generateNumericOTP(length int) (string, error) {
	otp := ""
	for i := 0; i < length; i++ {
		num, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", err
		}
		otp += fmt.Sprintf("%d", num.Int64())
	}
	return otp, nil
}
