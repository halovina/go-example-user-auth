package usecases

import (
	"context"
	"errors"
	"testing"
	"time"

	"authservices/internal/domain"

	"golang.org/x/crypto/bcrypt"
)

// ============================================================================
// MOCK IMPLEMENTATIONS FOR PORTS
// ============================================================================

type mockUserRepository struct {
	users        map[string]*domain.User // email -> User
	usersByID    map[string]*domain.User // id -> User
	usersByToken map[string]*domain.User // token -> User
	loginLogs    []*domain.LoginLog
	createErr    error
	updateErr    error
	getErr       error
}

func (m *mockUserRepository) Create(ctx context.Context, user *domain.User) error {
	if m.createErr != nil {
		return m.createErr
	}
	user.ID = "test-user-id"
	m.users[user.Email] = user
	m.usersByID[user.ID] = user
	if user.VerificationToken != "" {
		m.usersByToken[user.VerificationToken] = user
	}
	return nil
}

func (m *mockUserRepository) Update(ctx context.Context, user *domain.User) error {
	if m.updateErr != nil {
		return m.updateErr
	}
	m.users[user.Email] = user
	m.usersByID[user.ID] = user
	if user.VerificationToken != "" {
		m.usersByToken[user.VerificationToken] = user
	}
	return nil
}

func (m *mockUserRepository) GetByID(ctx context.Context, id string) (*domain.User, error) {
	if m.getErr != nil {
		return nil, m.getErr
	}
	user, exists := m.usersByID[id]
	if !exists {
		return nil, errors.New("user not found")
	}
	return user, nil
}

func (m *mockUserRepository) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	if m.getErr != nil {
		return nil, m.getErr
	}
	user, exists := m.users[email]
	if !exists {
		return nil, errors.New("user not found")
	}
	return user, nil
}

func (m *mockUserRepository) GetByVerificationToken(ctx context.Context, token string) (*domain.User, error) {
	if m.getErr != nil {
		return nil, m.getErr
	}
	user, exists := m.usersByToken[token]
	if !exists {
		return nil, errors.New("token not found")
	}
	return user, nil
}

func (m *mockUserRepository) CreateLoginLog(ctx context.Context, log *domain.LoginLog) error {
	m.loginLogs = append(m.loginLogs, log)
	return nil
}

func (m *mockUserRepository) GetLoginLogsByUserID(ctx context.Context, userID string, limit int) ([]domain.LoginLog, error) {
	var logs []domain.LoginLog
	for _, log := range m.loginLogs {
		if log.UserID == userID {
			logs = append(logs, *log)
		}
	}
	return logs, nil
}

func (m *mockUserRepository) GetLastLoginLog(ctx context.Context, userID string) (*domain.LoginLog, error) {
	var lastLog *domain.LoginLog
	for i := len(m.loginLogs) - 1; i >= 0; i-- {
		if m.loginLogs[i].UserID == userID {
			lastLog = m.loginLogs[i]
			break
		}
	}
	if lastLog == nil {
		return nil, errors.New("no logs found")
	}
	return lastLog, nil
}

type mockCacheRepository struct {
	otps              map[string]string
	blacklistedTokens map[string]bool
	failedAttempts    map[string]int
}

func (m *mockCacheRepository) SetOTP(ctx context.Context, key, val string, ttl time.Duration) error {
	m.otps[key] = val
	return nil
}

func (m *mockCacheRepository) GetOTP(ctx context.Context, key string) (string, error) {
	val, exists := m.otps[key]
	if !exists {
		return "", errors.New("otp not found")
	}
	return val, nil
}

func (m *mockCacheRepository) DeleteOTP(ctx context.Context, key string) error {
	delete(m.otps, key)
	return nil
}

func (m *mockCacheRepository) BlacklistToken(ctx context.Context, tokenID string, ttl time.Duration) error {
	m.blacklistedTokens[tokenID] = true
	return nil
}

func (m *mockCacheRepository) IsTokenBlacklisted(ctx context.Context, tokenID string) (bool, error) {
	return m.blacklistedTokens[tokenID], nil
}

func (m *mockCacheRepository) IncrementFailedAttempts(ctx context.Context, key string, ttl time.Duration) (int, error) {
	m.failedAttempts[key]++
	return m.failedAttempts[key], nil
}

func (m *mockCacheRepository) ResetFailedAttempts(ctx context.Context, key string) error {
	m.failedAttempts[key] = 0
	return nil
}

func (m *mockCacheRepository) AcquireToken(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	return true, nil
}

type mockEventBroker struct {
	publishedAlerts []struct {
		email, ip, ua string
	}
}

func (m *mockEventBroker) PublishNewDeviceAlert(ctx context.Context, email, ipAddress, userAgent string) error {
	m.publishedAlerts = append(m.publishedAlerts, struct{ email, ip, ua string }{email, ipAddress, userAgent})
	return nil
}

func (m *mockEventBroker) SubscribeNewDeviceAlert(ctx context.Context, handler func(email, ip, ua string) error) error {
	return nil
}

func (m *mockEventBroker) Close() error {
	return nil
}

type mockMailer struct {
	sentVerifications []struct {
		email, token string
	}
	sentDeviceAlerts []struct {
		email, ip, ua string
	}
	sentOTPs []struct {
		email, code string
	}
}

func (m *mockMailer) SendVerificationEmail(ctx context.Context, email, token string) error {
	m.sentVerifications = append(m.sentVerifications, struct{ email, token string }{email, token})
	return nil
}

func (m *mockMailer) SendNewDeviceAlert(ctx context.Context, email, ipAddress, userAgent string) error {
	m.sentDeviceAlerts = append(m.sentDeviceAlerts, struct{ email, ip, ua string }{email, ipAddress, userAgent})
	return nil
}

func (m *mockMailer) SendOTPEmail(ctx context.Context, email, code string) error {
	m.sentOTPs = append(m.sentOTPs, struct{ email, code string }{email, code})
	return nil
}

type mockSMSSender struct {
	sentSMSs []struct {
		phone, code string
	}
}

func (m *mockSMSSender) SendSMSOTP(ctx context.Context, phone, code string) error {
	m.sentSMSs = append(m.sentSMSs, struct{ phone, code string }{phone, code})
	return nil
}

// Helper function to initialize authUseCase with mock configurations
func newTestAuthUseCase() (*authUseCase, *mockUserRepository, *mockCacheRepository, *mockEventBroker, *mockMailer, *mockSMSSender) {
	userRepo := &mockUserRepository{
		users:        make(map[string]*domain.User),
		usersByID:    make(map[string]*domain.User),
		usersByToken: make(map[string]*domain.User),
	}
	cacheRepo := &mockCacheRepository{
		otps:              make(map[string]string),
		blacklistedTokens: make(map[string]bool),
		failedAttempts:    make(map[string]int),
	}
	broker := &mockEventBroker{}
	mailer := &mockMailer{}
	smsSender := &mockSMSSender{}

	uc := NewAuthUseCase(
		userRepo,
		cacheRepo,
		broker,
		mailer,
		smsSender,
		"test_access_secret_key_123456789012345!",
		"test_refresh_secret_key_123456789012345!",
		15*time.Minute,
		24*time.Hour,
	).(*authUseCase)

	return uc, userRepo, cacheRepo, broker, mailer, smsSender
}

// ============================================================================
// UNIT TESTS
// ============================================================================

func TestValidatePassword(t *testing.T) {
	tests := []struct {
		name     string
		password string
		wantErr  bool
	}{
		{
			name:     "Valid Password",
			password: "SecureP@ssword1",
			wantErr:  false,
		},
		{
			name:     "Too Short",
			password: "P@ss1",
			wantErr:  true,
		},
		{
			name:     "No Uppercase",
			password: "securep@ssword1",
			wantErr:  true,
		},
		{
			name:     "No Lowercase",
			password: "SECUREP@SSWORD1",
			wantErr:  true,
		},
		{
			name:     "No Number",
			password: "SecureP@ssword",
			wantErr:  true,
		},
		{
			name:     "No Symbol",
			password: "SecurePassword1",
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validatePassword(tt.password)
			if (err != nil) != tt.wantErr {
				t.Errorf("validatePassword() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestRegister_Success(t *testing.T) {
	uc, userRepo, _, _, mailer, _ := newTestAuthUseCase()
	ctx := context.Background()

	email := "newuser@example.com"
	pass := "SecureP@ssword1"

	user, err := uc.Register(ctx, email, pass)
	if err != nil {
		t.Fatalf("registration failed: %v", err)
	}

	if user.Email != email {
		t.Errorf("expected email %s, got %s", email, user.Email)
	}
	if user.Status != domain.UserStatusPending {
		t.Errorf("expected status %s, got %s", domain.UserStatusPending, user.Status)
	}
	if user.VerificationToken == "" {
		t.Error("expected verification token to be generated")
	}

	// Verify database state
	dbUser, err := userRepo.GetByEmail(ctx, email)
	if err != nil {
		t.Fatalf("failed to fetch user from DB mock: %v", err)
	}
	if dbUser.Email != email {
		t.Errorf("expected DB email %s, got %s", email, dbUser.Email)
	}

	// Check if verification email was dispatched
	if len(mailer.sentVerifications) != 1 {
		t.Errorf("expected 1 verification email, got %d", len(mailer.sentVerifications))
	} else if mailer.sentVerifications[0].email != email {
		t.Errorf("expected email to be sent to %s, got %s", email, mailer.sentVerifications[0].email)
	}
}

func TestRegister_DuplicateEmail(t *testing.T) {
	uc, userRepo, _, _, _, _ := newTestAuthUseCase()
	ctx := context.Background()

	email := "duplicate@example.com"
	pass := "SecureP@ssword1"

	// Pre-create the user
	existingUser := &domain.User{
		Email:        email,
		PasswordHash: "somehash",
		Status:       domain.UserStatusActive,
	}
	userRepo.users[email] = existingUser

	_, err := uc.Register(ctx, email, pass)
	if err == nil {
		t.Fatal("expected error registering duplicate email, got nil")
	}
	if err.Error() != "email is already registered" {
		t.Errorf("expected 'email is already registered' error, got: %v", err)
	}
}

func TestVerifyAccount_Success(t *testing.T) {
	uc, userRepo, _, _, _, _ := newTestAuthUseCase()
	ctx := context.Background()

	token := "valid_verification_token"
	expiry := time.Now().Add(24 * time.Hour)
	user := &domain.User{
		Email:                 "user@example.com",
		PasswordHash:          "somehash",
		Status:                domain.UserStatusPending,
		VerificationToken:     token,
		VerificationExpiresAt: &expiry,
	}
	userRepo.users[user.Email] = user
	userRepo.usersByToken[token] = user

	err := uc.VerifyAccount(ctx, token)
	if err != nil {
		t.Fatalf("verification failed: %v", err)
	}

	if user.Status != domain.UserStatusActive {
		t.Errorf("expected user status to be ACTIVE, got %s", user.Status)
	}
	if user.VerificationToken != "" {
		t.Errorf("expected token to be cleared, got %s", user.VerificationToken)
	}
	if user.VerificationExpiresAt != nil {
		t.Error("expected verification expires at to be nil")
	}
}

func TestVerifyAccount_ExpiredToken(t *testing.T) {
	uc, userRepo, _, _, _, _ := newTestAuthUseCase()
	ctx := context.Background()

	token := "expired_verification_token"
	expiry := time.Now().Add(-1 * time.Hour) // expired
	user := &domain.User{
		Email:                 "user@example.com",
		PasswordHash:          "somehash",
		Status:                domain.UserStatusPending,
		VerificationToken:     token,
		VerificationExpiresAt: &expiry,
	}
	userRepo.users[user.Email] = user
	userRepo.usersByToken[token] = user

	err := uc.VerifyAccount(ctx, token)
	if err == nil {
		t.Fatal("expected verification to fail for expired token, got nil")
	}
	if err.Error() != "verification token has expired" {
		t.Errorf("expected 'verification token has expired' error, got: %v", err)
	}
}

func TestLogin_Success(t *testing.T) {
	uc, userRepo, _, _, _, _ := newTestAuthUseCase()
	ctx := context.Background()

	email := "loginuser@example.com"
	password := "SecureP@ssword1"
	hashedPassword, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)

	user := &domain.User{
		ID:           "test-login-user-id",
		Email:        email,
		PasswordHash: string(hashedPassword),
		Status:       domain.UserStatusActive,
	}
	userRepo.users[email] = user
	userRepo.usersByID[user.ID] = user

	res, err := uc.Login(ctx, email, password, "127.0.0.1", "Mozilla/5.0")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	if res.MFAVerifyRequired {
		t.Error("expected MFA to be not required")
	}
	if res.TokenPair == nil || res.TokenPair.AccessToken == "" || res.TokenPair.RefreshToken == "" {
		t.Error("expected tokens to be returned")
	}

	// Verify login log was created
	if len(userRepo.loginLogs) != 1 {
		t.Errorf("expected 1 audit login log, got %d", len(userRepo.loginLogs))
	} else {
		log := userRepo.loginLogs[0]
		if log.UserID != user.ID || log.Status != "SUCCESS" || log.IPAddress != "127.0.0.1" {
			t.Errorf("invalid login audit log entry: %+v", log)
		}
	}
}

func TestLogin_WrongPasswordAndLockout(t *testing.T) {
	uc, userRepo, _, _, _, _ := newTestAuthUseCase()
	ctx := context.Background()

	email := "lockuser@example.com"
	password := "SecureP@ssword1"
	hashedPassword, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)

	user := &domain.User{
		ID:                  "test-lock-user-id",
		Email:               email,
		PasswordHash:        string(hashedPassword),
		Status:              domain.UserStatusActive,
		FailedLoginAttempts: 4, // 5th failed attempt will trigger lockout
	}
	userRepo.users[email] = user
	userRepo.usersByID[user.ID] = user

	// 5th failed attempt
	_, err := uc.Login(ctx, email, "IncorrectPassword!", "127.0.0.1", "Mozilla/5.0")
	if err == nil {
		t.Fatal("expected login to fail, got success")
	}

	// Verify lockout state
	if user.Status != domain.UserStatusLocked {
		t.Errorf("expected status to be LOCKED, got %s", user.Status)
	}
	if user.FailedLoginAttempts != 5 {
		t.Errorf("expected failed attempts to be 5, got %d", user.FailedLoginAttempts)
	}
	if user.LockedUntil == nil || time.Now().After(*user.LockedUntil) {
		t.Error("expected account to be locked out with a future LockedUntil time")
	}

	// Next login attempt should be rejected due to lockout
	_, err = uc.Login(ctx, email, password, "127.0.0.1", "Mozilla/5.0")
	if err == nil {
		t.Fatal("expected login to be rejected due to lockout, got success")
	}
}

func TestLogin_PendingVerification(t *testing.T) {
	uc, userRepo, _, _, _, _ := newTestAuthUseCase()
	ctx := context.Background()

	email := "pending@example.com"
	password := "SecureP@ssword1"
	hashedPassword, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)

	user := &domain.User{
		Email:        email,
		PasswordHash: string(hashedPassword),
		Status:       domain.UserStatusPending, // Pending
	}
	userRepo.users[email] = user

	_, err := uc.Login(ctx, email, password, "127.0.0.1", "Mozilla/5.0")
	if err == nil {
		t.Fatal("expected login to fail for unverified account, got success")
	}
	if err.Error() != "please verify your email address before logging in" {
		t.Errorf("expected verification message, got error: %v", err)
	}
}

func TestLogin_NewDeviceAlert(t *testing.T) {
	uc, userRepo, _, broker, _, _ := newTestAuthUseCase()
	ctx := context.Background()

	email := "devicecheck@example.com"
	password := "SecureP@ssword1"
	hashedPassword, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)

	user := &domain.User{
		ID:           "device-user-id",
		Email:        email,
		PasswordHash: string(hashedPassword),
		Status:       domain.UserStatusActive,
	}
	userRepo.users[email] = user
	userRepo.usersByID[user.ID] = user

	// Set prior login log with different IP/UA
	userRepo.loginLogs = append(userRepo.loginLogs, &domain.LoginLog{
		UserID:    user.ID,
		IPAddress: "192.168.1.1",
		UserAgent: "Safari",
		Status:    "SUCCESS",
		CreatedAt: time.Now().Add(-1 * time.Hour),
	})

	// Login with different IP/UA
	_, err := uc.Login(ctx, email, password, "10.0.0.1", "Firefox")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	// Verify RabbitMQ warning event was published
	if len(broker.publishedAlerts) != 1 {
		t.Errorf("expected 1 published alert, got %d", len(broker.publishedAlerts))
	} else {
		alert := broker.publishedAlerts[0]
		if alert.email != email || alert.ip != "10.0.0.1" || alert.ua != "Firefox" {
			t.Errorf("unexpected published alert: %+v", alert)
		}
	}
}
