package http

import (
	"encoding/json"
	"net/http"

	"authservices/internal/domain"
	"authservices/internal/ports"

	"github.com/golang-jwt/jwt/v5"
)

type httpHandler struct {
	authUseCase     ports.AuthUseCase
	jwtAccessSecret []byte
	cookieSecure    bool
}

func NewHTTPHandler(authUseCase ports.AuthUseCase, jwtAccessSecretStr string) *httpHandler {
	return &httpHandler{
		authUseCase:     authUseCase,
		jwtAccessSecret: []byte(jwtAccessSecretStr),
		cookieSecure:    false, // Set to true in prod (HTTPS)
	}
}

// Request and Response Structs
type registerReq struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginReq struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type mfaVerifyReq struct {
	PreAuthToken string `json:"pre_auth_token"`
	Code         string `json:"code"`
}

type mfaEnableReq struct {
	Code string `json:"code"`
}

type otpRequestReq struct {
	Email string `json:"email"`
}

type otpVerifyReq struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

// Register godoc
// @Summary Register a new user
// @Description Register a new user account with email and password.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body registerReq true "Registration Credentials"
// @Success 201 {object} map[string]interface{} "Registration successful"
// @Failure 400 {object} map[string]string "Bad Request"
// @Router /api/auth/register [post]
func (h *httpHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req registerReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Email == "" || req.Password == "" {
		h.respondError(w, http.StatusBadRequest, "email and password are required")
		return
	}

	user, err := h.authUseCase.Register(r.Context(), req.Email, req.Password)
	if err != nil {
		h.respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.respondJSON(w, http.StatusCreated, map[string]interface{}{
		"message": "registration successful! please check your email to verify your account.",
		"user": map[string]interface{}{
			"id":    user.ID,
			"email": user.Email,
		},
	})
}

// VerifyAccount godoc
// @Summary Verify user account
// @Description Verify a user account using a token sent via email.
// @Tags Auth
// @Produce json
// @Param token query string true "Verification Token"
// @Success 200 {object} map[string]string "Account verified successfully"
// @Failure 400 {object} map[string]string "Bad Request"
// @Router /api/auth/verify [get]
func (h *httpHandler) VerifyAccount(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		h.respondError(w, http.StatusBadRequest, "verification token is required")
		return
	}

	err := h.authUseCase.VerifyAccount(r.Context(), token)
	if err != nil {
		h.respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// If client accepts HTML, redirect to home page with query param
	if r.Header.Get("Accept") != "" && (r.Header.Get("Accept") == "text/html" || r.Header.Get("Accept") == "*/*") {
		http.Redirect(w, r, "/?verified=true", http.StatusSeeOther)
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]string{
		"message": "account verified successfully. you can now log in.",
	})
}

// Login godoc
// @Summary Log in a user
// @Description Log in a user with email and password. Returns access/refresh tokens in HttpOnly cookies.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body loginReq true "Login Credentials"
// @Success 200 {object} map[string]interface{} "Login successful (sets HttpOnly cookies) or MFA pre-auth token required"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 400 {object} map[string]string "Bad Request"
// @Router /api/auth/login [post]
func (h *httpHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	ip := ClientIP(r)
	ua := r.UserAgent()

	res, err := h.authUseCase.Login(r.Context(), req.Email, req.Password, ip, ua)
	if err != nil {
		h.respondError(w, http.StatusUnauthorized, err.Error())
		return
	}

	if res.MFAVerifyRequired {
		h.respondJSON(w, http.StatusOK, map[string]interface{}{
			"mfa_required":   true,
			"pre_auth_token": res.TokenPair.AccessToken, // temporary JWT containing UserID
		})
		return
	}

	// Success, set cookies
	h.setTokenCookies(w, res.TokenPair)

	h.respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "login successful",
		"user": map[string]interface{}{
			"id":          res.User.ID,
			"email":       res.User.Email,
			"mfa_enabled": res.User.MFAEnabled,
		},
	})
}

// VerifyMFA godoc
// @Summary Verify MFA code
// @Description Verify the 6-digit MFA code using a pre-authentication token. Returns access/refresh tokens in HttpOnly cookies.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body mfaVerifyReq true "MFA Verification Details"
// @Success 200 {object} map[string]interface{} "MFA verification successful"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 400 {object} map[string]string "Bad Request"
// @Router /api/auth/mfa/verify [post]
func (h *httpHandler) VerifyMFA(w http.ResponseWriter, r *http.Request) {
	var req mfaVerifyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.PreAuthToken == "" || req.Code == "" {
		h.respondError(w, http.StatusBadRequest, "pre_auth_token and 6-digit code are required")
		return
	}

	// Parse pre-auth token to get userID
	token, err := jwt.Parse(req.PreAuthToken, func(t *jwt.Token) (interface{}, error) {
		return h.jwtAccessSecret, nil
	})
	if err != nil || !token.Valid {
		h.respondError(w, http.StatusUnauthorized, "invalid or expired pre-authentication token")
		return
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || claims["pre_auth"] != true {
		h.respondError(w, http.StatusUnauthorized, "invalid credentials scope")
		return
	}

	userID, ok := claims["user_id"].(string)
	if !ok || userID == "" {
		h.respondError(w, http.StatusUnauthorized, "invalid credentials profile")
		return
	}

	ip := ClientIP(r)
	ua := r.UserAgent()

	tokens, err := h.authUseCase.VerifyMFA(r.Context(), userID, req.Code, ip, ua)
	if err != nil {
		h.respondError(w, http.StatusUnauthorized, err.Error())
		return
	}

	h.setTokenCookies(w, tokens)

	user, _ := h.authUseCase.GetUserByID(r.Context(), userID)
	h.respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "MFA verification successful",
		"user": map[string]interface{}{
			"id":          user.ID,
			"email":       user.Email,
			"mfa_enabled": user.MFAEnabled,
		},
	})
}

// RequestOTP godoc
// @Summary Request one-time password (OTP)
// @Description Request an OTP token to be sent to user's email and SMS.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body otpRequestReq true "OTP Request Details"
// @Success 200 {object} map[string]string "OTP request successful"
// @Failure 400 {object} map[string]string "Bad Request"
// @Router /api/auth/otp/request [post]
func (h *httpHandler) RequestOTP(w http.ResponseWriter, r *http.Request) {
	var req otpRequestReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Email == "" {
		h.respondError(w, http.StatusBadRequest, "email is required")
		return
	}

	err := h.authUseCase.RequestOTP(r.Context(), req.Email)
	if err != nil {
		h.respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]string{
		"message": "one-time password (OTP) sent to your email and SMS. valid for 5 minutes.",
	})
}

// VerifyOTP godoc
// @Summary Verify OTP code
// @Description Verify the OTP code sent via email/SMS. Returns access/refresh tokens in HttpOnly cookies.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body otpVerifyReq true "OTP Verification Details"
// @Success 200 {object} map[string]interface{} "OTP verification successful"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 400 {object} map[string]string "Bad Request"
// @Router /api/auth/otp/verify [post]
func (h *httpHandler) VerifyOTP(w http.ResponseWriter, r *http.Request) {
	var req otpVerifyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Email == "" || req.Code == "" {
		h.respondError(w, http.StatusBadRequest, "email and code are required")
		return
	}

	ip := ClientIP(r)
	ua := r.UserAgent()

	user, tokens, err := h.authUseCase.VerifyOTP(r.Context(), req.Email, req.Code, ip, ua)
	if err != nil {
		h.respondError(w, http.StatusUnauthorized, err.Error())
		return
	}

	h.setTokenCookies(w, tokens)

	h.respondJSON(w, http.StatusOK, map[string]interface{}{
		"message": "OTP verification successful",
		"user": map[string]interface{}{
			"id":          user.ID,
			"email":       user.Email,
			"mfa_enabled": user.MFAEnabled,
		},
	})
}

// RefreshToken godoc
// @Summary Refresh access token
// @Description Refresh expired access token using the refresh token. Checks HttpOnly cookie or X-Refresh-Token header.
// @Tags Auth
// @Produce json
// @Param X-Refresh-Token header string false "Refresh Token (Fallback)"
// @Success 200 {object} map[string]string "Token refresh successful"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Router /api/auth/refresh [post]
func (h *httpHandler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	var refreshToken string

	// Try reading from Cookie
	cookie, err := r.Cookie("refresh_token")
	if err == nil {
		refreshToken = cookie.Value
	}

	// Fallback to Header/JSON if needed
	if refreshToken == "" {
		refreshToken = r.Header.Get("X-Refresh-Token")
	}

	if refreshToken == "" {
		h.respondError(w, http.StatusUnauthorized, "missing refresh token")
		return
	}

	tokens, err := h.authUseCase.RefreshToken(r.Context(), refreshToken)
	if err != nil {
		h.respondError(w, http.StatusUnauthorized, err.Error())
		return
	}

	h.setTokenCookies(w, tokens)

	h.respondJSON(w, http.StatusOK, map[string]string{
		"message": "token refresh successful",
	})
}

// Logout godoc
// @Summary Log out user
// @Description Log out user by clearing the access/refresh token cookies and blacklisting the refresh token.
// @Tags Auth
// @Produce json
// @Success 200 {object} map[string]string "Logout successful"
// @Router /api/auth/logout [post]
func (h *httpHandler) Logout(w http.ResponseWriter, r *http.Request) {
	var refreshToken string
	cookie, err := r.Cookie("refresh_token")
	if err == nil {
		refreshToken = cookie.Value
	}

	if refreshToken != "" {
		_ = h.authUseCase.Logout(r.Context(), refreshToken)
	}

	h.clearTokenCookies(w)

	h.respondJSON(w, http.StatusOK, map[string]string{
		"message": "logout successful",
	})
}

// SetupMFA godoc
// @Summary Set up MFA
// @Description Initialize Multi-Factor Authentication for the logged-in user. Returns MFA secret and otpauth URL.
// @Tags MFA
// @Produce json
// @Security ApiKeyAuth
// @Success 200 {object} map[string]interface{} "MFA Setup successful"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 400 {object} map[string]string "Bad Request"
// @Router /api/auth/mfa/setup [post]
func (h *httpHandler) SetupMFA(w http.ResponseWriter, r *http.Request) {
	userID, ok := GetUserIDFromContext(r.Context())
	if !ok {
		h.respondError(w, http.StatusUnauthorized, "unauthorized context")
		return
	}

	secret, otpauthURL, err := h.authUseCase.SetupMFA(r.Context(), userID)
	if err != nil {
		h.respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Save secret temporarily or straight to user in DB, but not enabled until code is validated
	// In our AuthUseCase, user secret is generated on-the-fly and then saved on EnableMFA.
	// But wait! We need to store this secret somewhere so EnableMFA can verify it.
	// Let's modify our user model inside SetupMFA to write `MFASecret = secret` but keep `MFAEnabled = false`.
	// Let's verify how we implemented it:
	// SetupMFA currently just returns secret and url.
	// Let's make sure the usecase saves the secret in SetupMFA.
	// Let's check SetupMFA implementation:
	// user.MFASecret = secret
	// userRepo.Update(...)
	// Let's edit internal/usecases/auth_usecase.go SetupMFA method to make sure it saves the secret to DB first!
	// Wait! Let's check `auth_usecase.go` line 348. Ah! We generated key and returned it but DID NOT save it to `user.MFASecret`.
	// Let's fix that. In `SetupMFA`, we should save `user.MFASecret = secret` in DB and `MFAEnabled = false`, then when they call `EnableMFA` with the code we verify the saved secret and enable it.
	// Yes! That's exactly how it works. Let's fix that! First let's write handler and then fix the usecase.

	h.respondJSON(w, http.StatusOK, map[string]interface{}{
		"secret":      secret,
		"otpauth_url": otpauthURL,
	})
}

// EnableMFA godoc
// @Summary Enable MFA
// @Description Enable MFA for the logged-in user by verifying a 6-digit TOTP code.
// @Tags MFA
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param request body mfaEnableReq true "MFA Enable Details"
// @Success 200 {object} map[string]string "MFA enabled successfully"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 400 {object} map[string]string "Bad Request"
// @Router /api/auth/mfa/enable [post]
func (h *httpHandler) EnableMFA(w http.ResponseWriter, r *http.Request) {
	userID, ok := GetUserIDFromContext(r.Context())
	if !ok {
		h.respondError(w, http.StatusUnauthorized, "unauthorized context")
		return
	}

	var req mfaEnableReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Code == "" {
		h.respondError(w, http.StatusBadRequest, "verification code is required")
		return
	}

	err := h.authUseCase.EnableMFA(r.Context(), userID, req.Code)
	if err != nil {
		h.respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]string{
		"message": "Multi-Factor Authentication (MFA) enabled successfully",
	})
}

// DisableMFA godoc
// @Summary Disable MFA
// @Description Disable MFA for the logged-in user by verifying a 6-digit TOTP code.
// @Tags MFA
// @Accept json
// @Produce json
// @Security ApiKeyAuth
// @Param request body mfaEnableReq true "MFA Disable Details"
// @Success 200 {object} map[string]string "MFA disabled successfully"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 400 {object} map[string]string "Bad Request"
// @Router /api/auth/mfa/disable [post]
func (h *httpHandler) DisableMFA(w http.ResponseWriter, r *http.Request) {
	userID, ok := GetUserIDFromContext(r.Context())
	if !ok {
		h.respondError(w, http.StatusUnauthorized, "unauthorized context")
		return
	}

	var req mfaEnableReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Code == "" {
		h.respondError(w, http.StatusBadRequest, "verification code is required")
		return
	}

	err := h.authUseCase.DisableMFA(r.Context(), userID, req.Code)
	if err != nil {
		h.respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]string{
		"message": "Multi-Factor Authentication (MFA) disabled successfully",
	})
}

// GetAuditLogs godoc
// @Summary Get audit logs
// @Description Retrieve the list of login/audit logs for the logged-in user.
// @Tags Profile
// @Produce json
// @Security ApiKeyAuth
// @Success 200 {array} domain.LoginLog "Audit logs list"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 500 {object} map[string]string "Internal Server Error"
// @Router /api/auth/audit [get]
func (h *httpHandler) GetAuditLogs(w http.ResponseWriter, r *http.Request) {
	userID, ok := GetUserIDFromContext(r.Context())
	if !ok {
		h.respondError(w, http.StatusUnauthorized, "unauthorized context")
		return
	}

	logs, err := h.authUseCase.GetAuditLogs(r.Context(), userID)
	if err != nil {
		h.respondError(w, http.StatusInternalServerError, "failed to load audit logs")
		return
	}

	h.respondJSON(w, http.StatusOK, logs)
}

// GetProfile godoc
// @Summary Get user profile
// @Description Retrieve the profile of the logged-in user.
// @Tags Profile
// @Produce json
// @Security ApiKeyAuth
// @Success 200 {object} map[string]interface{} "User profile details"
// @Failure 401 {object} map[string]string "Unauthorized"
// @Failure 404 {object} map[string]string "Not Found"
// @Router /api/auth/profile [get]
func (h *httpHandler) GetProfile(w http.ResponseWriter, r *http.Request) {
	userID, ok := GetUserIDFromContext(r.Context())
	if !ok {
		h.respondError(w, http.StatusUnauthorized, "unauthorized context")
		return
	}

	user, err := h.authUseCase.GetUserByID(r.Context(), userID)
	if err != nil {
		h.respondError(w, http.StatusNotFound, "user profile not found")
		return
	}

	h.respondJSON(w, http.StatusOK, map[string]interface{}{
		"id":          user.ID,
		"email":       user.Email,
		"mfa_enabled": user.MFAEnabled,
		"created_at":  user.CreatedAt,
	})
}

// ----------------------------------------------------
// Private Helpers
// ----------------------------------------------------

func (h *httpHandler) setTokenCookies(w http.ResponseWriter, tokens *domain.TokenPair) {
	// Secure cookies flag check
	http.SetCookie(w, &http.Cookie{
		Name:     "access_token",
		Value:    tokens.AccessToken,
		Path:     "/",
		MaxAge:   15 * 60, // 15 mins
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
	})

	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    tokens.RefreshToken,
		Path:     "/",
		MaxAge:   7 * 24 * 60 * 60, // 7 days
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *httpHandler) clearTokenCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "access_token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
	})

	http.SetCookie(w, &http.Cookie{
		Name:     "refresh_token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *httpHandler) respondJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (h *httpHandler) respondError(w http.ResponseWriter, status int, message string) {
	h.respondJSON(w, status, map[string]string{"error": message})
}
