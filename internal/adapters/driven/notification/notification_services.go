package notification

import (
	"context"
	"fmt"
	"net/smtp"
	"strconv"

	"authservices/internal/ports"
)

type smtpMailer struct {
	host string
	port int
	user string
	pass string
	from string
}

func NewSMTPMailer(host string, port int, user, pass, from string) ports.Mailer {
	return &smtpMailer{
		host: host,
		port: port,
		user: user,
		pass: pass,
		from: from,
	}
}

func (m *smtpMailer) sendEmail(to, subject, body string) error {
	addr := fmt.Sprintf("%s:%d", m.host, m.port)
	
	// Format MIME email headers & HTML content
	msg := "From: " + m.from + "\r\n" +
		"To: " + to + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/html; charset=UTF-8\r\n" +
		"\r\n" +
		body + "\r\n"

	var auth smtp.Auth
	if m.user != "" || m.pass != "" {
		auth = smtp.PlainAuth("", m.user, m.pass, m.host)
	}

	err := smtp.SendMail(addr, auth, m.from, []string{to}, []byte(msg))
	if err != nil {
		return fmt.Errorf("failed to send SMTP email: %w", err)
	}
	return nil
}

func (m *smtpMailer) SendVerificationEmail(ctx context.Context, email, token string) error {
	subject := "Verify Your Account - Secure Auth"
	
	// Beautiful HTML body
	verificationLink := fmt.Sprintf("http://localhost:8080/api/auth/verify?token=%s", token)
	body := fmt.Sprintf(`
		<div style="font-family: 'Inter', sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #e2e8f0; border-radius: 12px; background-color: #ffffff; color: #1a202c;">
			<h2 style="color: #4f46e5; text-align: center; margin-bottom: 24px;">Welcome to Secure Auth!</h2>
			<p>Thank you for signing up. Please verify your account to activate all features.</p>
			<div style="text-align: center; margin: 32px 0;">
				<a href="%s" style="background-color: #4f46e5; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Verify Email Address</a>
			</div>
			<p style="font-size: 14px; color: #718096; text-align: center;">Or copy and paste this link in your browser:<br>
			<a href="%s" style="color: #4f46e5;">%s</a></p>
			<hr style="border: 0; border-top: 1px solid #edf2f7; margin: 24px 0;">
			<p style="font-size: 12px; color: #a0aec0; text-align: center;">This link will expire in 24 hours.</p>
		</div>
	`, verificationLink, verificationLink, verificationLink)

	return m.sendEmail(email, subject, body)
}

func (m *smtpMailer) SendNewDeviceAlert(ctx context.Context, email, ipAddress, userAgent string) error {
	subject := "⚠️ Security Alert: Login from New Device"
	
	body := fmt.Sprintf(`
		<div style="font-family: 'Inter', sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #fecaca; border-radius: 12px; background-color: #fffaf0; color: #1a202c;">
			<h2 style="color: #dc2626; text-align: center; margin-bottom: 24px;">Security Alert</h2>
			<p>Hello,</p>
			<p>We detected a new login to your account from a device or location we don't recognize.</p>
			<div style="background-color: #ffffff; padding: 16px; border-radius: 8px; border: 1px solid #e2e8f0; margin: 20px 0; font-size: 14px;">
				<strong>Details:</strong>
				<ul style="margin: 8px 0 0 0; padding-left: 20px; color: #4a5568;">
					<li><strong>IP Address:</strong> %s</li>
					<li><strong>User-Agent:</strong> %s</li>
					<li><strong>Time:</strong> Just now</li>
				</ul>
			</div>
			<p>If this was you, you can safely ignore this email. If this wasn't you, please reset your password immediately and secure your account.</p>
			<hr style="border: 0; border-top: 1px solid #fecaca; margin: 24px 0;">
			<p style="font-size: 12px; color: #a0aec0; text-align: center;">Secure Auth Security Team</p>
		</div>
	`, ipAddress, userAgent)

	return m.sendEmail(email, subject, body)
}

func (m *smtpMailer) SendOTPEmail(ctx context.Context, email, code string) error {
	subject := "Your One-Time Password (OTP)"
	
	body := fmt.Sprintf(`
		<div style="font-family: 'Inter', sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #e2e8f0; border-radius: 12px; background-color: #ffffff; color: #1a202c;">
			<h2 style="color: #4f46e5; text-align: center; margin-bottom: 24px;">Your Verification Code</h2>
			<p>Use the following 6-digit one-time password to complete your verification/login process:</p>
			<div style="text-align: center; margin: 32px 0;">
				<span style="font-size: 32px; font-weight: 700; letter-spacing: 6px; color: #1a202c; background-color: #f7fafc; border: 1px dashed #cbd5e0; padding: 12px 24px; border-radius: 8px; display: inline-block;">%s</span>
			</div>
			<p style="color: #718096; font-size: 14px;">This code is valid for 5 minutes. Do not share this code with anyone.</p>
			<hr style="border: 0; border-top: 1px solid #edf2f7; margin: 24px 0;">
			<p style="font-size: 12px; color: #a0aec0; text-align: center;">Secure Auth Security Team</p>
		</div>
	`, code)

	return m.sendEmail(email, subject, body)
}

type mockSMSSender struct{}

func NewMockSMSSender() ports.SMSSender {
	return &mockSMSSender{}
}

func (s *mockSMSSender) SendSMSOTP(ctx context.Context, phone, code string) error {
	fmt.Printf("[SMS MOCK] Sending OTP %s to phone %s\n", code, phone)
	return nil
}

// Helper parsing string port
func ParsePort(portStr string) int {
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 1025
	}
	return port
}
