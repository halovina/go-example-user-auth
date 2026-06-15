package domain

import (
	"time"
)

type UserStatus string

const (
	UserStatusPending UserStatus = "PENDING"
	UserStatusActive  UserStatus = "ACTIVE"
	UserStatusLocked  UserStatus = "LOCKED"
)

type User struct {
	ID                     string     `gorm:"primaryKey;type:uuid;default:gen_random_uuid()"`
	Email                  string     `gorm:"uniqueIndex;not null;type:varchar(255)"`
	PasswordHash           string     `gorm:"not null;type:varchar(255)"`
	Status                 UserStatus `gorm:"type:varchar(20);default:'PENDING'"`
	MFASecret              string     `gorm:"type:varchar(255)"`
	MFAEnabled             bool       `gorm:"default:false"`
	VerificationToken      string     `gorm:"type:varchar(255)"`
	VerificationExpiresAt  *time.Time
	FailedLoginAttempts    int        `gorm:"default:0"`
	LockedUntil            *time.Time
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

// IsLocked checks if the user account is currently locked out.
func (u *User) IsLocked() bool {
	if u.Status == UserStatusLocked && u.LockedUntil != nil {
		if time.Now().Before(*u.LockedUntil) {
			return true
		}
	}
	return false
}
