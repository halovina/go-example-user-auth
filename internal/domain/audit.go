package domain

import (
	"time"
)

type LoginLog struct {
	ID            string    `gorm:"primaryKey;type:uuid;default:gen_random_uuid()"`
	UserID        string    `gorm:"type:uuid;not null;index"`
	IPAddress     string    `gorm:"type:varchar(45);not null"` // Fits IPv6 addresses too
	UserAgent     string    `gorm:"type:text;not null"`
	Status        string    `gorm:"type:varchar(20);not null"` // SUCCESS, FAILED
	FailureReason string    `gorm:"type:varchar(255)"`
	CreatedAt     time.Time `gorm:"not null"`
}
