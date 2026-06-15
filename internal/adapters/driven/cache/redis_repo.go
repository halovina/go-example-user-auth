package cache

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"authservices/internal/ports"

	"github.com/redis/go-redis/v9"
)

type redisRepository struct {
	client *redis.Client
}

func NewRedisRepository(client *redis.Client) ports.CacheRepository {
	return &redisRepository{client: client}
}

func (r *redisRepository) SetOTP(ctx context.Context, key, val string, ttl time.Duration) error {
	return r.client.Set(ctx, key, val, ttl).Err()
}

func (r *redisRepository) GetOTP(ctx context.Context, key string) (string, error) {
	val, err := r.client.Get(ctx, key).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return "", errors.New("OTP not found or expired")
		}
		return "", err
	}
	return val, nil
}

func (r *redisRepository) DeleteOTP(ctx context.Context, key string) error {
	return r.client.Del(ctx, key).Err()
}

func (r *redisRepository) BlacklistToken(ctx context.Context, tokenID string, ttl time.Duration) error {
	key := fmt.Sprintf("blacklist:%s", tokenID)
	return r.client.Set(ctx, key, "true", ttl).Err()
}

func (r *redisRepository) IsTokenBlacklisted(ctx context.Context, tokenID string) (bool, error) {
	key := fmt.Sprintf("blacklist:%s", tokenID)
	exists, err := r.client.Exists(ctx, key).Result()
	if err != nil {
		return false, err
	}
	return exists > 0, nil
}

func (r *redisRepository) IncrementFailedAttempts(ctx context.Context, key string, ttl time.Duration) (int, error) {
	cacheKey := fmt.Sprintf("failed:%s", key)
	pipe := r.client.Pipeline()
	incr := pipe.Incr(ctx, cacheKey)
	pipe.Expire(ctx, cacheKey, ttl)
	_, err := pipe.Exec(ctx)
	if err != nil {
		return 0, err
	}
	return int(incr.Val()), nil
}

func (r *redisRepository) ResetFailedAttempts(ctx context.Context, key string) error {
	cacheKey := fmt.Sprintf("failed:%s", key)
	return r.client.Del(ctx, cacheKey).Err()
}

// AcquireToken implements a sliding window rate limiter in Redis.
func (r *redisRepository) AcquireToken(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	cacheKey := fmt.Sprintf("ratelimit:%s", key)
	now := time.Now()
	nowMs := now.UnixNano() / int64(time.Millisecond)
	clearBeforeMs := nowMs - (window.Nanoseconds() / int64(time.Millisecond))

	// Run inside a Redis Transaction
	pipe := r.client.TxPipeline()
	
	// Remove elements outside of the sliding window
	pipe.ZRemRangeByScore(ctx, cacheKey, "-inf", strconv.FormatInt(clearBeforeMs, 10))
	// Count remaining elements
	card := pipe.ZCard(ctx, cacheKey)
	
	_, err := pipe.Exec(ctx)
	if err != nil {
		return false, err
	}

	// Check if limit is reached
	if int(card.Val()) >= limit {
		return false, nil
	}

	// Add the current request timestamp
	pipe = r.client.TxPipeline()
	pipe.ZAdd(ctx, cacheKey, redis.Z{
		Score:  float64(nowMs),
		Member: strconv.FormatInt(nowMs, 10),
	})
	// Refresh TTL to prevent key persisting forever
	pipe.Expire(ctx, cacheKey, window)
	_, err = pipe.Exec(ctx)
	if err != nil {
		return false, err
	}

	return true, nil
}
