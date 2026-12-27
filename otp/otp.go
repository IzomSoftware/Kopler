package otp

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strconv"
	"time"

	"github.com/IzomSoftware/Kopler/constants"
	"github.com/IzomSoftware/Kopler/hashing"
	"github.com/IzomSoftware/Kopler/storage/redis"
	"golang.org/x/crypto/bcrypt"
)

type Options struct {
	Redis       *redis.Storage
	TTL         time.Duration
	MaxAttempts int
	HashMgr     *hashing.Manager
}

type Manager struct {
	redis       *redis.Storage
	ttl         time.Duration
	maxAttempts int
	hashMgr     *hashing.Manager
}

func NewOTPManager(opts Options) *Manager {
	return &Manager{
		redis:       opts.Redis,
		ttl:         opts.TTL,
		maxAttempts: opts.MaxAttempts,
		hashMgr:    opts.HashMgr,
	}

}

func (O *Manager) GenerateOTP() (string, error) {
	buff := make([]byte, 4)
	for {
		if _, err := rand.Read(buff); err != nil {
			return "", err
		}
		idx := binary.BigEndian.Uint32(buff)
		if idx < 4294963200 {
			return fmt.Sprintf("%06d", idx%1000000), nil
		}
	}
}

func (O *Manager) Issue(target string) (string, string, time.Duration, error) {
	code, err := O.GenerateOTP()
	if err != nil {
		return "", "", 0, err
	}
	cost := O.hashMgr.HashCost
	if cost == 0 {
		cost = bcrypt.DefaultCost
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(code), cost)
	if err != nil {
		return "", "", 0, err
	}
	ttl := O.ttl
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	key := fmt.Sprintf("otp:%s", target)
	if err = O.redis.Set(key, string(hashed), ttl); err != nil {
		return "", "", 0, err
	}
	O.redis.Del(fmt.Sprintf("otp:attempts:%s", target))
	return code, string(hashed), ttl, nil
}

func (O *Manager) Exhausted(target string) bool {
	val, err := O.redis.Get(fmt.Sprintf("otp:attempts:%s", target))
	if err != nil {
		return false
	}
	attempts, err := strconv.Atoi(val)
	return err == nil && attempts >= O.maxAttempts
}

func (O *Manager) Verify(target, code string) error {
	otpKey := fmt.Sprintf("otp:%s", target)
	otpAttemptsKey := fmt.Sprintf("otp:attempts:%s", target)

	hashed, err := O.redis.Get(otpKey)
	if err != nil || hashed == "" {
		return constants.ErrOtpNotFound
	}

	val, err := O.redis.Get(otpAttemptsKey)
	attempts, _ := strconv.Atoi(val)
	if err == nil && attempts >= O.maxAttempts {
		return constants.ErrOtpRateLimited
	}

	if bcrypt.CompareHashAndPassword([]byte(hashed), []byte(code)) != nil {
		ttl := O.ttl
		if ttl <= 0 {
			ttl = 2 * time.Minute
		}
		O.redis.Set(otpAttemptsKey, strconv.Itoa(attempts+1), ttl)
		return constants.ErrOtpBadCode
	}

	O.redis.Del(otpKey)
	O.redis.Del(otpAttemptsKey)
	return nil
}
