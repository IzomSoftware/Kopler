package redis

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/IzomSoftware/Kopler/random"
	"github.com/redis/go-redis/v9"
)

type DedicatedRedisStorage struct{}

func (D *DedicatedRedisStorage) GetRedisOpts(config *configuration.RedisConfiguration) (*redis.Options, error) {
	dedicatedConfig := config.DedicatedRedisConfiguration
	filePath := dedicatedConfig.PasswordPath
	passBytes, err := os.ReadFile(filePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	pass := strings.TrimSpace(string(passBytes))

	if pass == "" {
		newPass, err := random.GenerateRandomPassword()
		if err != nil {
			return nil, err
		}
		pass = newPass
		err = os.WriteFile(filePath, []byte(pass), 0o600)
		if err != nil {
			return nil, err
		}
	}
	redisOpts := &redis.Options{
		Addr:         fmt.Sprintf("%s:%d", dedicatedConfig.Hostname, dedicatedConfig.Port),
		Username:     dedicatedConfig.Username,
		Password:     pass,
		DB:           dedicatedConfig.Database,
		PoolSize:     dedicatedConfig.PoolSize,
		MinIdleConns: dedicatedConfig.MinIdleConnections,
		MaxRetries:   dedicatedConfig.MaxRetries,
		PoolTimeout:  time.Duration(dedicatedConfig.PoolTimeout) * time.Second,
		DialTimeout:  time.Duration(dedicatedConfig.DialTimeout) * time.Second,
		ReadTimeout:  time.Duration(dedicatedConfig.ReadTimeout) * time.Second,
		WriteTimeout: time.Duration(dedicatedConfig.WriteTimeoutSec) * time.Second,
	}

	if dedicatedConfig.TLSEnabled {
		redisOpts.TLSConfig = &tls.Config{
			InsecureSkipVerify: dedicatedConfig.SkipTLSVerification,
		}
	}
	return redisOpts, nil
}

func (D *DedicatedRedisStorage) Close(client *redis.Client) {
	client.Close()
}
