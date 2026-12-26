package hashing

import (
	"golang.org/x/crypto/bcrypt"
)

type Manager struct {
	HashCost int
}

func NewHashManager(hashCost int) Manager {
	return Manager{
		HashCost: hashCost,
	}
}

func (H *Manager) GenerateHash(input string) (string, error) {
	cost := H.HashCost
	if cost == 0 {
		cost = bcrypt.DefaultCost
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(input), cost)
	if err != nil {
		return "", err
	}

	return string(hash), nil
}

func (H *Manager) ValidateHash(hash string, password string) error {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}
