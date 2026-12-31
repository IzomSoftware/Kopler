package sql

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/IzomSoftware/Kopler/constants"
	"github.com/IzomSoftware/Kopler/random"
)

type PostgreSQLStorage struct{}

func (P *PostgreSQLStorage) GetDBPool(config *configuration.SQLConfiguration) (*sql.DB, error) {
	postgreSQLConfig := config.PostgreSQLConfiguration
	filePath := postgreSQLConfig.PasswordPath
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
	dataSourceName := fmt.Sprintf(
		"host=%s port=%d user=%s password=%s dbname=%s sslmode=%s default_query_exec_mode=simple_protocol",
		postgreSQLConfig.Hostname,
		postgreSQLConfig.Port,
		postgreSQLConfig.Username,
		pass,
		postgreSQLConfig.Database,
		postgreSQLConfig.SSLMode,
	)

	dbPool, err := sql.Open(constants.PostgreSQLDriverName, dataSourceName)
	if err != nil {
		return nil, err
	}

	dbPool.SetMaxOpenConns(postgreSQLConfig.MaxOpenConnections)
	dbPool.SetMaxIdleConns(postgreSQLConfig.MaxIdleConnections)
	dbPool.SetConnMaxLifetime(time.Duration(postgreSQLConfig.ConnectionsMaxLifetime) * time.Second)

	return dbPool, nil
}
