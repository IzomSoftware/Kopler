package sql

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/IzomSoftware/Kopler/random"
)

type MYSQLStorage struct{}

func (M *MYSQLStorage) GetDBPool(config *configuration.SQLConfiguration) (*sql.DB, error) {
	mysqlConfig := config.MySQLConfiguration
	filePath := mysqlConfig.PasswordPath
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
		"%s:%s@tcp(%s:%d)/%s?charset=%s&parseTime=%t&tls=%s&multiStatements=true",
		mysqlConfig.Username,
		pass,
		mysqlConfig.Hostname,
		mysqlConfig.Port,
		mysqlConfig.Database,
		mysqlConfig.Charset,
		mysqlConfig.ParseTime,
		func() string {
			if mysqlConfig.TLSEnabled {
				if mysqlConfig.SkipTLSVerification {
					return "skip-verify"
				}
				return "true"
			}
			return "false"
		}(),
	)

	dbPool, err := sql.Open("mysql", dataSourceName)
	if err != nil {
		return nil, err
	}

	dbPool.SetMaxOpenConns(mysqlConfig.MaxOpenConnections)
	dbPool.SetMaxIdleConns(mysqlConfig.MaxIdleConnections)
	dbPool.SetConnMaxLifetime(time.Duration(mysqlConfig.ConnectionsMaxLifetime) * time.Second)

	return dbPool, nil
}
