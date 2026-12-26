package logger

import (
	"log/slog"
	"os"

	"github.com/IzomSoftware/Kopler/cidr"
)

type Options struct {
	Handler slog.Handler
	CIDR    *cidr.Manager
}

type Manager struct {
	logger *slog.Logger
	cidr   *cidr.Manager
}

func NewLogManager(opts Options) *Manager {
	handler := opts.Handler
	if handler == nil {
		handler = slog.NewTextHandler(os.Stdout, nil)
	}
	logger := slog.New(handler)
	return &Manager{
		logger: logger,
		cidr:   opts.CIDR,
	}
}
func (M *Manager) GetLogger() *slog.Logger {
	if M == nil || M.logger == nil {
		return slog.Default()
	}
	return M.logger
}
