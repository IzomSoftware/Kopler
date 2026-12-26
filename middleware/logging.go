package middleware

import (
	"log/slog"

	"github.com/gin-gonic/gin"
)

func (M *Manager) LogConnection(c *gin.Context) {
	cidr := M.cidr

	slog.Info("connection", "ip", cidr.GetIP(c), "path", c.Request.URL.Path)
}

func (M *Manager) Logging() gin.HandlerFunc {
	return func(c *gin.Context) {
		M.LogConnection(c)
		c.Next()
	}
}
