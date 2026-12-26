package middleware

import (
	"fmt"
	"log/slog"

	"github.com/gin-gonic/gin"
)

func (M *Manager) BanCheck() gin.HandlerFunc {
	redis := M.redis
	cidr := M.cidr
	response := M.response

	return func(c *gin.Context) {
		ip := cidr.GetIP(c)
		banned, err := redis.Exists(fmt.Sprintf("ban:%s", ip))
		if err != nil {
			slog.Error("ban.go: ban check failed", "ip", ip, "err", err)
			response.AbortInternalError(c)
			return
		}
		if banned {
			response.AbortForbidden(c)
			return
		}
		c.Next()
	}
}
