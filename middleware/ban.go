package middleware

import (
	"fmt"
	"log/slog"

	"github.com/gin-gonic/gin"
)

func (M *Manager) BanCheck() gin.HandlerFunc {
	redis := M.redis
	cidr := M.cidr
	rspMgr := M.response

	return func(c *gin.Context) {
		ip := cidr.GetIP(c)
		banned, err := redis.Exists(fmt.Sprintf("ban:%s", ip))
		if err != nil {
			slog.Error("ban.go: ban check failed", "ip", ip, "err", err)
			rspMgr.AbortInternalError(c)
			return
		}
		if banned {
			rspMgr.AbortForbidden(c)
			return
		}
		c.Next()
	}
}
