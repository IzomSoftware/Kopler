package middleware

import (
	"strings"

	"github.com/gin-gonic/gin"
)

func (M *Manager) UserAgentCheck(useragent string) gin.HandlerFunc {
	rspMgr := M.response
	return func(c *gin.Context) {
		if useragent == "" {
			c.Next()
			return
		}

		headerAgent := c.GetHeader("User-Agent")

		if !strings.EqualFold(headerAgent, useragent) {
			rspMgr.AbortForbidden(c)
			return
		}

		c.Next()
	}
}
