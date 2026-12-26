package middleware

import (
	"path"

	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/gin-gonic/gin"
)

func (M *Manager) CleanCheck(config configuration.ReverseProxyMode) gin.HandlerFunc {
	response := M.response

	return func(c *gin.Context) {
		uriPath := c.Request.URL.Path
		if path.Clean(uriPath) != uriPath {
			response.AbortForbidden(c)
			return
		}
		c.Next()
	}
}
