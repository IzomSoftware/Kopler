package middleware

import (
	"net/http"
	"strings"

	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/gin-gonic/gin"
)

func POSTFormTrim(c *gin.Context, key string) string {
	return strings.TrimSpace(c.PostForm(key))
}

func POSTFormIncludes(c *gin.Context, key string) bool {
	_, includes := c.GetPostForm(key)
	return includes
}

func (M *Manager) POSTFormCheck(config configuration.ReverseProxyMode, fields ...string) gin.HandlerFunc {
	rspMgr := M.response

	return func(c *gin.Context) {
		for _, field := range fields {
			if c.PostForm(field) == "" {
				rspMgr.Abort(c, http.StatusBadRequest)
				return
			}
		}
		c.Next()
	}
}
