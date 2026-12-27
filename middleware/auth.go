package middleware

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/IzomSoftware/Kopler/constants"
	"github.com/IzomSoftware/Kopler/jwt"
	"github.com/IzomSoftware/Kopler/response"
	"github.com/IzomSoftware/Kopler/storage/redis"
	"github.com/gin-gonic/gin"
)

func requestOrigin(c *gin.Context) string {
	if origin := c.GetHeader("Origin"); origin != "" {
		return origin
	}
	if referer := c.GetHeader("Referer"); referer != "" {
		if u, err := url.Parse(referer); err == nil && u.Scheme != "" && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	return ""
}

func (M *Manager) Authentication(jwtManager *jwt.Manager, banDuration time.Duration) gin.HandlerFunc {
	responseWriter := M.response
	redis := M.redis

	return func(c *gin.Context) {
		banOpts := response.BanOpts{
			Ctx:      c,
			Redis:    redis,
			Duration: banDuration,
		}
		header := c.GetHeader("Authorization")
		if header == "" {
			responseWriter.AbortUnauthorized(c)
			responseWriter.Ban(banOpts)
			return
		}

		parts := strings.SplitN(header, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			responseWriter.AbortUnauthorized(c)
			responseWriter.Ban(banOpts)
			return
		}

		claims, err := jwtManager.ValidateJWT(parts[1], "access")
		if err != nil {
			responseWriter.AbortUnauthorized(c)
			responseWriter.Ban(banOpts)
			return
		}

		c.Set("claims", claims)
		c.Set("uuid", claims.Uuid)
		c.Set("username", claims.Username)
		c.Next()
	}
}

func (M *Manager) AuthenticationWithCookie(jwtManager *jwt.Manager, redis *redis.Storage, banDuration time.Duration, config configuration.ReverseProxyMode, extraClearCookies ...string) gin.HandlerFunc {
	rspMgr := M.response

	return func(c *gin.Context) {
		banOpts := response.BanOpts{
			Ctx:      c,
			Redis:    redis,
			Duration: banDuration,
		}
		token := ""
		if authHeader := c.GetHeader("Authorization"); authHeader != "" {
			if scheme, rest, ok := strings.Cut(authHeader, " "); ok && strings.EqualFold(scheme, "Bearer") {
				token = strings.TrimSpace(rest)
			}
		}
		if token == "" {
			if cookie, err := c.Cookie(jwtManager.GetCookieName()); err == nil && cookie != "" {
				token = cookie
			}
		}
		if token == "" {
			jwtManager.ClearAllAuthCookies(c, extraClearCookies...)
			rspMgr.AbortUnauthorized(c)
			rspMgr.Ban(banOpts)
			return
		}
		claims, err := jwtManager.ValidateJWT(token, "access")
		if err != nil {
			if errors.Is(err, constants.ErrRevoked) {
				jwtManager.ClearAllAuthCookies(c, extraClearCookies...)
			}
			rspMgr.AbortUnauthorized(c)
			rspMgr.Ban(banOpts)
			return
		}
		c.Set("claims", claims)
		c.Set("uuid", claims.Uuid)
		c.Set("username", claims.Username)
		c.Next()
	}
}

func (M *Manager) CSRFCheck(redis *redis.Storage, banDuration time.Duration, config configuration.Config) gin.HandlerFunc {
	rspManager := M.response

	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			c.Next()
			return
		}

		origin := requestOrigin(c)

		allowedOrigins := config.Protections.AllowedOrigins
		allowed := false

		for _, a := range allowedOrigins {
			if origin == a {
				allowed = true
				break
			}
		}
		if !allowed {
			rspManager.AbortForbidden(c)

			rspManager.Ban(
				response.BanOpts{
					Ctx:      c,
					Redis:    redis,
					Duration: banDuration,
				},
			)
			return
		}

		c.Next()
	}
}
