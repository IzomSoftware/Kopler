package response

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/IzomSoftware/Kopler/cidr"
	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/IzomSoftware/Kopler/storage/redis"
	"github.com/gin-gonic/gin"
)

var pathScript = redis.Script(`
	local c = redis.call("INCR", KEYS[1])
	if c == 1 then redis.call("EXPIRE", KEYS[1], ARGV[1]) end
	return c
`)

type Options struct {
	CIDR *cidr.Manager
	Cfg  configuration.ReverseProxyMode
}

type Manager struct {
	cidr *cidr.Manager
	cfg  configuration.ReverseProxyMode
}

func (M *Manager) Abort(c *gin.Context, status int) {
	cidr := M.cidr

	slog.Info("aborted", "ip", cidr.GetIP(c), "status", status)

	c.AbortWithStatus(status)
}

func (M *Manager) AbortForbidden(c *gin.Context) {
	M.Abort(c, http.StatusForbidden)
}

func (M *Manager) AbortUnauthorized(c *gin.Context) {
	M.Abort(c, http.StatusUnauthorized)
}

func (M *Manager) AbortInternalError(c *gin.Context) {
	M.Abort(c, http.StatusInternalServerError)
}

func (M *Manager) AbortBadRequest(c *gin.Context) {
	M.Abort(c, http.StatusBadRequest)
}

func (M *Manager) AbortNotFound(c *gin.Context) {
	M.Abort(c, http.StatusNotFound)
}

func (M *Manager) BanIP(redis *redis.Storage, ip string, duration time.Duration) error {
	return redis.Set(fmt.Sprintf("ban:%s", ip), "1", duration)
}

type BanOpts struct {
	Ctx      *gin.Context
	Redis    *redis.Storage
	Duration time.Duration
}

func (M *Manager) Ban(opts BanOpts) {
	cidr := M.cidr
	redis := opts.Redis
	duration := opts.Duration
	ctx := opts.Ctx

	if duration != 0 && redis != nil {
		M.BanIP(redis, cidr.GetIP(ctx), duration)
	}
}

// Renamed to invalidresponse because of potential usage on NoMethod
func InvalidResponse(c *gin.Context) {
	c.String(http.StatusNotFound, "404 Not Found")
}

func (M *Manager) ProtectedInvalidResponse(engine *gin.Engine, redisStore *redis.Storage, threshold, windowSeconds int64, banDuration time.Duration, config configuration.ReverseProxyMode) gin.HandlerFunc {
	cidr := M.cidr

	return func(c *gin.Context) {
		routes := engine.Routes()
		out := make([]string, 0, len(routes))
		for _, r := range routes {
			out = append(out, r.Path)
		}
		registeredPaths := out
		ip := cidr.GetIP(c)

		probeKey := fmt.Sprintf("probe:%s", ip)
		probeCount, err := redisStore.RunScript(pathScript, []string{probeKey}, windowSeconds).Int64()
		if err != nil {
			slog.Error("response.go: probing counter failed", "ip", ip, "err", err)
			InvalidResponse(c)
			return
		}

		if probeCount >= threshold {
			M.AbortForbidden(c)
			M.Ban(BanOpts{
				Ctx:      c,
				Redis:    redisStore,
				Duration: banDuration,
			})
			return
		}

		trimmed := strings.TrimPrefix(c.Request.URL.Path, "/")
		uriParts := strings.Split(trimmed, "/")

		if len(uriParts) > 0 && uriParts[0] != "" {
			basePath := fmt.Sprintf("/%s", uriParts[0])
			for _, registeredPath := range registeredPaths {
				if strings.HasPrefix(strings.ToLower(registeredPath), strings.ToLower(basePath)) {
					M.AbortForbidden(c)
					M.Ban(BanOpts{
						Ctx:      c,
						Redis:    redisStore,
						Duration: banDuration,
					})
					return
				}
			}
		}

		InvalidResponse(c)
	}
}
