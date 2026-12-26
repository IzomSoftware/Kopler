package middleware

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/IzomSoftware/Kopler/storage/redis"
	"github.com/gin-gonic/gin"
)

var budgetScript = redis.Script(`
local n = redis.call("INCR", KEYS[1])
if n == 1 then redis.call("EXPIRE", KEYS[1], ARGV[1]) end
local ttl = redis.call("TTL", KEYS[1])
return {n, ttl}
`)

var budgetPeekScript = redis.Script(`
local n = redis.call("GET", KEYS[1])
if not n then return 0 end
return tonumber(n)
`)

func (M *Manager) BudgetLimit(prefix string, identity func(*gin.Context) (string, bool), limit int64, windowIn time.Duration, config configuration.ReverseProxyMode) gin.HandlerFunc {
	redis := M.redis
	response := M.response
	window := max(1, int64(windowIn.Seconds()))

	return func(c *gin.Context) {
		id, ok := identity(c)
		if !ok || id == "" {
			response.AbortUnauthorized(c)
			return
		}

		key := fmt.Sprintf("%s:%s", prefix, id)
		out, err := redis.RunScript(budgetScript, []string{key}, window).Int64Slice()
		if err != nil || len(out) < 2 {
			response.AbortInternalError(c)
			return
		}

		idx, ttl := out[0], out[1]
		if idx > limit {
			if ttl < 0 {
				redis.Expire(key, windowIn)
				ttl = window
			}

			c.Header("Retry-After", strconv.FormatInt(max(1, ttl), 10))
			response.Abort(c, http.StatusTooManyRequests)
			return
		}

		c.Next()
	}
}

func BudgetExceeded(r *redis.Storage, key string, limit int64) (bool, error) {
	n, err := r.RunScript(budgetPeekScript, []string{key}).Int64()
	if err != nil {
		return false, err
	}
	return n > limit, nil
}

func BudgetRateLimited(r *redis.Storage, debug bool, key string, limit int64) bool {
	if debug {
		return false
	}
	exceeded, err := BudgetExceeded(r, key, limit)
	return err == nil && exceeded
}
