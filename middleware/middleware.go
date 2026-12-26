package middleware

import (
	"github.com/IzomSoftware/Kopler/cidr"
	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/IzomSoftware/Kopler/response"
	"github.com/IzomSoftware/Kopler/storage/redis"
)

type Options struct {
	Redis    *redis.Storage
	CIDR     *cidr.Manager
	Response *response.Manager
	Cfg      configuration.ReverseProxyMode
}

type Manager struct {
	redis    *redis.Storage
	cidr     *cidr.Manager
	response *response.Manager
	cfg      configuration.ReverseProxyMode
}

func NewManager(opts *Options) *Manager {
	return &Manager{
		redis:    opts.Redis,
		cidr:     opts.CIDR,
		response: opts.Response,
		cfg:      opts.Cfg,
	}
}
