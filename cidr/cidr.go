package cidr

import (
	"net"
	"net/netip"
	"strings"

	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/gin-gonic/gin"
)

type Options struct {
	Cfg *configuration.ReverseProxyMode
}

type Manager struct {
	cfg *configuration.ReverseProxyMode
}

func NewCIDRManager(opts *Options) *Manager {
	return &Manager{
		cfg: opts.Cfg,
	}
}

func (C *Manager) GetIP(ctx *gin.Context) string {
	cfg := C.cfg
	var ip string

	if cfg.Enabled {
		ip = ctx.ClientIP()

		if cfg.ReadHeaderExplicitly {
			if extracted := strings.TrimSpace(ctx.GetHeader(cfg.ExplicitReadHeader)); net.ParseIP(extracted) != nil {
				ip = extracted
			}
		}
	} else {
		ip = ctx.Request.RemoteAddr
	}

	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	return ip
}

func ValidIPorCIDR(str string) bool {
	if strings.IndexByte(str, '/') >= 0 {
		_, err := netip.ParsePrefix(str)
		return err == nil
	}
	addr, err := netip.ParseAddr(str)
	return err == nil && addr.Zone() == ""
}

func IsBroadCIDR(str string) bool {
	if strings.IndexByte(str, '/') < 0 {
		addr, err := netip.ParseAddr(str)
		return err != nil || addr.Zone() != ""
	}
	pfx, err := netip.ParsePrefix(str)
	if err != nil {
		return true
	}
	switch {
	case pfx.Addr().Is4():
		return pfx.Bits() < 24
	case pfx.Addr().Is4In6():
		return pfx.Bits() < 120
	default:
		return pfx.Bits() < 64
	}
}
