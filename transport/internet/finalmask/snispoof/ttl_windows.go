//go:build windows && amd64

package snispoof

import (
	"net"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
)

// probeOptions returns the socket options that route a probe like conn and limit its TTL.
func probeOptions(conn *net.TCPConn) (func(fd uintptr, ttl int) error, error) {
	level, option, unicastIf := windows.IPPROTO_IP, windows.IP_TTL, internet.IP_UNICAST_IF
	if _, dst := endpoints(conn); dst.Addr().Is6() {
		level, option, unicastIf = windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, internet.IPV6_UNICAST_IF
	}

	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var index int // of the interface conn is bound to, 0 if none
	if err := raw.Control(func(fd uintptr) {
		if value, err := windows.GetsockoptInt(windows.Handle(fd), level, unicastIf); err == nil {
			index = value
		}
	}); err != nil {
		return nil, err
	}

	return func(fd uintptr, ttl int) error {
		if index != 0 {
			if err := windows.SetsockoptInt(windows.Handle(fd), level, unicastIf, index); err != nil {
				return err
			}
		}
		return windows.SetsockoptInt(windows.Handle(fd), level, option, ttl)
	}, nil
}
