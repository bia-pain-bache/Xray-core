//go:build linux

package snispoof

import (
	"net"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

// probeOptions returns the socket options that route a probe like conn and limit its TTL.
func probeOptions(conn *net.TCPConn) (func(fd uintptr, ttl int) error, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var device string
	var mark int
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		if device, opErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE); opErr == nil {
			mark, opErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		}
	}); err != nil {
		return nil, err
	}
	if opErr != nil {
		return nil, errors.New("read socket options").Base(opErr)
	}

	level, option := unix.IPPROTO_IP, unix.IP_TTL
	if _, dst := endpoints(conn); dst.Addr().Is6() {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}

	return func(fd uintptr, ttl int) error {
		if device != "" {
			// A controller may have bound it already, and binding again needs CAP_NET_RAW.
			current, err := unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
			if err != nil {
				return err
			}
			if current != device {
				if err := unix.BindToDevice(int(fd), device); err != nil {
					return err
				}
			}
		}
		if mark != 0 {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
				return err
			}
		}
		return unix.SetsockoptInt(int(fd), level, option, ttl)
	}, nil
}
