//go:build linux

package desync

import (
	"syscall"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

const tcpEstablished = 1

func ttlOption(ipv6 bool) (level, option int) {
	if ipv6 {
		return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return unix.IPPROTO_IP, unix.IP_TTL
}

func getSockoptInt(fd uintptr, level, option int) (int, error) {
	return unix.GetsockoptInt(int(fd), level, option)
}

func setSockoptInt(fd uintptr, level, option, value int) error {
	return unix.SetsockoptInt(int(fd), level, option, value)
}

func sendOOB(raw syscall.RawConn, data []byte) error {
	var sent int
	var sendErr error
	err := raw.Write(func(fd uintptr) bool {
		for {
			n, err := unix.SendmsgN(int(fd), data, nil, nil, unix.MSG_OOB|unix.MSG_NOSIGNAL)
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				return false
			}
			sent, sendErr = n, err
			return true
		}
	})
	if err != nil {
		return err
	}
	if sendErr != nil {
		return errors.New("desync: send out-of-band byte").Base(sendErr)
	}
	if sent != len(data) {
		return errors.New("desync: short out-of-band send: ", sent, " of ", len(data), " bytes")
	}
	return nil
}

// sentProbe reports whether the send queue has no untransmitted data left.
func sentProbe(raw syscall.RawConn, _ int) (func() (bool, error), error) {
	return func() (bool, error) {
		var info *unix.TCPInfo
		var readErr error
		err := raw.Control(func(fd uintptr) {
			info, readErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		})
		if err != nil {
			return false, err
		}
		if readErr != nil {
			return false, errors.New("desync: read TCP send state").Base(readErr)
		}
		if info.State != tcpEstablished {
			return false, errors.New("desync: TCP connection closed while sending")
		}
		return info.Notsent_bytes == 0, nil
	}, nil
}
