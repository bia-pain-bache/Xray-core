//go:build linux

package desync

import (
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

const (
	tcpEstablished    = 1
	desyncTTL         = 1
	desyncWaitTimeout = time.Second
)

// linuxInjector splits the first write and sends the leading part using unprivileged socket
// operations: a low TTL for disorder, or MSG_OOB for oob and disoob.
type linuxInjector struct {
	conn       *net.TCPConn
	method     string
	position   position
	level      int
	option     int
	done       chan struct{}
	cancelOnce sync.Once
}

func newInjector(conn *net.TCPConn, method string, position position) (injector, error) {
	if err := validateMethod(method); err != nil {
		return nil, err
	}
	level, option := unix.IPPROTO_IP, unix.IP_TTL
	if conn.RemoteAddr().(*net.TCPAddr).IP.To4() == nil {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return &linuxInjector{
		conn:     conn,
		method:   method,
		position: position,
		level:    level,
		option:   option,
		done:     make(chan struct{}),
	}, nil
}

func (i *linuxInjector) send(real []byte, write func([]byte) (int, error)) (int, error) {
	offset, err := i.position.resolve(real)
	if err != nil {
		return 0, err
	}
	raw, err := i.conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	switch i.method {
	case MethodDisorder:
		if offset == 0 {
			return 0, errors.New("desync: disorder requires a split position after the first byte")
		}
		return i.sendDisorder(raw, real, offset, write)
	case MethodOOB:
		return i.sendOOB(raw, real, offset, write)
	case MethodDISOOB:
		return i.sendDISOOB(raw, real, offset, write)
	default:
		return 0, errors.New("desync: unsupported method ", i.method)
	}
}

func (i *linuxInjector) sendDisorder(raw syscall.RawConn, real []byte, offset int, write func([]byte) (int, error)) (int, error) {
	prefix := real[:offset]
	var sent int
	err := i.withLowTTL(raw, func() error {
		n, err := write(prefix)
		sent = n
		if err != nil {
			return err
		}
		if n != len(prefix) {
			return io.ErrShortWrite
		}
		return i.waitSent(raw)
	})
	if err != nil {
		return sent, err
	}
	n, err := write(real[offset:])
	return sent + n, err
}

func (i *linuxInjector) sendOOB(raw syscall.RawConn, real []byte, offset int, write func([]byte) (int, error)) (int, error) {
	prefix := outOfBandPrefix(real, offset)
	if err := sendOOB(raw, prefix); err != nil {
		return 0, err
	}
	n, err := write(real[offset:])
	return offset + n, err
}

func (i *linuxInjector) sendDISOOB(raw syscall.RawConn, real []byte, offset int, write func([]byte) (int, error)) (int, error) {
	prefix := outOfBandPrefix(real, offset)
	err := i.withLowTTL(raw, func() error {
		if err := sendOOB(raw, prefix); err != nil {
			return err
		}
		return i.waitSent(raw)
	})
	if err != nil {
		return 0, err
	}
	n, err := write(real[offset:])
	return offset + n, err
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

func (i *linuxInjector) withLowTTL(raw syscall.RawConn, action func() error) error {
	original, err := setSocketTTL(raw, i.level, i.option, desyncTTL)
	if err != nil {
		return err
	}
	actionErr := action()
	restoreErr := restoreSocketTTL(raw, i.level, i.option, original)
	if actionErr != nil && restoreErr != nil {
		return errors.New("desync: ", actionErr, "; restore TTL: ", restoreErr)
	}
	if actionErr != nil {
		return actionErr
	}
	return restoreErr
}

func (i *linuxInjector) waitSent(raw syscall.RawConn) error {
	deadline := time.Now().Add(desyncWaitTimeout)
	for {
		var info *unix.TCPInfo
		var readErr error
		err := raw.Control(func(fd uintptr) {
			info, readErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		})
		if err != nil {
			return err
		}
		if readErr != nil {
			return errors.New("desync: read TCP send state").Base(readErr)
		}
		if info.State != tcpEstablished {
			return errors.New("desync: TCP connection closed while sending")
		}
		if info.Notsent_bytes == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return errors.New("desync: timed out waiting for the first part to be sent")
		}
		if err := i.sleep(time.Millisecond); err != nil {
			return err
		}
	}
}

func setSocketTTL(raw syscall.RawConn, level, option, ttl int) (original int, err error) {
	var opErr error
	err = raw.Control(func(fd uintptr) {
		original, opErr = unix.GetsockoptInt(int(fd), level, option)
		if opErr == nil {
			opErr = unix.SetsockoptInt(int(fd), level, option, ttl)
		}
	})
	if err != nil {
		return 0, err
	}
	if opErr != nil {
		return 0, errors.New("desync: set low TTL").Base(opErr)
	}
	return original, nil
}

func restoreSocketTTL(raw syscall.RawConn, level, option, ttl int) error {
	var restoreErr error
	err := raw.Control(func(fd uintptr) {
		restoreErr = unix.SetsockoptInt(int(fd), level, option, ttl)
	})
	if err != nil {
		return err
	}
	if restoreErr != nil {
		return errors.New("desync: restore TTL").Base(restoreErr)
	}
	return nil
}

func (i *linuxInjector) sleep(delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-i.done:
		return net.ErrClosed
	}
}

func (i *linuxInjector) cancel() { i.cancelOnce.Do(func() { close(i.done) }) }
func (i *linuxInjector) close()  { i.cancel() }
