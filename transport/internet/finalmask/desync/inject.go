//go:build linux || windows

package desync

import (
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

const (
	desyncTTL         = 1
	desyncWaitTimeout = time.Second
)

// socketInjector splits the first write and sends the leading part using unprivileged socket
// operations: a low TTL for disorder, or MSG_OOB for oob and disoob.
type socketInjector struct {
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
	level, option := ttlOption(conn.RemoteAddr().(*net.TCPAddr).IP.To4() == nil)
	return &socketInjector{
		conn:     conn,
		method:   method,
		position: position,
		level:    level,
		option:   option,
		done:     make(chan struct{}),
	}, nil
}

func (i *socketInjector) send(real []byte, write func([]byte) (int, error)) (int, error) {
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

func (i *socketInjector) sendDisorder(raw syscall.RawConn, real []byte, offset int, write func([]byte) (int, error)) (int, error) {
	prefix := real[:offset]
	var sent int
	err := i.withLowTTL(raw, func() error {
		return i.sendAndWait(raw, len(prefix), func() error {
			n, err := write(prefix)
			sent = n
			if err == nil && n != len(prefix) {
				err = io.ErrShortWrite
			}
			return err
		})
	})
	if err != nil {
		return sent, err
	}
	n, err := write(real[offset:])
	return sent + n, err
}

func (i *socketInjector) sendOOB(raw syscall.RawConn, real []byte, offset int, write func([]byte) (int, error)) (int, error) {
	if err := sendOOB(raw, outOfBandPrefix(real, offset)); err != nil {
		return 0, err
	}
	n, err := write(real[offset:])
	return offset + n, err
}

func (i *socketInjector) sendDISOOB(raw syscall.RawConn, real []byte, offset int, write func([]byte) (int, error)) (int, error) {
	prefix := outOfBandPrefix(real, offset)
	err := i.withLowTTL(raw, func() error {
		return i.sendAndWait(raw, len(prefix), func() error { return sendOOB(raw, prefix) })
	})
	if err != nil {
		return 0, err
	}
	n, err := write(real[offset:])
	return offset + n, err
}

func (i *socketInjector) withLowTTL(raw syscall.RawConn, action func() error) error {
	original, err := setSocketTTL(raw, i.level, i.option, desyncTTL)
	if err != nil {
		return err
	}
	actionErr := action()
	_, restoreErr := setSocketTTL(raw, i.level, i.option, original)
	if actionErr != nil && restoreErr != nil {
		return errors.New("desync: ", actionErr, "; restore TTL: ", restoreErr)
	}
	if actionErr != nil {
		return actionErr
	}
	return restoreErr
}

// sendAndWait runs send and blocks until the kernel has transmitted its size bytes, so that a
// later TTL change does not apply to them.
func (i *socketInjector) sendAndWait(raw syscall.RawConn, size int, send func() error) error {
	transmitted, err := sentProbe(raw, size)
	if err != nil {
		return err
	}
	if err := send(); err != nil {
		return err
	}
	deadline := time.Now().Add(desyncWaitTimeout)
	for {
		done, err := transmitted()
		if err != nil || done {
			return err
		}
		if !time.Now().Before(deadline) {
			return errors.New("desync: timed out waiting for the first part to be sent")
		}
		if err := i.sleep(time.Millisecond); err != nil {
			return err
		}
	}
}

// setSocketTTL sets the TTL (or hop limit) and returns the previous value.
func setSocketTTL(raw syscall.RawConn, level, option, ttl int) (original int, err error) {
	var opErr error
	err = raw.Control(func(fd uintptr) {
		original, opErr = getSockoptInt(fd, level, option)
		if opErr == nil {
			opErr = setSockoptInt(fd, level, option, ttl)
		}
	})
	if err != nil {
		return 0, err
	}
	if opErr != nil {
		return 0, errors.New("desync: set TTL").Base(opErr)
	}
	return original, nil
}

func (i *socketInjector) sleep(delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-i.done:
		return net.ErrClosed
	}
}

func (i *socketInjector) cancel() { i.cancelOnce.Do(func() { close(i.done) }) }
func (i *socketInjector) close()  { i.cancel() }
