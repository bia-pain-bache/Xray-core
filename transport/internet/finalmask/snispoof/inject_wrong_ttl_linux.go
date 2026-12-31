//go:build linux

package snispoof

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

const (
	tcpEstablished         = 1
	wrongTTLWaitTimeout    = time.Second
	wrongTTLMinSettleDelay = 2 * time.Millisecond
	wrongTTLMaxSettleDelay = 5 * time.Millisecond
	maxTLSRecordSize       = 5 + 16384
)

type wrongTTLInjector struct {
	conn       *net.TCPConn
	ttl        uint8
	serverName string
	done       chan struct{}
	cancelOnce sync.Once
}

func newWrongTTLInjector(conn *net.TCPConn, ttl uint8, serverName string) *wrongTTLInjector {
	if ttl == 0 {
		ttl = autoTTL(conn)
	}
	done := make(chan struct{})
	return &wrongTTLInjector{conn: conn, ttl: ttl, serverName: serverName, done: done}
}

func (i *wrongTTLInjector) send(fake []byte, real []byte, write func([]byte) (int, error)) (int, error) {
	if len(real) == 0 {
		return 0, nil
	}
	raw, err := i.conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	info, queued, err := wrongTTLQueue(raw)
	if err != nil {
		return 0, err
	}
	if info.State != tcpEstablished {
		return 0, errors.New("wrong-ttl requires an established TCP connection")
	}
	if queued != 0 {
		return 0, errors.New("wrong-ttl requires an empty TCP send queue")
	}
	if info.Snd_mss == 0 {
		return 0, errors.New("wrong-ttl TCP MSS is zero")
	}
	if len(real) < 9 || real[0] != 0x16 || real[5] != 0x01 {
		return 0, errors.New("wrong-ttl requires the first write to contain a TLS ClientHello")
	}
	mss := min(int(info.Snd_mss), maxTLSRecordSize)
	maxLen := min(len(real), mss)
	preferredMax := maxLen
	if len(real) > 1 {
		preferredMax = min(len(real)-1, mss)
	}
	payload := fake
	if len(payload) > preferredMax {
		payload, err = buildMinimalClientHello(i.serverName)
		if err != nil {
			return 0, errors.New("wrong-ttl build minimal ClientHello").Base(err)
		}
	}
	if len(payload) > maxLen {
		return 0, errors.New("wrong-ttl fake ClientHello exceeds first TCP segment")
	}
	targetLen := max(preferredMax, len(payload))
	if targetLen-len(payload) >= 4 {
		payload, err = padClientHello(payload, targetLen)
		if err != nil {
			return 0, err
		}
	}

	level, option := unix.IPPROTO_IP, unix.IP_TTL
	if i.conn.RemoteAddr().(*net.TCPAddr).IP.To4() == nil {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	originalTTL, err := wrongTTLSetSocketTTL(raw, level, option, int(i.ttl))
	if err != nil {
		return 0, err
	}
	consumed, sendErr := i.sendPrefix(raw, payload, real)
	restoreErr := wrongTTLRestoreSocketTTL(raw, level, option, originalTTL)
	if sendErr != nil || restoreErr != nil {
		forgetTTL(i.conn) // the path may have changed
		return consumed, errors.New("wrong-ttl failed; send error: ", sendErr, "; TTL restore error: ", restoreErr)
	}
	if consumed == len(real) {
		return consumed, nil
	}
	n, err := write(real[consumed:])
	return consumed + n, err
}

func (i *wrongTTLInjector) sendPrefix(raw syscall.RawConn, fake, real []byte) (n int, err error) {
	memfd, err := unix.MemfdCreate("xray-wrong-ttl", unix.MFD_CLOEXEC)
	if err != nil {
		return 0, errors.New("memfd_create").Base(err)
	}
	defer unix.Close(memfd)
	if err := pwriteAll(memfd, fake, 0); err != nil {
		return 0, errors.New("write fake ClientHello to memfd").Base(err)
	}

	var offset int64
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		for n < len(fake) {
			written, callErr := unix.Sendfile(int(fd), memfd, &offset, len(fake)-n)
			if written > 0 {
				n += written
			}
			if callErr == unix.EINTR || (written > 0 && callErr == nil) {
				continue
			}
			if callErr == unix.EAGAIN {
				return false
			}
			sendErr = callErr
			return true
		}
		return true
	})
	var waitErr error
	if err == nil && sendErr == nil && n == len(fake) {
		waitErr = i.waitForTransmit(raw, n)
	} else if err == nil && sendErr == nil {
		waitErr = io.ErrShortWrite
	}
	if n > len(real) {
		return n, errors.New("wrong-ttl fake prefix exceeds real ClientHello")
	}
	if n > 0 {
		if overwriteErr := pwriteAll(memfd, real[:n], 0); overwriteErr != nil {
			return n, errors.New("overwrite memfd with real ClientHello").Base(overwriteErr)
		}
	}
	if err != nil {
		return n, err
	}
	if sendErr != nil {
		return n, errors.New("sendfile fake ClientHello").Base(sendErr)
	}
	return n, waitErr
}

func (i *wrongTTLInjector) waitForTransmit(raw syscall.RawConn, n int) error {
	deadline := time.Now().Add(wrongTTLWaitTimeout)
	for {
		info, queued, err := wrongTTLQueue(raw)
		if err != nil {
			return err
		}
		if info.State != tcpEstablished {
			return errors.New("TCP connection closed during wrong-ttl")
		}
		if queued < n {
			return errors.New("fake ClientHello was acknowledged; try a lower spoof_ttl")
		}
		if info.Notsent_bytes == 0 {
			if info.Unacked == 0 {
				return errors.New("fake ClientHello is not in flight")
			}
			settle := min(max(time.Duration(info.Rtt)*time.Microsecond/4, wrongTTLMinSettleDelay), wrongTTLMaxSettleDelay)
			if err := i.sleep(settle); err != nil {
				return err
			}
			info, queued, err = wrongTTLQueue(raw)
			if err != nil {
				return err
			}
			if info.State != tcpEstablished {
				return errors.New("TCP connection closed during wrong-ttl")
			}
			if queued < n || info.Unacked == 0 {
				return errors.New("fake ClientHello was acknowledged; try a lower spoof_ttl")
			}
			return nil
		}
		if !time.Now().Before(deadline) {
			return errors.New("timed out waiting for fake ClientHello transmission")
		}
		if err := i.sleep(time.Millisecond); err != nil {
			return err
		}
	}
}

func wrongTTLQueue(raw syscall.RawConn) (*unix.TCPInfo, int, error) {
	var info *unix.TCPInfo
	var queued int
	var readErr error
	err := raw.Control(func(fd uintptr) {
		info, readErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if readErr == nil {
			queued, readErr = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
		}
	})
	if err != nil {
		return nil, 0, err
	}
	if readErr != nil {
		return nil, 0, errors.New("read TCP send queue state").Base(readErr)
	}
	return info, queued, nil
}

func wrongTTLSetSocketTTL(raw syscall.RawConn, level, option, ttl int) (int, error) {
	var original int
	var setErr error
	err := raw.Control(func(fd uintptr) {
		original, setErr = unix.GetsockoptInt(int(fd), level, option)
		if setErr == nil {
			setErr = unix.SetsockoptInt(int(fd), level, option, ttl)
		}
	})
	if err != nil {
		return 0, err
	}
	if setErr != nil {
		return 0, errors.New("set wrong-ttl hop limit").Base(setErr)
	}
	return original, nil
}

func wrongTTLRestoreSocketTTL(raw syscall.RawConn, level, option, ttl int) error {
	var restoreErr error
	err := raw.Control(func(fd uintptr) {
		restoreErr = unix.SetsockoptInt(int(fd), level, option, ttl)
	})
	if err != nil {
		return err
	}
	if restoreErr != nil {
		return errors.New("restore TCP hop limit").Base(restoreErr)
	}
	return nil
}

func pwriteAll(fd int, data []byte, offset int64) error {
	for len(data) > 0 {
		written, err := unix.Pwrite(fd, data, offset)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
		offset += int64(written)
	}
	return nil
}

func (i *wrongTTLInjector) sleep(delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-i.done:
		return net.ErrClosed
	}
}

func (i *wrongTTLInjector) cancel() { i.cancelOnce.Do(func() { close(i.done) }) }

func (i *wrongTTLInjector) close() { i.cancel() }

func buildMinimalClientHello(sni string) ([]byte, error) {
	if sni == "" {
		return nil, errors.New("empty spoof SNI")
	}
	sniLen := len(sni)
	if sniLen > 16384-56 {
		return nil, errors.New("spoof SNI is too long")
	}
	extensionsLen := 9 + sniLen
	handshakeBodyLen := 2 + 32 + 1 + 4 + 2 + 2 + extensionsLen
	recordLen := 4 + handshakeBodyLen
	hello := make([]byte, 5+recordLen)
	hello[0], hello[1], hello[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(hello[3:5], uint16(recordLen))
	hello[5] = 0x01
	hello[6], hello[7], hello[8] = byte(handshakeBodyLen>>16), byte(handshakeBodyLen>>8), byte(handshakeBodyLen)
	hello[9], hello[10] = 0x03, 0x03
	if _, err := rand.Read(hello[11:43]); err != nil {
		return nil, err
	}
	hello[43] = 0
	binary.BigEndian.PutUint16(hello[44:46], 2)
	binary.BigEndian.PutUint16(hello[46:48], 0xc02f)
	hello[48], hello[49] = 1, 0
	binary.BigEndian.PutUint16(hello[50:52], uint16(extensionsLen))
	binary.BigEndian.PutUint16(hello[54:56], uint16(5+sniLen))
	binary.BigEndian.PutUint16(hello[56:58], uint16(3+sniLen))
	binary.BigEndian.PutUint16(hello[59:61], uint16(sniLen))
	copy(hello[61:], sni)
	return hello, nil
}

func padClientHello(hello []byte, targetLen int) ([]byte, error) {
	added := targetLen - len(hello)
	if added < 4 {
		return hello, nil
	}
	if len(hello) < 52 || hello[0] != 0x16 || hello[5] != 0x01 {
		return nil, errors.New("invalid fake ClientHello")
	}
	recordLen := int(binary.BigEndian.Uint16(hello[3:5]))
	handshakeLen := int(hello[6])<<16 | int(hello[7])<<8 | int(hello[8])
	offset := 43 + 1 + int(hello[43])
	if offset+2 > len(hello) {
		return nil, errors.New("invalid fake ClientHello cipher suites")
	}
	offset += 2 + int(binary.BigEndian.Uint16(hello[offset:]))
	if offset >= len(hello) {
		return nil, errors.New("invalid fake ClientHello compression methods")
	}
	offset += 1 + int(hello[offset])
	if offset+2 > len(hello) {
		return nil, errors.New("invalid fake ClientHello extensions")
	}
	extLen := int(binary.BigEndian.Uint16(hello[offset : offset+2]))
	if offset+2+extLen != len(hello) || recordLen+added > 16384 {
		return nil, errors.New("invalid or oversized fake ClientHello")
	}
	padded := make([]byte, targetLen)
	copy(padded, hello)
	binary.BigEndian.PutUint16(padded[3:5], uint16(recordLen+added))
	handshakeLen += added
	padded[6], padded[7], padded[8] = byte(handshakeLen>>16), byte(handshakeLen>>8), byte(handshakeLen)
	binary.BigEndian.PutUint16(padded[offset:offset+2], uint16(extLen+added))
	binary.BigEndian.PutUint16(padded[len(hello):len(hello)+2], 0x0015)
	binary.BigEndian.PutUint16(padded[len(hello)+2:], uint16(added-4))
	return padded, nil
}
