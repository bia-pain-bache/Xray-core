//go:build linux && !android

package snispoof

import (
	"net"
	"net/netip"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

// Queues of TCP_REPAIR_QUEUE (include/net/tcp.h).
const (
	recvQueue = 1
	sendQueue = 2
)

// linuxInjector sends the fake through a raw socket. Needs CAP_NET_RAW and CAP_NET_ADMIN.
type linuxInjector struct {
	method    string
	ttl       uint8
	fd        int
	src, dst  netip.AddrPort
	seq, ack  uint32
	timestamp uint32
}

func newInjector(conn *net.TCPConn, method string, ttl uint8, sni string) (injector, error) {
	if method == MethodWrongTTL {
		return newWrongTTLInjector(conn, ttl, sni), nil
	}
	src, dst := endpoints(conn)
	family := unix.AF_INET
	if dst.Addr().Is6() {
		family = unix.AF_INET6
	}
	// IPPROTO_RAW: send only, and the IP header is ours.
	fd, err := unix.Socket(family, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
	if err != nil {
		return nil, errors.New("open raw socket (needs CAP_NET_RAW)").Base(err)
	}
	i := &linuxInjector{method: method, ttl: ttl, fd: fd, src: src, dst: dst}

	rc, err := conn.SyscallConn()
	if err == nil {
		var opErr error
		if err = rc.Control(func(s uintptr) {
			if opErr = i.inheritRoute(int(s)); opErr == nil {
				opErr = i.readSequences(int(s))
			}
		}); err == nil {
			err = opErr
		}
	}
	if err != nil {
		i.close()
		return nil, err
	}
	return i, nil
}

// inheritRoute makes the raw socket route like the connection: device, mark and source address.
func (i *linuxInjector) inheritRoute(s int) error {
	device, err := unix.GetsockoptString(s, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	if err != nil {
		return errors.New("read SO_BINDTODEVICE").Base(err)
	}
	if device != "" {
		if err := unix.BindToDevice(i.fd, device); err != nil {
			return errors.New("bind to ", device).Base(err)
		}
	}
	mark, err := unix.GetsockoptInt(s, unix.SOL_SOCKET, unix.SO_MARK)
	if err != nil {
		return errors.New("read SO_MARK").Base(err)
	}
	if mark != 0 {
		if err := unix.SetsockoptInt(i.fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
			return errors.New("set SO_MARK").Base(err)
		}
	}
	if i.src.Addr().Is4() {
		err = unix.Bind(i.fd, &unix.SockaddrInet4{Addr: i.src.Addr().As4()})
	} else {
		err = unix.Bind(i.fd, &unix.SockaddrInet6{Addr: i.src.Addr().As16()})
	}
	if err != nil {
		return errors.New("bind to ", i.src.Addr()).Base(err)
	}
	return nil
}

// readSequences gets the next sequence numbers of both directions through TCP_REPAIR.
func (i *linuxInjector) readSequences(s int) (err error) {
	if i.method == MethodWrongTimestamp {
		timestamp, err := unix.GetsockoptInt(s, unix.IPPROTO_TCP, unix.TCP_TIMESTAMP)
		if err != nil {
			return errors.New("read TCP timestamp").Base(err)
		}
		i.timestamp = uint32(timestamp)
	}
	set := func(option, value int) error { return unix.SetsockoptInt(s, unix.IPPROTO_TCP, option, value) }
	if err := set(unix.TCP_REPAIR, 1); err != nil {
		return errors.New("enter TCP_REPAIR (needs CAP_NET_ADMIN)").Base(err)
	}
	defer func() {
		// A socket left in repair mode would not send.
		if off := set(unix.TCP_REPAIR, 0); err == nil && off != nil {
			err = errors.New("leave TCP_REPAIR").Base(off)
		}
	}()
	read := func(queue int) (uint32, error) {
		if err := set(unix.TCP_REPAIR_QUEUE, queue); err != nil {
			return 0, err
		}
		n, err := unix.GetsockoptInt(s, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ)
		return uint32(n), err
	}
	if i.seq, err = read(sendQueue); err != nil {
		return errors.New("read send sequence").Base(err)
	}
	if i.ack, err = read(recvQueue); err != nil {
		return errors.New("read receive sequence").Base(err)
	}
	return nil
}

func (i *linuxInjector) send(fake, real []byte, write func([]byte) (int, error)) (int, error) {
	packet, err := buildPacket(i.method, i.ttl, i.src, i.dst, i.seq, i.ack, i.timestamp, nil, fake)
	if err != nil {
		return 0, err
	}
	var to unix.Sockaddr
	if i.dst.Addr().Is4() {
		to = &unix.SockaddrInet4{Addr: i.dst.Addr().As4()}
	} else {
		to = &unix.SockaddrInet6{Addr: i.dst.Addr().As16()}
	}
	if err := unix.Sendto(i.fd, packet, 0, to); err != nil {
		return 0, errors.New("send the fake").Base(err)
	}
	return write(real)
}

func (i *linuxInjector) cancel() {}
func (i *linuxInjector) close()  { unix.Close(i.fd) }
