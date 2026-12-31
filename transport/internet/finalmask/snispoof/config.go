// Package snispoof is a TCP mask that sends a fake ClientHello, carrying a decoy SNI, ahead of
// the first bytes written to a connection. The fake is made so that the server drops it.
package snispoof

import (
	"context"
	"net/netip"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	MethodWrongSequence  = "wrong-sequence"
	MethodWrongChecksum  = "wrong-checksum"
	MethodWrongAck       = "wrong-ack"
	MethodWrongMD5       = "wrong-md5"
	MethodWrongTimestamp = "wrong-timestamp"
	MethodWrongTTL       = "wrong-ttl"
	DefaultTTL           = 6
)

// injector sends the fake ahead of the data of one connection.
type injector interface {
	// send calls write, which writes the real data, and puts fake on the wire before it.
	send(fake, real []byte, write func([]byte) (int, error)) (int, error)
	cancel()
	close()
}

func (c *Config) WrapConnClient(_ context.Context, conn net.Conn, _ *net.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, errors.New("sni-spoof needs a direct TCP connection: put it last in finalmask.tcp, without dialerProxy")
	}
	fake, err := clientHello(c.Sni)
	if err != nil {
		return nil, errors.New("sni-spoof: failed to build the fake ClientHello").Base(err)
	}
	ttl := c.Ttl
	if ttl == 0 && c.Method != MethodWrongTTL { // wrong-ttl measures it
		ttl = DefaultTTL
	}
	inj, err := newInjector(tcp, c.Method, uint8(ttl), c.Sni)
	if err != nil {
		return nil, errors.New("sni-spoof: failed to set up injection").Base(err)
	}
	return &spoofConn{Conn: conn, inj: inj, fake: fake, cancel: inj.cancel}, nil
}

func (c *Config) WrapConnServer(context.Context, net.Conn) (net.Conn, error) {
	return nil, errors.New("sni-spoof is client only")
}

// endpoints returns the unmapped addresses of conn.
func endpoints(conn *net.TCPConn) (src, dst netip.AddrPort) {
	unmap := func(a net.Addr) netip.AddrPort {
		ap := a.(*net.TCPAddr).AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return unmap(conn.LocalAddr()), unmap(conn.RemoteAddr())
}
