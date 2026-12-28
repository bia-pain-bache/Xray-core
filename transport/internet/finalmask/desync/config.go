// Package desync is a TCP mask that splits the first bytes written to a connection and sends them
// in a way that disrupts DPI parsing: reordered with a low TTL, or with an out-of-band byte.
package desync

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	MethodDisorder = "disorder"
	MethodOOB      = "oob"
	MethodDISOOB   = "disoob"

	// DefaultPosition splits three bytes into the SNI hostname.
	DefaultPosition = "3+s"

	oobData = 'a'
)

type injector interface {
	// send sends the first write, splitting it at the configured position.
	send(real []byte, write func([]byte) (int, error)) (int, error)
	cancel()
	close()
}

func (c *Config) WrapConnClient(_ context.Context, conn net.Conn, _ *net.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, errors.New("desync needs a direct TCP connection: put it last in finalmask.tcp, without dialerProxy")
	}
	method := c.Method
	if method == "" {
		method = MethodDisorder
	}
	if err := validateMethod(method); err != nil {
		return nil, err
	}
	position, err := parsePosition(c.Position)
	if err != nil {
		return nil, err
	}
	inj, err := newInjector(tcp, method, position)
	if err != nil {
		return nil, errors.New("desync: failed to set up injection").Base(err)
	}
	return &desyncConn{Conn: conn, inj: inj, cancel: inj.cancel}, nil
}

func (c *Config) WrapConnServer(context.Context, net.Conn) (net.Conn, error) {
	return nil, errors.New("desync is client only")
}

func validateMethod(method string) error {
	switch method {
	case MethodDisorder, MethodOOB, MethodDISOOB:
		return nil
	default:
		return errors.New("desync: unsupported method ", method)
	}
}
