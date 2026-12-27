package snispoof

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"

	"github.com/xtls/xray-core/common/errors"
)

// recorder keeps what is written to it and has nothing to read.
type recorder struct {
	net.Conn
	sent bytes.Buffer
}

func (r *recorder) Write(b []byte) (int, error) { return r.sent.Write(b) }
func (r *recorder) Read([]byte) (int, error)    { return 0, io.EOF }
func (r *recorder) Close() error                { return nil }

// clientHello returns a ClientHello for sni. Only classical curves are offered: a post-quantum
// key share would not fit in one packet.
func clientHello(sni string) ([]byte, error) {
	if sni == "" {
		return nil, errors.New("the decoy SNI is required")
	}
	r := &recorder{}
	// Fails at the first read, after the ClientHello is written.
	_ = tls.Client(r, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		NextProtos:         []string{"h2", "http/1.1"},
	}).Handshake()
	if r.sent.Len() == 0 {
		return nil, errors.New("no ClientHello was produced")
	}
	return r.sent.Bytes(), nil
}
