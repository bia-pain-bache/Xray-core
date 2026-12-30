// Package wgnoise sends noise before every WireGuard handshake initiation.
package wgnoise

import (
	"net"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
)

type noiseSender interface{ SendNoise(addr net.Addr) }

type conn struct {
	net.PacketConn
	noise noiseSender
}

// NewConn builds and sends the noise with the noise mask, which keeps its script and counter state.
func NewConn(c *Config, raw net.PacketConn) (net.PacketConn, error) {
	noiseConn, err := noise.NewConnClient(c.Noise, raw)
	if err != nil {
		return nil, err
	}
	sender, ok := noiseConn.(noiseSender)
	if !ok {
		return nil, errors.New("the noise mask can't send on demand")
	}
	return &conn{PacketConn: raw, noise: sender}, nil
}

// isInitiation ignores bytes 1-3, which carry "reserved" (WARP).
func isInitiation(p []byte) bool {
	return len(p) == 148 && p[0] == 1
}

func (c *conn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if isInitiation(p) {
		c.noise.SendNoise(addr)
	}
	return c.PacketConn.WriteTo(p, addr)
}
