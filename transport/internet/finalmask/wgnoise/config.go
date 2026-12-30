package wgnoise

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *net.Destination, _ *internet.MaskDialer) (net.PacketConn, error) {
	return NewConn(c, conn)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConn(c, conn)
}
