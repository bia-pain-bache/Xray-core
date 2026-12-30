package wgnoise

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
)

type recorder struct {
	net.PacketConn
	packets [][]byte
}

func (r *recorder) WriteTo(p []byte, _ net.Addr) (int, error) {
	r.packets = append(r.packets, append([]byte(nil), p...))
	return len(p), nil
}

func TestNoiseBeforeEveryInitiation(t *testing.T) {
	raw := &recorder{}
	c, err := NewConn(&Config{Noise: &noise.Config{Items: []*noise.Item{{Packet: []byte{9}}}}}, raw)
	require.NoError(t, err)

	initiation := make([]byte, 148)
	copy(initiation, []byte{1, 0xaa, 0xbb, 0xcc})
	data := make([]byte, 148)
	data[0] = 4

	for _, p := range [][]byte{data, initiation, data, initiation} {
		_, err := c.WriteTo(p, &net.UDPAddr{})
		require.NoError(t, err)
	}
	require.Equal(t, [][]byte{data, {9}, initiation, data, {9}, initiation}, raw.packets)
}
