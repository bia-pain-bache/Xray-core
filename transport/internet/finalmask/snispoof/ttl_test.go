//go:build linux || (windows && amd64)

package snispoof

import (
	"net"
	"testing"
)

func TestProbeDistanceLoopback(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	distance, err := probeDistance(conn.(*net.TCPConn))
	if err != nil || distance != 1 {
		t.Fatalf("distance = %d, %v; want 1", distance, err)
	}
}
