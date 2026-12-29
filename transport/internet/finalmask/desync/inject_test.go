//go:build linux || windows

package desync

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestInjectionKeepsStreamIntact(t *testing.T) {
	for _, network := range []struct{ name, address string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		for _, method := range []string{MethodDisorder, MethodOOB, MethodDISOOB} {
			t.Run(network.name+"/"+method, func(t *testing.T) {
				listener, err := net.Listen(network.name, network.address)
				if err != nil {
					t.Skip(err)
				}
				defer listener.Close()
				client, err := net.Dial(network.name, listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				server, err := listener.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				server.SetReadDeadline(time.Now().Add(5 * time.Second))

				conn, err := (&Config{Method: method}).WrapConnClient(t.Context(), client, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				hello := testClientHello("example.com")
				if n, err := conn.Write(hello); err != nil || n != len(hello) {
					t.Fatalf("Write = %d, %v", n, err)
				}
				got := make([]byte, len(hello))
				if _, err := io.ReadFull(server, got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, hello) {
					t.Fatal("server received a different stream")
				}
			})
		}
	}
}
