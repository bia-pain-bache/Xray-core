package snispoof

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
)

func TestClientHello(t *testing.T) {
	hello, err := clientHello("decoy.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if hello[0] != 0x16 || !bytes.Contains(hello, []byte("decoy.example.com")) || len(hello) > 1200 {
		t.Fatalf("unexpected ClientHello of %d bytes", len(hello))
	}
}

func TestBuildPacketMethods(t *testing.T) {
	const payload = "abc"
	const timestamp = 5000000
	for _, addrs := range [][2]string{
		{"10.0.0.1:50000", "1.2.3.4:443"},
		{"[2001:db8::1]:50000", "[2001:db8::2]:443"},
	} {
		src, dst := netip.MustParseAddrPort(addrs[0]), netip.MustParseAddrPort(addrs[1])
		ipLen := 20
		if src.Addr().Is6() {
			ipLen = 40
		}
		for _, method := range []string{
			MethodWrongSequence, MethodWrongChecksum, MethodWrongAck, MethodWrongMD5, MethodWrongTimestamp,
			MethodWrongTTL,
		} {
			p, err := buildPacket(method, 8, src, dst, 7, 100000, timestamp, nil, []byte(payload))
			if err != nil {
				t.Fatal(err)
			}
			tcp := p[ipLen:]
			wantSeq, wantAck, wantHeader := uint32(7), uint32(100000), 20
			switch method {
			case MethodWrongSequence:
				wantSeq -= uint32(len(payload))
			case MethodWrongChecksum:
			case MethodWrongAck:
				wantAck -= ackBackshift
			case MethodWrongMD5:
				wantHeader = 40
				if tcp[20] != 19 || tcp[21] != 18 {
					t.Errorf("%s: missing TCP-MD5 option", method)
				}
			case MethodWrongTimestamp:
				wantHeader = 32
				got, ok := readTimestamp(tcp[20:wantHeader])
				if !ok || got != timestamp-timestampAge {
					t.Errorf("%s: timestamp = %d, present %v", method, got, ok)
				}
			case MethodWrongTTL:
				if p[8] != 8 && ipLen == 20 || p[7] != 8 && ipLen == 40 {
					t.Errorf("%s: IP TTL/hop limit was not set", method)
				}
			}
			if binary.BigEndian.Uint32(tcp[4:]) != wantSeq || binary.BigEndian.Uint32(tcp[8:]) != wantAck ||
				int(tcp[12]>>4)*4 != wantHeader || string(tcp[wantHeader:]) != payload {
				t.Errorf("%s: bad TCP segment % x", method, tcp)
			}
			pseudo := sum(sum(uint32(6+len(tcp)), src.Addr().AsSlice()), dst.Addr().AsSlice())
			checksumValid := fold(sum(pseudo, tcp)) == 0
			if checksumValid != (method != MethodWrongChecksum) {
				t.Errorf("%s: checksum validity = %v", method, checksumValid)
			}
			if ipLen == 20 && fold(sum(0, p[:ipLen])) != 0 {
				t.Errorf("%s: bad IP checksum", method)
			}
		}
	}
}

func TestBuildPacketRejectsUnknownMethod(t *testing.T) {
	_, err := buildPacket("unknown", 8, netip.MustParseAddrPort("10.0.0.1:1"),
		netip.MustParseAddrPort("10.0.0.2:2"), 1, 1, 0, nil, []byte("x"))
	if err == nil {
		t.Fatal("expected unknown method to fail")
	}
}

func TestWrongTimestampPreservesOtherTCPOptions(t *testing.T) {
	options := []byte{1, 1, 8, 10, 0, 76, 75, 64, 0x11, 0x22, 0x33, 0x44}
	got := staleTimestampOptions(5000000, options)
	if len(got) != len(options) {
		t.Fatalf("options length = %d, want %d", len(got), len(options))
	}
	if timestamp, ok := readTimestamp(got); !ok || timestamp != 1400000 {
		t.Fatalf("timestamp = %d, present %v", timestamp, ok)
	}
	if !bytes.Equal(got[8:12], options[8:12]) {
		t.Fatalf("timestamp echo changed: %x", got[8:12])
	}
}

func TestReadTimestamp(t *testing.T) {
	options := []byte{1, 1, 8, 10, 0, 0, 0, 42, 0, 0, 0, 9}
	got, ok := readTimestamp(options)
	if !ok || got != 42 {
		t.Fatalf("timestamp = %d, present %v", got, ok)
	}
	if _, ok := readTimestamp([]byte{8, 10, 0}); ok {
		t.Fatal("accepted truncated TCP timestamp")
	}
}

func TestStaleTimestampWithoutCapturedOption(t *testing.T) {
	// 5000000 - 3600000 = 1400000 = 0x155cc0
	want := []byte{8, 10, 0, 0x15, 0x5c, 0xc0, 0, 0, 0, 0, 0, 0}
	if got := staleTimestampOptions(5000000, nil); !bytes.Equal(got, want) {
		t.Fatalf("options = %v, want %v", got, want)
	}
}

type failingInjector struct{}

func (failingInjector) send([]byte, []byte, func([]byte) (int, error)) (int, error) {
	return 0, errors.New("no injection")
}
func (failingInjector) cancel() {}
func (failingInjector) close()  {}

func TestFailedInjectionClosesConnection(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	conn := &spoofConn{Conn: client, inj: failingInjector{}}
	if _, err := conn.Write([]byte("hello")); err == nil {
		t.Fatal("expected the first write to fail")
	}
	if _, err := conn.Write([]byte("retry")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("retry went out: %v", err)
	}
}
