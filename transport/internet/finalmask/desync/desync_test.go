package desync

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

func TestParsePosition(t *testing.T) {
	tests := []struct {
		value  string
		offset int
		anchor anchor
	}{
		{"", 3, anchorSNIStart},
		{"3+s", 3, anchorSNIStart},
		{"+s", 0, anchorSNIStart},
		{"0+m", 0, anchorSNIMiddle},
		{"2+sm", 2, anchorSNIMiddle},
		{"1+e", 1, anchorSNIEnd},
		{"2+se", 2, anchorSNIEnd},
		{"4+n", 4, anchorStart},
		{"1+nm", 1, anchorMiddle},
		{"1+ne", 1, anchorEnd},
		{"7", 7, anchorStart},
		{"-1", -1, anchorEnd},
		{" -2 ", -2, anchorEnd},
	}
	for _, test := range tests {
		got, err := parsePosition(test.value)
		if err != nil {
			t.Errorf("%q: %v", test.value, err)
			continue
		}
		if got.offset != test.offset || got.anchor != test.anchor {
			t.Errorf("%q = %+v, want offset %d anchor %d", test.value, got, test.offset, test.anchor)
		}
	}
	for _, value := range []string{"abc", "1+x", "1+h", "+", "1+s+x", "-"} {
		if _, err := parsePosition(value); err == nil {
			t.Errorf("%q: accepted invalid position", value)
		}
	}
}

func TestPositionResolve(t *testing.T) {
	hello := testClientHello("example.com")
	sni := bytes.Index(hello, []byte("example.com"))
	if sni <= 0 {
		t.Fatal("test ClientHello has no SNI")
	}
	tests := []struct {
		value string
		want  int
	}{
		{"3+s", sni + 3},
		{"0+m", sni + len("example.com")/2},
		{"0+e", sni + len("example.com")},
		{"0+se", sni + len("example.com")},
		{"0+sm", sni + len("example.com")/2},
		{"0+nm", len(hello) / 2},
		{"5", 5},
		{"5+n", 5},
		{"-1", len(hello) - 1},
		{"-1+ne", len(hello) - 1},
	}
	for _, test := range tests {
		position, err := parsePosition(test.value)
		if err != nil {
			t.Fatal(err)
		}
		got, err := position.resolve(hello)
		if err != nil {
			t.Errorf("%q: %v", test.value, err)
			continue
		}
		if got != test.want {
			t.Errorf("%q resolved to %d, want %d", test.value, got, test.want)
		}
	}
	for _, value := range []string{"999", "-999", "50+se"} {
		position, err := parsePosition(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := position.resolve(hello); err == nil {
			t.Errorf("%q: accepted out-of-bounds split", value)
		}
	}
	position, err := parsePosition("3+s")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := position.resolve([]byte("not a ClientHello")); err == nil {
		t.Fatal("SNI-relative split accepted a non-TLS first write")
	}
}

func TestClientHelloSNI(t *testing.T) {
	const host = "decoy.example.com"
	hello, err := realClientHello(host)
	if err != nil {
		t.Fatal(err)
	}
	sni, err := clientHelloSNI(hello)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(hello[sni.start : sni.start+sni.length]); got != host {
		t.Fatalf("SNI = %q, want %q", got, host)
	}
	if _, err := clientHelloSNI([]byte("not TLS")); err == nil {
		t.Fatal("accepted a non-TLS first write")
	}
}

func TestClientHelloSNIInvalid(t *testing.T) {
	hello := testClientHello("example.com")
	for name, mutate := range map[string]func([]byte){
		"record":     func(b []byte) { b[0] = 0x17 },
		"type":       func(b []byte) { b[5] = 0x02 },
		"record len": func(b []byte) { binary.BigEndian.PutUint16(b[3:], uint16(len(b))) },
		"body len":   func(b []byte) { b[8] = 0xff },
	} {
		t.Run(name, func(t *testing.T) {
			data := bytes.Clone(hello)
			mutate(data)
			if _, err := clientHelloSNI(data); err == nil {
				t.Fatal("accepted a malformed ClientHello")
			}
		})
	}
}

type recordingInjector struct {
	calls  int
	closed bool
}

func (i *recordingInjector) send(real []byte, write func([]byte) (int, error)) (int, error) {
	i.calls++
	return write(real)
}

func (i *recordingInjector) cancel() {}
func (i *recordingInjector) close()  { i.closed = true }

type bufferConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *bufferConn) Write(p []byte) (int, error) { return c.buf.Write(p) }
func (c *bufferConn) Read(p []byte) (int, error)  { return c.buf.Read(p) }
func (c *bufferConn) Close() error                { return nil }

func TestDesyncConnFirstWriteOnly(t *testing.T) {
	raw := &bufferConn{}
	inj := &recordingInjector{}
	conn := &desyncConn{Conn: raw, inj: inj}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte(" world")); err != nil {
		t.Fatal(err)
	}
	if inj.calls != 1 || !inj.closed {
		t.Fatalf("injector calls = %d, closed = %v", inj.calls, inj.closed)
	}
	if got := raw.buf.String(); got != "hello world" {
		t.Fatalf("written data = %q", got)
	}
}

type failingInjector struct{}

func (failingInjector) send([]byte, func([]byte) (int, error)) (int, error) {
	return 0, errors.New("no injection")
}

func (failingInjector) cancel() {}
func (failingInjector) close()  {}

func TestFailedInjectionClosesConnection(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	conn := &desyncConn{Conn: client, inj: failingInjector{}}
	if _, err := conn.Write([]byte("hello")); err == nil || !strings.Contains(err.Error(), "injection failed") {
		t.Fatalf("first write error = %v", err)
	}
	if _, err := conn.Write([]byte("retry")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("retry went out: %v", err)
	}
}

func TestWrapConnRejectsNonTCP(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if _, err := (&Config{Method: MethodDisorder}).WrapConnClient(t.Context(), client, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "direct TCP") {
		t.Fatalf("WrapConnClient error = %v", err)
	}
	if _, err := (&Config{}).WrapConnServer(t.Context(), client); err == nil {
		t.Fatal("WrapConnServer accepted a connection")
	}
}

func TestOutOfBandPrefix(t *testing.T) {
	real := []byte("abcdef")
	prefix := outOfBandPrefix(real, 2)
	if string(prefix) != "aba" {
		t.Fatalf("prefix = %q, want %q", prefix, "aba")
	}
	if string(real) != "abcdef" {
		t.Fatalf("original data was mutated: %q", real)
	}
}

func testClientHello(sni string) []byte {
	host := []byte(sni)
	sniData := make([]byte, 0, 5+len(host))
	sniData = binary.BigEndian.AppendUint16(sniData, uint16(3+len(host)))
	sniData = append(sniData, 0)
	sniData = binary.BigEndian.AppendUint16(sniData, uint16(len(host)))
	sniData = append(sniData, host...)

	extensions := binary.BigEndian.AppendUint16(nil, 0)
	extensions = binary.BigEndian.AppendUint16(extensions, uint16(len(sniData)))
	extensions = append(extensions, sniData...)
	extensions = append(extensions, 0x00, 0x15, 0x00, 0x01, 0x00) // padding after SNI

	body := make([]byte, 0, 34+8+len(extensions))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0) // session ID
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint16(body, 0xc02f)
	body = append(body, 1, 0) // compression methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)

	record := make([]byte, 9+len(body))
	record[0], record[1], record[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(record[3:], uint16(4+len(body)))
	record[5] = 0x01
	bodyLen := len(body)
	record[6], record[7], record[8] = byte(bodyLen>>16), byte(bodyLen>>8), byte(bodyLen)
	copy(record[9:], body)
	return record
}

type helloWriter struct {
	net.Conn
	bytes.Buffer
}

func (w *helloWriter) Write(p []byte) (int, error) { return w.Buffer.Write(p) }
func (w *helloWriter) Read([]byte) (int, error)    { return 0, io.EOF }
func (w *helloWriter) Close() error                { return nil }

func realClientHello(sni string) ([]byte, error) {
	recorder := &helloWriter{}
	_ = tls.Client(recorder, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		NextProtos:         []string{"http/1.1"},
	}).Handshake()
	if recorder.Len() == 0 {
		return nil, errors.New("no ClientHello produced")
	}
	return bytes.Clone(recorder.Bytes()), nil
}
