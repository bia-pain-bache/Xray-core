//go:build windows && amd64

package snispoof

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/windows"
)

// The WinDivert 2.2 API, from WinDivert.dll next to the executable. WinDivert64.sys sits beside it.
var (
	divert      = sync.OnceValue(loadDivert)
	divertProcs = []string{"WinDivertOpen", "WinDivertRecv", "WinDivertSend", "WinDivertClose"}
)

const (
	procOpen = iota
	procRecv
	procSend
	procClose
)

type divertDLL struct {
	procs []*windows.LazyProc
	err   error
}

func loadDivert() divertDLL {
	exe, err := os.Executable()
	if err != nil {
		return divertDLL{err: err}
	}
	// A full path, so that no other WinDivert.dll is picked up by an elevated process.
	dll := windows.NewLazyDLL(filepath.Join(filepath.Dir(exe), "WinDivert.dll"))
	d := divertDLL{}
	for _, name := range divertProcs {
		proc := dll.NewProc(name)
		if err := proc.Find(); err != nil {
			return divertDLL{err: err}
		}
		d.procs = append(d.procs, proc)
	}
	return d
}

// divertAddress is WINDIVERT_ADDRESS.
type divertAddress struct {
	Timestamp int64
	Flags     uint32
	_         uint32
	_         [64]byte
}

const (
	ipChecksumValid  = 1 << 21
	tcpChecksumValid = 1 << 22

	captureWait = 2 * time.Second
)

// divertHandle diverts the data packets of all connections to one server. It is opened once and
// kept for the life of the process: opening and closing a handle for each connection is suspected
// of crashing the driver. Only its receive loop uses the handle after that.
type divertHandle struct {
	handle uintptr
	dst    netip.AddrPort

	mu    sync.Mutex
	flows map[netip.AddrPort]*windowsInjector // by source, waiting for their first data packet
}

var (
	handlesMu sync.Mutex
	handles   = map[netip.AddrPort]*divertHandle{}
)

func openHandle(dst netip.AddrPort) (*divertHandle, error) {
	handlesMu.Lock()
	defer handlesMu.Unlock()
	if h := handles[dst]; h != nil {
		return h, nil
	}
	d := divert()
	if d.err != nil {
		return nil, errors.New("load WinDivert.dll").Base(d.err)
	}
	ip := "ip"
	if dst.Addr().Is6() {
		ip = "ipv6"
	}
	filter, err := windows.BytePtrFromString(fmt.Sprintf(
		"outbound and tcp.PayloadLength > 0 and %s.DstAddr == %s and tcp.DstPort == %d",
		ip, dst.Addr(), dst.Port()))
	if err != nil {
		return nil, err
	}
	// Network layer, default priority, no flags.
	handle, _, errno := d.procs[procOpen].Call(uintptr(unsafe.Pointer(filter)), 0, 0, 0)
	if windows.Handle(handle) == windows.InvalidHandle {
		return nil, errors.New("open WinDivert (needs administrator)").Base(errno)
	}
	h := &divertHandle{handle: handle, dst: dst, flows: map[netip.AddrPort]*windowsInjector{}}
	handles[dst] = h
	go h.run()
	return h, nil
}

// run reinjects every diverted packet in order, with the fake ahead of the first of a waiting flow.
func (h *divertHandle) run() {
	buf := make([]byte, 0xffff+40)
	for {
		var addr divertAddress
		packet, err := h.recv(buf, &addr)
		if err != nil {
			errors.LogWarningInner(context.Background(), err, "sni-spoof: receive from WinDivert")
			break
		}
		var flow *windowsInjector
		if src, ok := packetSource(packet); ok {
			flow = h.take(src)
		}
		if flow == nil {
			// A failed send is a lost packet, which TCP sends again.
			_ = h.inject(packet, &addr)
			continue
		}
		err = flow.sendFake(packet, addr)
		// The real packet goes out even if the fake failed.
		if sendErr := h.inject(packet, &addr); err == nil {
			err = sendErr
		}
		flow.result <- err
	}
	handlesMu.Lock()
	defer handlesMu.Unlock()
	delete(handles, h.dst)
	divert().procs[procClose].Call(h.handle)
}

// take removes and returns the flow waiting on src, if any.
func (h *divertHandle) take(src netip.AddrPort) *windowsInjector {
	h.mu.Lock()
	defer h.mu.Unlock()
	flow := h.flows[src]
	delete(h.flows, src)
	return flow
}

func packetSource(packet []byte) (netip.AddrPort, bool) {
	var addr netip.Addr
	var header int
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		addr, header = netip.AddrFrom4([4]byte(packet[12:16])), int(packet[0]&0x0f)*4
	case len(packet) >= 40 && packet[0]>>4 == 6:
		addr, header = netip.AddrFrom16([16]byte(packet[8:24])), 40
	default:
		return netip.AddrPort{}, false
	}
	if len(packet) < header+2 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(packet[header:])), true
}

// windowsInjector waits for the handle to see the first data packet of its connection and to send
// the fake with its sequence numbers ahead of it.
type windowsInjector struct {
	method     string
	ttl        uint8
	src, dst   netip.AddrPort
	handle     *divertHandle
	fake       []byte
	result     chan error
	done       chan struct{}
	cancelOnce sync.Once
}

func newInjector(conn *net.TCPConn, method string, ttl uint8, _ string) (injector, error) {
	src, dst := endpoints(conn)
	h, err := openHandle(dst)
	if err != nil {
		return nil, err
	}
	if method == MethodWrongTTL && ttl == 0 {
		ttl = autoTTL(conn)
	}
	return &windowsInjector{method: method, ttl: ttl, src: src, dst: dst, handle: h,
		result: make(chan error, 1), done: make(chan struct{})}, nil
}

// Pointers are converted in the argument lists of Proc.Call, which keeps them valid.
func result(ok, _ uintptr, errno error) error {
	if ok == 0 {
		return errno
	}
	return nil
}

func (h *divertHandle) recv(buf []byte, addr *divertAddress) ([]byte, error) {
	var n uint32
	err := result(divert().procs[procRecv].Call(h.handle, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(addr))))
	return buf[:n], err
}

func (h *divertHandle) inject(packet []byte, addr *divertAddress) error {
	return result(divert().procs[procSend].Call(h.handle, uintptr(unsafe.Pointer(&packet[0])), uintptr(len(packet)),
		0, uintptr(unsafe.Pointer(addr))))
}

func (i *windowsInjector) send(fake, real []byte, write func([]byte) (int, error)) (int, error) {
	// Registered before write, so that the receive loop knows the packet when it comes.
	i.fake = fake
	h := i.handle
	h.mu.Lock()
	h.flows[i.src] = i
	h.mu.Unlock()
	n, err := write(real)
	if err != nil {
		return n, err
	}
	timer := time.NewTimer(captureWait)
	defer timer.Stop()
	select {
	case err = <-i.result:
		return n, err
	case <-i.done:
		return n, net.ErrClosed
	case <-timer.C:
		return n, errors.New("the first data packet was not captured")
	}
}

func (i *windowsInjector) sendFake(real []byte, addr divertAddress) error {
	header := 40
	if i.src.Addr().Is4() {
		header = int(real[0]&0x0f) * 4
	}
	if len(real) < header+20 {
		return errors.New("captured packet is too short")
	}
	tcp := real[header:]
	tcpHeaderLen := int(tcp[12]>>4) * 4
	if tcpHeaderLen < 20 || len(tcp) < tcpHeaderLen {
		return errors.New("captured TCP header is invalid")
	}
	var timestamp uint32
	if i.method == MethodWrongTimestamp {
		timestamp, _ = readTimestamp(tcp[20:tcpHeaderLen])
	}
	packet, err := buildPacket(i.method, i.ttl, i.src, i.dst,
		binary.BigEndian.Uint32(tcp[4:]), binary.BigEndian.Uint32(tcp[8:]), timestamp, tcp[20:tcpHeaderLen], i.fake)
	if err != nil {
		return err
	}
	// Keeps the driver from recomputing the checksums.
	addr.Flags |= ipChecksumValid | tcpChecksumValid
	return i.handle.inject(packet, &addr)
}

func (i *windowsInjector) close()  { i.handle.take(i.src) }
func (i *windowsInjector) cancel() { i.cancelOnce.Do(func() { close(i.done) }) }
