//go:build windows && amd64

package snispoof

import (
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
	divertProcs = []string{"WinDivertOpen", "WinDivertRecv", "WinDivertSend", "WinDivertShutdown", "WinDivertClose"}
)

const (
	procOpen = iota
	procRecv
	procSend
	procShutdown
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

	shutdownRecv = 1
	captureWait  = 2 * time.Second
)

// windowsInjector holds the first data packet of the connection, then sends the fake with its
// sequence numbers ahead of it.
type windowsInjector struct {
	method   string
	ttl      uint8
	src, dst netip.AddrPort
	handle   uintptr
}

func newInjector(conn *net.TCPConn, method string, ttl uint8, _ string) (injector, error) {
	d := divert()
	if d.err != nil {
		return nil, errors.New("load WinDivert.dll").Base(d.err)
	}
	src, dst := endpoints(conn)
	ip := "ip"
	if src.Addr().Is6() {
		ip = "ipv6"
	}
	filter, err := windows.BytePtrFromString(fmt.Sprintf(
		"outbound and tcp.PayloadLength > 0 and %[1]s.SrcAddr == %[2]s and %[1]s.DstAddr == %[3]s and tcp.SrcPort == %[4]d and tcp.DstPort == %[5]d",
		ip, src.Addr(), dst.Addr(), src.Port(), dst.Port()))
	if err != nil {
		return nil, err
	}
	// Network layer, default priority, no flags.
	handle, _, errno := d.procs[procOpen].Call(uintptr(unsafe.Pointer(filter)), 0, 0, 0)
	if windows.Handle(handle) == windows.InvalidHandle {
		return nil, errors.New("open WinDivert (needs administrator)").Base(errno)
	}
	return &windowsInjector{method: method, ttl: ttl, src: src, dst: dst, handle: handle}, nil
}

// Pointers are converted in the argument lists of Proc.Call, which keeps them valid.
func result(ok, _ uintptr, errno error) error {
	if ok == 0 {
		return errno
	}
	return nil
}

func (i *windowsInjector) recv(buf []byte, addr *divertAddress) ([]byte, error) {
	var n uint32
	err := result(divert().procs[procRecv].Call(i.handle, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(addr))))
	return buf[:n], err
}

func (i *windowsInjector) inject(packet []byte, addr *divertAddress) error {
	return result(divert().procs[procSend].Call(i.handle, uintptr(unsafe.Pointer(&packet[0])), uintptr(len(packet)),
		0, uintptr(unsafe.Pointer(addr))))
}

func (i *windowsInjector) stopRecv() {
	divert().procs[procShutdown].Call(i.handle, shutdownRecv)
}

func (i *windowsInjector) send(fake, real []byte, write func([]byte) (int, error)) (int, error) {
	// The handle is already open, so the driver queues what write sends.
	n, err := write(real)
	if err != nil {
		return n, err
	}
	timer := time.AfterFunc(captureWait, i.stopRecv)
	defer timer.Stop()

	buf := make([]byte, 0xffff+40)
	var addr divertAddress
	real, err = i.recv(buf, &addr)
	if err != nil {
		return n, errors.New("the first data packet was not captured").Base(err)
	}
	err = i.sendFake(fake, real, addr)
	// The real packet goes out even if the fake failed.
	if sendErr := i.inject(real, &addr); err == nil {
		err = sendErr
	}
	i.drain(buf)
	return n, err
}

func (i *windowsInjector) sendFake(fake, real []byte, addr divertAddress) error {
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
		binary.BigEndian.Uint32(tcp[4:]), binary.BigEndian.Uint32(tcp[8:]), timestamp, tcp[20:tcpHeaderLen], fake)
	if err != nil {
		return err
	}
	// Keeps the driver from recomputing the checksums.
	addr.Flags |= ipChecksumValid | tcpChecksumValid
	return i.inject(packet, &addr)
}

// drain releases what else was queued: closing the handle would drop it.
func (i *windowsInjector) drain(buf []byte) {
	i.stopRecv()
	for {
		var addr divertAddress
		packet, err := i.recv(buf, &addr)
		if err != nil || i.inject(packet, &addr) != nil {
			return
		}
	}
}

func (i *windowsInjector) close()  { divert().procs[procClose].Call(i.handle) }
func (i *windowsInjector) cancel() {}
