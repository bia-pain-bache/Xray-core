//go:build windows

// Required OS: disorder and disoob need Windows 10 version 1703 or later for SIO_TCP_INFO.
// oob does not use it.

package desync

import (
	"syscall"
	"unsafe"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/windows"
)

const (
	sioTCPInfo          = windows.IOC_INOUT | windows.IOC_VENDOR | 39
	tcpStateEstablished = 4
)

// tcpInfoV0 mirrors TCP_INFO_v0 from mstcpip.h (Windows 10 1703 and later).
type tcpInfoV0 struct {
	State             uint32
	Mss               uint32
	ConnectionTimeMs  uint64
	TimestampsEnabled bool
	RttUs             uint32
	MinRttUs          uint32
	BytesInFlight     uint32
	Cwnd              uint32
	SndWnd            uint32
	RcvWnd            uint32
	RcvBuf            uint32
	BytesOut          uint64
	BytesIn           uint64
	BytesReordered    uint32
	BytesRetrans      uint32
	FastRetrans       uint32
	DupAcksIn         uint32
	TimeoutEpisodes   uint32
	SynRetrans        uint8
}

func ttlOption(ipv6 bool) (level, option int) {
	if ipv6 {
		return windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS
	}
	return windows.IPPROTO_IP, windows.IP_TTL
}

func getSockoptInt(fd uintptr, level, option int) (int, error) {
	return windows.GetsockoptInt(windows.Handle(fd), level, option)
}

func setSockoptInt(fd uintptr, level, option, value int) error {
	return windows.SetsockoptInt(windows.Handle(fd), level, option, value)
}

func sendOOB(raw syscall.RawConn, data []byte) error {
	var sent uint32
	var sendErr error
	err := raw.Control(func(fd uintptr) {
		buf := windows.WSABuf{Len: uint32(len(data)), Buf: &data[0]}
		// Without an OVERLAPPED the call completes before it returns.
		sendErr = windows.WSASend(windows.Handle(fd), &buf, 1, &sent, windows.MSG_OOB, nil, nil)
	})
	if err != nil {
		return err
	}
	if sendErr != nil {
		return errors.New("desync: send out-of-band byte").Base(sendErr)
	}
	if int(sent) != len(data) {
		return errors.New("desync: short out-of-band send: ", sent, " of ", len(data), " bytes")
	}
	return nil
}

// sentProbe reports whether size more bytes have been transmitted since it was created.
func sentProbe(raw syscall.RawConn, size int) (func() (bool, error), error) {
	before, err := readTCPInfo(raw)
	if err != nil {
		return nil, err
	}
	return func() (bool, error) {
		info, err := readTCPInfo(raw)
		if err != nil {
			return false, err
		}
		if info.State != tcpStateEstablished {
			return false, errors.New("desync: TCP connection closed while sending")
		}
		return info.BytesOut-before.BytesOut >= uint64(size), nil
	}, nil
}

func readTCPInfo(raw syscall.RawConn) (info tcpInfoV0, err error) {
	var ioErr error
	err = raw.Control(func(fd uintptr) {
		var version, returned uint32
		ioErr = windows.WSAIoctl(windows.Handle(fd), sioTCPInfo,
			(*byte)(unsafe.Pointer(&version)), uint32(unsafe.Sizeof(version)),
			(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)),
			&returned, nil, 0)
	})
	if err == nil && ioErr != nil {
		err = errors.New("desync: read TCP send state").Base(ioErr)
	}
	return info, err
}
