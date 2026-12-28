package snispoof

import (
	"bytes"
	"encoding/binary"
	"net/netip"

	"github.com/xtls/xray-core/common/errors"
)

const (
	ackBackshift = 0x7fff
	timestampAge = 3600000 // how far in the past a wrong-timestamp fake is
)

// sum adds b to an Internet checksum in progress.
func sum(acc uint32, b []byte) uint32 {
	for ; len(b) > 1; b = b[2:] {
		acc += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		acc += uint32(b[0]) << 8
	}
	return acc
}

func fold(acc uint32) uint16 {
	for acc > 0xffff {
		acc = acc>>16 + acc&0xffff
	}
	return ^uint16(acc)
}

// buildPacket returns the IP packet of the fake ClientHello. The sequence and acknowledgment
// numbers are taken from the first real ClientHello packet (Windows) or socket state (Linux).
func buildPacket(method string, ttl uint8, src, dst netip.AddrPort, seq, ack, timestamp uint32, tcpOptions, payload []byte) ([]byte, error) {
	var options []byte
	switch method {
	case MethodWrongSequence:
		seq -= uint32(len(payload))
	case MethodWrongChecksum:
	case MethodWrongAck:
		ack -= ackBackshift
	case MethodWrongMD5:
		options = make([]byte, 20)
		options[0], options[1] = 19, 18
	case MethodWrongTimestamp:
		options = staleTimestampOptions(timestamp, tcpOptions)
	case MethodWrongTTL:
	default:
		return nil, errors.New("unknown method ", method)
	}

	ipLen := 20
	if src.Addr().Is6() {
		ipLen = 40
	}
	tcpHeaderLen := 20 + len(options)
	packet := make([]byte, ipLen+tcpHeaderLen+len(payload))
	ip, tcp := packet[:ipLen], packet[ipLen:]
	binary.BigEndian.PutUint16(tcp[0:], src.Port())
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12] = byte(tcpHeaderLen/4) << 4
	tcp[13] = 0x18 // PSH, ACK
	binary.BigEndian.PutUint16(tcp[14:], 0xffff)
	copy(tcp[20:], options)
	copy(tcp[tcpHeaderLen:], payload)

	from, to := src.Addr().AsSlice(), dst.Addr().AsSlice()
	pseudo := sum(sum(uint32(6+len(tcp)), from), to)
	checksum := fold(sum(pseudo, tcp))
	if method == MethodWrongChecksum {
		checksum = ^checksum
	}
	binary.BigEndian.PutUint16(tcp[16:], checksum)

	if src.Addr().Is4() {
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(len(packet)))
		ip[8], ip[9] = 64, 6 // TTL, TCP
		if method == MethodWrongTTL {
			ip[8] = ttl
		}
		copy(ip[12:], from)
		copy(ip[16:], to)
		binary.BigEndian.PutUint16(ip[10:], fold(sum(0, ip)))
	} else {
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:], uint16(len(tcp)))
		ip[6], ip[7] = 6, 64 // TCP, hop limit
		if method == MethodWrongTTL {
			ip[7] = ttl
		}
		copy(ip[8:], from)
		copy(ip[24:], to)
	}
	return packet, nil
}

// timestampOffset returns where TSval starts in a TCP option list, or -1 without a Timestamp option.
func timestampOffset(options []byte) int {
	for i := 0; i+1 < len(options) && options[i] != 0; {
		if options[i] == 1 { // NOP, the only option without a length
			i++
			continue
		}
		n := int(options[i+1])
		if n < 2 || i+n > len(options) {
			break
		}
		if options[i] == 8 && n == 10 {
			return i + 2
		}
		i += n
	}
	return -1
}

func readTimestamp(options []byte) (uint32, bool) {
	at := timestampOffset(options)
	if at < 0 {
		return 0, false
	}
	return binary.BigEndian.Uint32(options[at:]), true
}

// staleTimestampOptions returns a copy of the captured options with an old TSval. Without a
// Timestamp option to change, it returns one alone, padded to 12 bytes.
func staleTimestampOptions(now uint32, captured []byte) []byte {
	options := bytes.Clone(captured)
	at := timestampOffset(options)
	if at < 0 {
		options = []byte{8, 10, 11: 0}
		at = 2
	}
	binary.BigEndian.PutUint32(options[at:], now-min(now, timestampAge))
	return options
}
