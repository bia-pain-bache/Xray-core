package desync

import (
	"encoding/binary"

	"github.com/xtls/xray-core/common/errors"
)

type sniLocation struct {
	start  int
	length int
}

// clientHelloSNI locates the server_name extension hostname in a TLS ClientHello.
func clientHelloSNI(data []byte) (sniLocation, error) {
	if len(data) < 5 || data[0] != 0x16 {
		return sniLocation{}, errors.New("desync: first write is not a TLS handshake record")
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recordLen < 4 || 5+recordLen > len(data) {
		return sniLocation{}, errors.New("desync: incomplete TLS handshake record in first write")
	}
	record := data[5 : 5+recordLen]
	if record[0] != 0x01 {
		return sniLocation{}, errors.New("desync: first write is not a TLS ClientHello")
	}
	bodyLen := int(record[1])<<16 | int(record[2])<<8 | int(record[3])
	if bodyLen > len(record)-4 {
		return sniLocation{}, errors.New("desync: incomplete TLS ClientHello in first write")
	}
	body := record[4 : 4+bodyLen]
	if len(body) < 35 {
		return sniLocation{}, errors.New("desync: truncated TLS ClientHello")
	}

	pos := 34 // version and random
	sessionIDLen := int(body[pos])
	pos++
	if pos+sessionIDLen > len(body) {
		return sniLocation{}, errors.New("desync: truncated TLS ClientHello session ID")
	}
	pos += sessionIDLen
	if pos+2 > len(body) {
		return sniLocation{}, errors.New("desync: truncated TLS ClientHello cipher suites")
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	if pos+cipherSuitesLen > len(body) {
		return sniLocation{}, errors.New("desync: truncated TLS ClientHello cipher suites")
	}
	pos += cipherSuitesLen
	if pos >= len(body) {
		return sniLocation{}, errors.New("desync: truncated TLS ClientHello compression methods")
	}
	compressionLen := int(body[pos])
	pos++
	if pos+compressionLen > len(body) {
		return sniLocation{}, errors.New("desync: truncated TLS ClientHello compression methods")
	}
	pos += compressionLen
	if pos == len(body) {
		return sniLocation{}, errors.New("desync: TLS ClientHello has no SNI extension")
	}
	if pos+2 > len(body) {
		return sniLocation{}, errors.New("desync: truncated TLS ClientHello extensions")
	}
	extensionsLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	if extensionsLen > len(body)-pos {
		return sniLocation{}, errors.New("desync: truncated TLS ClientHello extensions")
	}
	extensionsStart := 5 + 4 + pos // record header, handshake header, body offset
	extensions := body[pos : pos+extensionsLen]
	for i := 0; i < len(extensions); {
		if i+4 > len(extensions) {
			return sniLocation{}, errors.New("desync: truncated TLS ClientHello extension header")
		}
		kind := binary.BigEndian.Uint16(extensions[i:])
		length := int(binary.BigEndian.Uint16(extensions[i+2:]))
		i += 4
		if length > len(extensions)-i {
			return sniLocation{}, errors.New("desync: truncated TLS ClientHello extension data")
		}
		if kind == 0 {
			extension := extensions[i : i+length]
			if len(extension) < 2 {
				return sniLocation{}, errors.New("desync: truncated TLS SNI extension")
			}
			namesLen := int(binary.BigEndian.Uint16(extension))
			if namesLen > len(extension)-2 {
				return sniLocation{}, errors.New("desync: truncated TLS SNI server name list")
			}
			for j := 2; j < 2+namesLen; {
				if j+3 > 2+namesLen {
					return sniLocation{}, errors.New("desync: truncated TLS SNI server name")
				}
				nameType := extension[j]
				nameLen := int(binary.BigEndian.Uint16(extension[j+1:]))
				j += 3
				if nameLen > 2+namesLen-j {
					return sniLocation{}, errors.New("desync: truncated TLS SNI server name")
				}
				if nameType == 0 && nameLen > 0 {
					return sniLocation{start: extensionsStart + i + j, length: nameLen}, nil
				}
				j += nameLen
			}
			return sniLocation{}, errors.New("desync: TLS SNI extension has no host name")
		}
		i += length
	}
	return sniLocation{}, errors.New("desync: TLS ClientHello has no SNI extension")
}
