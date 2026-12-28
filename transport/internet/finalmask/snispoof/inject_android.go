//go:build android

package snispoof

import (
	"net"

	"github.com/xtls/xray-core/common/errors"
)

func newInjector(conn *net.TCPConn, method string, ttl uint8, sni string) (injector, error) {
	if method != MethodWrongTTL {
		return nil, errors.New("sni-spoof on Android supports wrong-ttl only")
	}
	return newWrongTTLInjector(conn, ttl, sni), nil
}
