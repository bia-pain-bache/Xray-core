//go:build !android && !(linux && !android) && !(windows && amd64)

package snispoof

import (
	"net"

	"github.com/xtls/xray-core/common/errors"
)

func newInjector(*net.TCPConn, string, uint8, string) (injector, error) {
	return nil, errors.New("sni-spoof is supported on Linux and Windows amd64 only")
}
