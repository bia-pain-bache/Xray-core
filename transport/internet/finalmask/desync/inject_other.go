//go:build !linux && !windows

package desync

import (
	"net"

	"github.com/xtls/xray-core/common/errors"
)

func newInjector(*net.TCPConn, string, position) (injector, error) {
	return nil, errors.New("desync is supported on Linux, Android and Windows only")
}
