package snispoof

import (
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

type spoofConn struct {
	net.Conn
	mu     sync.Mutex
	inj    injector // nil once the fake is sent or the connection is closed
	fake   []byte
	cancel func()
}

func (c *spoofConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inj == nil || len(b) == 0 {
		return c.Conn.Write(b)
	}
	n, err := c.inj.send(c.fake, b, c.Conn.Write)
	c.release()
	if err != nil {
		// Nothing more may go out on a connection that was not spoofed.
		c.Conn.Close()
		return n, errors.New("sni-spoof: injection failed").Base(err)
	}
	return n, nil
}

func (c *spoofConn) release() {
	if c.inj != nil {
		c.inj.close()
		c.inj = nil
	}
}

func (c *spoofConn) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	err := c.Conn.Close() // first, so that a blocked Write returns
	c.mu.Lock()
	defer c.mu.Unlock()
	c.release()
	return err
}
