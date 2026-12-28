package desync

import (
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

type desyncConn struct {
	net.Conn
	mu     sync.Mutex
	inj    injector // nil once the first write was handled or the connection was closed
	cancel func()
}

func (c *desyncConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inj == nil || len(b) == 0 {
		return c.Conn.Write(b)
	}
	n, err := c.inj.send(b, c.Conn.Write)
	c.release()
	if err != nil {
		// Nothing more may go out on a connection whose first write was not handled.
		c.Conn.Close()
		return n, errors.New("desync: injection failed").Base(err)
	}
	return n, nil
}

func (c *desyncConn) release() {
	if c.inj != nil {
		c.inj.close()
		c.inj = nil
	}
}

func (c *desyncConn) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	err := c.Conn.Close() // first, so that a blocked Write returns
	c.mu.Lock()
	defer c.mu.Unlock()
	c.release()
	return err
}
