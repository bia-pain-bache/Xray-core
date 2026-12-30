package noise

import "net"

// SendNoise sends the configured noise to addr right away, for masks that decide themselves when
// it is due. Kept in its own file so upstream updates don't conflict with it.
func (c *noiseConn) SendNoise(addr net.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sendNoise(addr)
}
