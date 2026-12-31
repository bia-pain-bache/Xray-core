//go:build linux || (windows && amd64)

package snispoof

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	maxProbeTTL   = 32
	probeTimeout  = 1500 * time.Millisecond // leaves room for one SYN retransmit
	probeGrace    = 200 * time.Millisecond
	ttlLifetime   = 10 * time.Minute
	retryLifetime = time.Minute
)

// ttlKey includes the source address, so that a network change probes again.
type ttlKey struct {
	src netip.Addr
	dst netip.AddrPort
}

type ttlEntry struct {
	mu      sync.Mutex
	ttl     uint8
	expires time.Time
}

var ttlCache sync.Map // ttlKey -> *ttlEntry

func ttlKeyOf(conn *net.TCPConn) ttlKey {
	src, dst := endpoints(conn)
	return ttlKey{src: src.Addr(), dst: dst}
}

// autoTTL returns one hop less than the distance to the server of conn, or DefaultTTL
// if that distance cannot be measured.
func autoTTL(conn *net.TCPConn) uint8 {
	key := ttlKeyOf(conn)
	value, _ := ttlCache.LoadOrStore(key, &ttlEntry{})
	entry := value.(*ttlEntry)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if time.Now().Before(entry.expires) {
		return entry.ttl
	}

	distance, err := probeDistance(conn)
	if err != nil || distance < 2 {
		errors.LogWarningInner(context.Background(), err, "sni-spoof: no usable distance to ", key.dst, " (", distance, "), using ttl ", DefaultTTL)
		entry.ttl, entry.expires = DefaultTTL, time.Now().Add(retryLifetime)
		return entry.ttl
	}
	entry.ttl, entry.expires = uint8(distance-1), time.Now().Add(ttlLifetime)
	errors.LogInfo(context.Background(), "sni-spoof: ", key.dst, " is ", distance, " hops away, using ttl ", entry.ttl)
	return entry.ttl
}

func forgetTTL(conn *net.TCPConn) { ttlCache.Delete(ttlKeyOf(conn)) }

// probeDistance returns the lowest TTL with which a TCP handshake with the server of conn
// completes. The probes take the same route as conn.
func probeDistance(conn *net.TCPConn) (int, error) {
	src, dst := endpoints(conn)
	setOptions, err := probeOptions(conn)
	if err != nil {
		return 0, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	results := make(chan int, maxProbeTTL) // the TTL of a successful probe, else 0
	for ttl := 1; ttl <= maxProbeTTL; ttl++ {
		dialer := net.Dialer{
			LocalAddr: &net.TCPAddr{IP: src.Addr().AsSlice()},
			Control: func(network, address string, c syscall.RawConn) error {
				// Controllers protect sockets from the VPN on Android.
				internet.ControllersLock.Lock()
				controllers := slices.Clone(internet.Controllers)
				internet.ControllersLock.Unlock()
				for _, controller := range controllers {
					if err := controller(network, address, c); err != nil {
						return err
					}
				}
				var sockErr error
				if err := c.Control(func(fd uintptr) {
					sockErr = setOptions(fd, ttl)
				}); err != nil {
					return err
				}
				return sockErr
			},
		}
		go func() {
			probe, err := dialer.DialContext(ctx, "tcp", dst.String())
			if err != nil {
				results <- 0
				return
			}
			probe.Close()
			results <- ttl
		}()
	}

	best := 0
	var grace <-chan time.Time
	for pending := maxProbeTTL; pending > 0; {
		select {
		case ttl := <-results:
			pending--
			if ttl == 0 {
				continue
			}
			if best == 0 {
				grace = time.After(probeGrace)
			}
			if best == 0 || ttl < best {
				best = ttl
			}
		case <-grace:
			cancel()
		}
	}
	if best == 0 {
		return 0, errors.New("no TTL probe connected")
	}
	return best, nil
}
