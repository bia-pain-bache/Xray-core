//go:build windows

package tun

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestExcludedDesiredRoutes(t *testing.T) {
	const luid = winipcfg.LUID(7)
	gw4 := netip.MustParseAddr("192.0.2.1")
	gw6 := netip.MustParseAddr("2001:db8::1")
	addrs := []netip.Prefix{
		netip.MustParsePrefix("104.17.147.22/32"),
		netip.MustParsePrefix("2001:db8::2/128"),
	}
	route := func(cidr string, luid winipcfg.LUID, nextHop netip.Addr) excludedRoute {
		return excludedRoute{
			prefix: netip.MustParsePrefix(cidr),
			target: excludedRouteTarget{luid: luid, nextHop: nextHop},
		}
	}
	has := func(routes map[excludedRoute]struct{}, want excludedRoute) bool {
		_, ok := routes[want]
		return ok
	}

	both := excludedDesiredRoutes(luid, gw4, gw6, addrs)
	if len(both) != 2 ||
		!has(both, route("104.17.147.22/32", luid, gw4)) ||
		!has(both, route("2001:db8::2/128", luid, gw6)) {
		t.Errorf("both gateways: got %v", both)
	}

	only4 := excludedDesiredRoutes(luid, gw4, netip.Addr{}, addrs)
	if len(only4) != 1 || !has(only4, route("104.17.147.22/32", luid, gw4)) {
		t.Errorf("IPv4 only: got %v, want only the IPv4 route", only4)
	}

	only6 := excludedDesiredRoutes(luid, netip.Addr{}, gw6, addrs)
	if len(only6) != 1 || !has(only6, route("2001:db8::2/128", luid, gw6)) {
		t.Errorf("IPv6 only: got %v, want only the IPv6 route", only6)
	}

	if routes := excludedDesiredRoutes(0, gw4, gw6, addrs); len(routes) != 0 {
		t.Errorf("no interface: got %v, want none", routes)
	}
	if routes := excludedDesiredRoutes(luid, netip.Addr{}, netip.Addr{}, addrs); len(routes) != 0 {
		t.Errorf("no gateways: got %v, want none", routes)
	}
}

func TestDefaultGateways(t *testing.T) {
	const luid = winipcfg.LUID(9)
	row := func(interfaceLUID winipcfg.LUID, destination, nextHop string, metric uint32) winipcfg.MibIPforwardRow2 {
		t.Helper()
		var row winipcfg.MibIPforwardRow2
		if err := row.DestinationPrefix.SetPrefix(netip.MustParsePrefix(destination)); err != nil {
			t.Fatal(err)
		}
		if err := row.NextHop.SetAddr(netip.MustParseAddr(nextHop)); err != nil {
			t.Fatal(err)
		}
		row.InterfaceLUID = interfaceLUID
		row.Metric = metric
		return row
	}

	routes := []winipcfg.MibIPforwardRow2{
		row(luid, "0.0.0.0/0", "192.0.2.1", 10),
		row(luid, "0.0.0.0/0", "192.0.2.2", 5),
		row(winipcfg.LUID(10), "0.0.0.0/0", "198.51.100.1", 0),
		row(luid, "10.0.0.0/8", "192.0.2.3", 0),
		row(luid, "::/0", "2001:db8::2", 20),
		row(luid, "::/0", "2001:db8::1", 20),
		row(luid, "2001:db8:1::/48", "2001:db8::3", 0),
	}
	gw4, gw6 := defaultGateways(luid, routes, 100, 200)
	if got, want := gw4, netip.MustParseAddr("192.0.2.2"); got != want {
		t.Errorf("IPv4 gateway = %v, want %v", got, want)
	}
	// Equal metrics fall back to the lower next hop, keeping the selection
	// stable across calls.
	if got, want := gw6, netip.MustParseAddr("2001:db8::1"); got != want {
		t.Errorf("IPv6 gateway = %v, want %v", got, want)
	}

	// An on-link default route, as on PPPoE, has an unspecified next hop.
	onLink4, onLink6 := defaultGateways(luid, []winipcfg.MibIPforwardRow2{
		row(luid, "0.0.0.0/0", "0.0.0.0", 0),
		row(luid, "::/0", "::", 0),
	}, 0, 0)
	if onLink4 != netip.IPv4Unspecified() || onLink6 != netip.IPv6Unspecified() {
		t.Errorf("on-link next hops = %v, %v", onLink4, onLink6)
	}
}

func TestExcludedRouteManagerHandles(t *testing.T) {
	manager := newExcludedRouteManager([]netip.Prefix{
		netip.MustParsePrefix("104.17.147.22/32"),
		netip.MustParsePrefix("2001:db8::2/128"),
	})
	for _, c := range []struct {
		prefix string
		want   bool
	}{
		{"0.0.0.0/0", true},
		{"::/0", true},
		{"104.17.147.22/32", true},
		{"2001:db8::2/128", true},
		{"104.17.147.0/24", false},
		{"198.51.100.1/32", false},
	} {
		if got := manager.Handles(netip.MustParsePrefix(c.prefix)); got != c.want {
			t.Errorf("Handles(%s) = %v, want %v", c.prefix, got, c.want)
		}
	}
}
