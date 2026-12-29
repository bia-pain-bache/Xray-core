//go:build windows

package tun

import (
	"context"
	go_errors "errors"
	"net/netip"
	"slices"
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// excludedRouteTarget is the physical interface and gateway an excluded IP is
// routed through.
type excludedRouteTarget struct {
	luid    winipcfg.LUID
	nextHop netip.Addr
}

// excludedRoute is one host route managed by an excludedRouteManager.
type excludedRoute struct {
	prefix netip.Prefix
	target excludedRouteTarget
}

type excludedRouteKey struct {
	luid     winipcfg.LUID
	gateway4 netip.Addr
	gateway6 netip.Addr
}

// excludedRouteManager routes ipsExcluded through the main physical interface.
// WinDivert reinjects the original packets without the socket's interface
// binding, so without these host routes they would follow the TUN's default
// route back into the TUN.
type excludedRouteManager struct {
	sync.Mutex

	prefixes     []netip.Prefix // host prefixes
	owned        map[excludedRoute]struct{}
	key          excludedRouteKey
	staleCleaned bool
}

func newExcludedRouteManager(prefixes []netip.Prefix) *excludedRouteManager {
	return &excludedRouteManager{
		prefixes: prefixes,
		owned:    make(map[excludedRoute]struct{}),
	}
}

// Handles reports whether a route notification can affect the routes managed
// here: a default route may change the main interface or its gateway, and a
// host route may be one of ours.
func (m *excludedRouteManager) Handles(prefix netip.Prefix) bool {
	return !prefix.IsValid() || prefix.Bits() == 0 || slices.Contains(m.prefixes, prefix)
}

func (m *excludedRouteManager) Reconcile(force bool) error {
	m.Lock()
	defer m.Unlock()
	return m.reconcileLocked(force)
}

func (m *excludedRouteManager) reconcileLocked(force bool) error {
	if len(m.prefixes) == 0 {
		return nil
	}
	luid, gateway4, gateway6 := mainInterfaceTarget()
	key := excludedRouteKey{luid: luid, gateway4: gateway4, gateway6: gateway6}
	keyChanged := key != m.key
	m.key = key

	if !m.staleCleaned {
		cleanupStaleExcludedRoutes(m.prefixes)
		m.staleCleaned = true
	}

	desired := excludedDesiredRoutes(luid, gateway4, gateway6, m.prefixes)

	for route := range m.owned {
		if _, ok := desired[route]; ok {
			continue
		}
		if err := deleteExcludedRoute(route.target.luid, route.prefix, route.target.nextHop); err != nil {
			errors.LogWarningInner(context.Background(), err, "[tun] unable to remove excluded IP route ", route.prefix, " via ", route.target.nextHop)
			continue
		}
		delete(m.owned, route)
	}

	var firstErr error
	installed := 0
	for route := range desired {
		if _, ok := m.owned[route]; ok {
			installed++
			continue
		}
		err := addExcludedRoute(route.target.luid, route.prefix, route.target.nextHop)
		if err == nil || go_errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			m.owned[route] = struct{}{}
			installed++
			continue
		}
		errors.LogWarningInner(context.Background(), err, "[tun] unable to add excluded IP route ", route.prefix, " via ", route.target.nextHop)
		if firstErr == nil {
			firstErr = err
		}
	}

	if len(desired) == 0 && (force || keyChanged) {
		err := errors.New("no excluded IP has a route through the physical interface")
		if force {
			return err
		}
		errors.LogWarning(context.Background(), "[tun] ", err)
	}
	if force && len(desired) > 0 && installed == 0 && firstErr != nil {
		return errors.New("unable to add excluded IP routes").Base(firstErr)
	}
	return nil
}

// excludedDesiredRoutes returns the host routes that must exist for prefixes
// through luid. Those of a family without a default route on the interface are
// skipped.
func excludedDesiredRoutes(luid winipcfg.LUID, gateway4, gateway6 netip.Addr, prefixes []netip.Prefix) map[excludedRoute]struct{} {
	desired := make(map[excludedRoute]struct{})
	if luid == 0 {
		return desired
	}
	for _, prefix := range prefixes {
		gateway := gateway4
		if prefix.Addr().Is6() {
			gateway = gateway6
		}
		if gateway.IsValid() {
			desired[excludedRoute{prefix: prefix, target: excludedRouteTarget{luid: luid, nextHop: gateway}}] = struct{}{}
		}
	}
	return desired
}

func (m *excludedRouteManager) Close() {
	m.Lock()
	defer m.Unlock()
	for route := range m.owned {
		if err := deleteExcludedRoute(route.target.luid, route.prefix, route.target.nextHop); err != nil {
			errors.LogWarningInner(context.Background(), err, "[tun] unable to remove excluded IP route ", route.prefix, " via ", route.target.nextHop)
		}
	}
	m.owned = make(map[excludedRoute]struct{})
}

// mainInterfaceTarget returns the selected physical interface and its default
// next hops for IPv4 and IPv6, if it has them.
func mainInterfaceTarget() (winipcfg.LUID, netip.Addr, netip.Addr) {
	if updater == nil {
		return 0, netip.Addr{}, netip.Addr{}
	}
	iface := updater.Get()
	if iface == nil {
		return 0, netip.Addr{}, netip.Addr{}
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
	if err != nil {
		errors.LogWarningInner(context.Background(), err, "[tun] unable to get the interface LUID for excluded IP routing")
		return 0, netip.Addr{}, netip.Addr{}
	}
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		errors.LogWarningInner(context.Background(), err, "[tun] unable to read routes for excluded IP routing")
		return luid, netip.Addr{}, netip.Addr{}
	}
	var interfaceMetric4, interfaceMetric6 uint32
	if row, err := luid.IPInterface(windows.AF_INET); err == nil {
		interfaceMetric4 = row.Metric
	}
	if row, err := luid.IPInterface(windows.AF_INET6); err == nil {
		interfaceMetric6 = row.Metric
	}
	gateway4, gateway6 := defaultGateways(luid, routes, interfaceMetric4, interfaceMetric6)
	return luid, gateway4, gateway6
}

// defaultGateways picks the next hops of the lowest-metric IPv4 and IPv6
// default routes of luid. An on-link one, as on PPPoE, has the unspecified
// address as next hop. A family without a default route gets an invalid one.
func defaultGateways(luid winipcfg.LUID, routes []winipcfg.MibIPforwardRow2, interfaceMetric4, interfaceMetric6 uint32) (netip.Addr, netip.Addr) {
	var gateway4, gateway6 netip.Addr
	metric4, metric6 := ^uint32(0), ^uint32(0)
	for i := range routes {
		row := &routes[i]
		if row.InterfaceLUID != luid {
			continue
		}
		prefix := row.DestinationPrefix.Prefix()
		if !prefix.IsValid() || prefix.Bits() != 0 {
			continue
		}
		nextHop := row.NextHop.Addr().Unmap()
		if !nextHop.IsValid() {
			continue
		}
		if prefix.Addr().Is4() {
			if !nextHop.Is4() {
				continue
			}
			metric := row.Metric + interfaceMetric4
			if !gateway4.IsValid() || metric < metric4 || (metric == metric4 && nextHop.Compare(gateway4) < 0) {
				gateway4 = nextHop
				metric4 = metric
			}
		} else if prefix.Addr().Is6() {
			if !nextHop.Is6() || nextHop.Is4In6() {
				continue
			}
			metric := row.Metric + interfaceMetric6
			if !gateway6.IsValid() || metric < metric6 || (metric == metric6 && nextHop.Compare(gateway6) < 0) {
				gateway6 = nextHop
				metric6 = metric
			}
		}
	}
	return gateway4, gateway6
}

func addExcludedRoute(luid winipcfg.LUID, prefix netip.Prefix, nextHop netip.Addr) error {
	return luid.AddRoute(prefix, nextHop, 0)
}

func deleteExcludedRoute(luid winipcfg.LUID, prefix netip.Prefix, nextHop netip.Addr) error {
	err := luid.DeleteRoute(prefix, nextHop)
	if go_errors.Is(err, windows.ERROR_NOT_FOUND) {
		return nil
	}
	return err
}

// cleanupStaleExcludedRoutes removes host routes for the excluded addresses
// left by a previous process that did not shut down cleanly. Only routes like
// the ones added here, static with metric 0, are removed.
func cleanupStaleExcludedRoutes(prefixes []netip.Prefix) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		errors.LogWarningInner(context.Background(), err, "[tun] unable to read routes to clean stale excluded IP routes")
		return
	}
	for i := range routes {
		row := &routes[i]
		prefix := row.DestinationPrefix.Prefix()
		if row.Metric != 0 || row.Protocol != winipcfg.RouteProtocolNetMgmt || !slices.Contains(prefixes, prefix) {
			continue
		}
		if err := row.Delete(); err != nil && !go_errors.Is(err, windows.ERROR_NOT_FOUND) {
			errors.LogWarningInner(context.Background(), err, "[tun] unable to remove stale excluded IP route ", prefix)
		}
	}
}
