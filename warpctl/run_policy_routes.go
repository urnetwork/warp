package main

// The routes an lb unit keeps in its interface's policy table
// (initRoutingTable). The reconcile runs every 30 s and used to write every
// route with `ip route replace` each time. It now lists the table once per
// address family and writes only the routes not already in place, so on a
// converged host it writes none. A listing is read strictly: a route counts as
// in place only when everything its line prints is what the replace writes.
// Anything else, or anything not understood, is written as before.

import (
	"net/netip"
	"strings"
)

// One route of the policy table, as
// `ip route replace <destination> [via <gateway>] dev <device> [src <source>] table <table>`
// writes it. An empty gateway or source is left out.
type policyRoute struct {
	// "default", or a prefix
	destination string
	gateway     string
	device      string
	source      string
}

// The `ip` arguments that write the route into table tableNumber.
func (self policyRoute) replaceArgs(tableNumber string) []string {
	args := []string{"route", "replace", self.destination}
	if self.gateway != "" {
		args = append(args, "via", self.gateway)
	}
	args = append(args, "dev", self.device)
	if self.source != "" {
		args = append(args, "src", self.source)
	}
	return append(args, "table", tableNumber)
}

// Whether an `ip route show table <table>` listing of the family has the route
// as replace writes it.
func policyRouteListed(listing string, route policyRoute, ipv6 bool) bool {
	for _, line := range strings.Split(listing, "\n") {
		if policyRouteLineMatches(strings.Fields(line), route, ipv6) {
			return true
		}
	}
	return false
}

// Whether one listed route is the route as replace writes it. ip prints a
// route's destination and then attribute pairs. It leaves out what replace
// writes without being told: proto boot, scope global, an ipv4 metric of 0.
// It prints scope link, which ip gives an ipv4 route with no gateway, and an
// ipv6 route's metric 1024 and pref medium, which the kernel gives it. Any
// other attribute, or a flag such as linkdown or onlink, is a route replace
// would change, or one this does not know.
func policyRouteLineMatches(fields []string, route policyRoute, ipv6 bool) bool {
	if len(fields) == 0 || !samePolicyRouteDestination(fields[0], route.destination) {
		return false
	}
	attributes := map[string]string{}
	for i := 1; i < len(fields); i += 2 {
		switch fields[i] {
		case "via", "dev", "src", "proto", "scope", "metric", "pref":
		default:
			return false
		}
		if len(fields) <= i+1 {
			return false
		}
		if _, repeated := attributes[fields[i]]; repeated {
			return false
		}
		attributes[fields[i]] = fields[i+1]
	}
	if attributes["dev"] != route.device {
		return false
	}
	if !samePolicyRouteAddress(attributes["via"], route.gateway) || !samePolicyRouteAddress(attributes["src"], route.source) {
		return false
	}
	if _, ok := attributes["proto"]; ok {
		return false
	}
	scope, hasScope := attributes["scope"]
	metric, hasMetric := attributes["metric"]
	pref, hasPref := attributes["pref"]
	if ipv6 {
		return !hasScope && metric == "1024" && (!hasPref || pref == "medium")
	}
	if route.gateway == "" {
		if scope != "link" {
			return false
		}
	} else if hasScope {
		return false
	}
	return !hasMetric && !hasPref
}

// Whether a listed destination is the route's: both default, or the same
// prefix. ip prints a host route without its length.
func samePolicyRouteDestination(listed string, destination string) bool {
	if listed == "default" || destination == "default" {
		return listed == destination
	}
	listedPrefix, ok := parsePolicyRoutePrefix(listed)
	if !ok {
		return false
	}
	destinationPrefix, ok := parsePolicyRoutePrefix(destination)
	if !ok {
		return false
	}
	return listedPrefix == destinationPrefix
}

func parsePolicyRoutePrefix(value string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked(), true
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}

// Whether a listed address is the route's: both absent, or the same address.
func samePolicyRouteAddress(listed string, address string) bool {
	if listed == "" || address == "" {
		return listed == address
	}
	listedAddr, err := netip.ParseAddr(listed)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	return listedAddr == addr
}
