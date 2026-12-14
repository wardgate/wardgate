// Package authguard limits attempts with wrong keys. One Guard is shared by
// every surface that authenticates a caller (the admin and approvals API, the
// agent API and the conclave WebSocket). Failures are counted per source
// address and per surface, so a flood of wrong agent keys cannot lock the
// owner out of the web UI.
package authguard

import (
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Surfaces that authenticate a caller. Each has its own counters.
const (
	SurfaceAdmin    = "admin"
	SurfaceAgent    = "agent"
	SurfaceConclave = "conclave"
)

const (
	// maxFailures failures within failureWindow start the first block.
	maxFailures   = 5
	failureWindow = time.Minute
	// The first block lasts firstBlock; each further failure doubles it, up
	// to maxBlock.
	firstBlock = time.Second
	maxBlock   = 15 * time.Minute
	// defaultMaxEntries caps the table; the oldest entries are dropped first.
	defaultMaxEntries = 10000
)

type entryKey struct {
	surface string
	source  string
}

type entry struct {
	recent       []time.Time // failures inside the window, before the first block
	total        int         // failures since the entry was created
	blocks       int         // blocks so far; sets the length of the next one
	blockedUntil time.Time
	blockedHits  int       // requests refused while blocked, for the summary line
	last         time.Time // last failure
}

// expires is when the entry may be forgotten: a quiet window after the last
// failure and after the end of the block. A source that keeps failing right
// after a block therefore keeps its backoff.
func (e *entry) expires() time.Time {
	t := e.last
	if e.blockedUntil.After(t) {
		t = e.blockedUntil
	}
	return t.Add(failureWindow)
}

// Guard counts refused authentication attempts and blocks sources that keep
// failing. A nil *Guard is valid and never blocks.
type Guard struct {
	mu         sync.Mutex
	now        func() time.Time
	trusted    []*net.IPNet
	entries    map[entryKey]*entry
	maxEntries int
	lastPrune  time.Time
}

// New creates a guard. trustedProxies lists the addresses (CIDR ranges or
// single IPs) of reverse proxies whose X-Forwarded-For header is believed.
func New(trustedProxies []string) (*Guard, error) {
	nets, err := ParseProxies(trustedProxies)
	if err != nil {
		return nil, err
	}
	return &Guard{
		now:        time.Now,
		trusted:    nets,
		entries:    make(map[entryKey]*entry),
		maxEntries: defaultMaxEntries,
	}, nil
}

// ParseProxies parses a list of CIDR ranges or single IP addresses.
func ParseProxies(list []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, item := range list {
		s := strings.TrimSpace(item)
		if ip := net.ParseIP(s); ip != nil {
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip, bits = ip4, 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or CIDR range", item)
		}
		nets = append(nets, n)
	}
	return nets, nil
}

// SetClock replaces the clock (for tests).
func (g *Guard) SetClock(now func() time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.now = now
}

// SetMaxEntries changes the cap on tracked sources (for tests).
func (g *Guard) SetMaxEntries(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.maxEntries = n
}

// Len returns the number of tracked (surface, source) pairs.
func (g *Guard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.entries)
}

// Source returns the address a request is counted against. That is the
// remote address of the connection, unless it belongs to a trusted proxy:
// then it is the rightmost address in X-Forwarded-For that is not itself a
// trusted proxy. Without trusted proxies no header is ever used. IPv6
// addresses are grouped by /64.
//
// Whoever can connect from a trusted address decides what this returns, so
// the trusted list must hold only the proxies themselves, not a range that
// also contains agents or other clients.
func (g *Guard) Source(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote := net.ParseIP(host)
	if remote == nil {
		return host
	}
	if g == nil || !g.isTrusted(remote) {
		return groupIP(remote)
	}

	var hops []string
	for _, line := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(line, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		// Some proxies append the port: "198.51.100.1:5678", "[2001:db8::1]:5678".
		if host, _, err := net.SplitHostPort(hop); err == nil {
			hop = host
		}
		ip := net.ParseIP(hop)
		if ip == nil {
			// The chain cannot be trusted past an entry that is not an address.
			break
		}
		if !g.isTrusted(ip) {
			return groupIP(ip)
		}
	}
	return groupIP(remote)
}

func (g *Guard) isTrusted(ip net.IP) bool {
	for _, n := range g.trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func groupIP(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// Blocked reports whether the source is blocked on the surface, and for how
// long. The caller must then refuse the request without looking at the key.
func (g *Guard) Blocked(surface, source string) (time.Duration, bool) {
	if g == nil {
		return 0, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	k := entryKey{surface, source}
	e, ok := g.entries[k]
	if !ok {
		return 0, false
	}
	now := g.now()
	if now.Before(e.blockedUntil) {
		e.blockedHits++
		return e.blockedUntil.Sub(now), true
	}
	summarize(k, e)
	return 0, false
}

// Fail records a refused attempt and writes one log line for it. The line
// never contains the presented key or anything derived from it.
func (g *Guard) Fail(surface, source string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.prune(now)

	k := entryKey{surface, source}
	e, ok := g.entries[k]
	if !ok {
		if len(g.entries) >= g.maxEntries {
			g.dropOldest()
		}
		e = &entry{}
		g.entries[k] = e
	}
	summarize(k, e)
	e.total++
	e.last = now

	block := e.blocks > 0
	if !block {
		kept := e.recent[:0]
		for _, t := range e.recent {
			if now.Sub(t) < failureWindow {
				kept = append(kept, t)
			}
		}
		e.recent = append(kept, now)
		block = len(e.recent) >= maxFailures
	}
	if !block {
		log.Printf("auth: refused %s key from %s (%d failures)", surface, source, e.total)
		return
	}

	d := maxBlock
	if e.blocks < 10 { // 1s << 10 is already past the cap
		if shifted := firstBlock << e.blocks; shifted < maxBlock {
			d = shifted
		}
	}
	e.blocks++
	e.recent = nil
	e.blockedUntil = now.Add(d)
	log.Printf("auth: refused %s key from %s (%d failures, blocked for %s)", surface, source, e.total, d)
}

// Success clears the counter of a source on a surface.
func (g *Guard) Success(surface, source string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	k := entryKey{surface, source}
	if e, ok := g.entries[k]; ok {
		summarize(k, e)
		delete(g.entries, k)
	}
}

// summarize writes the one line that says how many requests a source sent
// while it was blocked. It is called once the block is over.
func summarize(k entryKey, e *entry) {
	if e.blockedHits > 0 {
		log.Printf("auth: %s sent %d requests on %s while blocked", k.source, e.blockedHits, k.surface)
		e.blockedHits = 0
	}
}

// prune forgets expired entries. It runs at most once a second.
func (g *Guard) prune(now time.Time) {
	if now.Sub(g.lastPrune) < time.Second {
		return
	}
	g.lastPrune = now
	for k, e := range g.entries {
		if !now.Before(e.expires()) {
			summarize(k, e)
			delete(g.entries, k)
		}
	}
}

func (g *Guard) dropOldest() {
	var oldestKey entryKey
	var oldest *entry
	for k, e := range g.entries {
		if oldest == nil || e.last.Before(oldest.last) {
			oldestKey, oldest = k, e
		}
	}
	if oldest != nil {
		summarize(oldestKey, oldest)
		delete(g.entries, oldestKey)
	}
}

// Refuse answers a request from a blocked source with 429 and Retry-After.
func Refuse(w http.ResponseWriter, retryAfter time.Duration) {
	secs := int(math.Ceil(retryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
}
