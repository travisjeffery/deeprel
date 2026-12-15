package tcpproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/travisjeffery/deeprel/internal/schema"
)

const defaultDialTimeout = 2 * time.Second

// LinkPair identifies a directed peer link from source node From to destination node To.
type LinkPair struct {
	From string
	To   string
}

// Stats captures deterministic telemetry for an L4 TCP chaos proxy instance.
type Stats struct {
	TotalConns     int64
	ActiveConns    int64
	SocketsSevered int64
	ConnsBlocked   int64
	ConnsDropped   int64
	DelayedOps     int64
	HealsApplied   int64
}

type activeLinkConn struct {
	id       uint64
	from     string
	to       string
	client   net.Conn
	upstream net.Conn
	severCh  chan struct{}
	closed   atomic.Bool
}

func (c *activeLinkConn) sever() bool {
	if !c.closed.CompareAndSwap(false, true) {
		return false
	}
	close(c.severCh)
	now := time.Now()
	_ = c.client.SetDeadline(now)
	_ = c.upstream.SetDeadline(now)
	abortCloseConn(c.client)
	abortCloseConn(c.upstream)
	return true
}

func (c *activeLinkConn) closeGraceful() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	close(c.severCh)
	_ = c.client.Close()
	_ = c.upstream.Close()
}

func abortCloseConn(conn net.Conn) {
	if conn == nil {
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

func closeWriteConn(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

type dropRule struct {
	id        uint64
	from      string // "" means wildcard
	to        string // "" means wildcard
	remaining int
	triggered int64
}

func (r *dropRule) matches(from, to string) bool {
	if r.from != "" && r.from != from {
		return false
	}
	if r.to != "" && r.to != to {
		return false
	}
	return true
}

type delayRule struct {
	id        uint64
	from      string // "" means wildcard
	to        string // "" means wildcard
	delay     time.Duration
	triggered int64
}

func (r *delayRule) matches(from, to string) bool {
	if r.from != "" && r.from != from {
		return false
	}
	if r.to != "" && r.to != to {
		return false
	}
	return true
}

// Options configures optional L4 TCP chaos proxy behaviors.
type Options struct {
	// InboundProxy opens one shared loopback inbound TCP proxy listener per node
	// (forwarding to targetAddrs[node]) for single-advertised-address protocols
	// such as Kafka, Raft, or etcd that gossip one canonical address per member.
	InboundProxy bool
}

// Proxy is a stdlib-only loopback L4 TCP chaos proxy mesh for multi-node clusters.
// Each ordered node pair (from -> to) receives its own loopback TCP listener so peer
// identity is known strictly at L4 with zero protocol parsing and zero root privileges.
type Proxy struct {
	ctx    context.Context
	cancel context.CancelFunc

	nodeSet          map[string]struct{}
	nodeIDs          []string
	targetAddrs      map[string]string
	listeners        map[LinkPair]net.Listener
	peerAddrs        map[LinkPair]string
	inboundListeners map[string]net.Listener
	inboundAddrs     map[string]string

	mu           sync.Mutex
	closed       bool
	closeCh      chan struct{}
	policyCh     chan struct{}
	healCh       chan struct{}
	nextConnID   uint64
	nextRuleID   uint64
	active       map[uint64]*activeLinkConn
	isolated     map[string]bool
	blockedPairs map[LinkPair]bool
	dropRules    []*dropRule
	delayRules   []*delayRule
	ruleCounts   map[uint64]*int64

	totalConns     atomic.Int64
	socketsSevered atomic.Int64
	connsBlocked   atomic.Int64
	connsDropped   atomic.Int64
	delayedOps     atomic.Int64
	healsApplied   atomic.Int64

	wg sync.WaitGroup
}

// New starts a loopback L4 TCP chaos proxy mesh covering every ordered pair (from != to)
// among nodeIDs, forwarding traffic for each destination node to targetAddrs[to].
func New(nodeIDs []string, targetAddrs map[string]string) (*Proxy, error) {
	return NewWithOptions(nodeIDs, targetAddrs, Options{})
}

// NewWithOptions starts a loopback L4 TCP chaos proxy mesh with optional shared per-node
// inbound proxy listeners for single-advertised-address protocols.
func NewWithOptions(nodeIDs []string, targetAddrs map[string]string, opts Options) (*Proxy, error) {
	if len(nodeIDs) == 0 {
		return nil, errors.New("tcpproxy requires at least one node")
	}
	if len(nodeIDs) > schema.MaxClusterNodes {
		return nil, fmt.Errorf("tcpproxy node count %d exceeds maximum %d", len(nodeIDs), schema.MaxClusterNodes)
	}

	nodeSet := make(map[string]struct{}, len(nodeIDs))
	ordered := make([]string, 0, len(nodeIDs))
	targets := make(map[string]string, len(nodeIDs))

	for _, id := range nodeIDs {
		if err := schema.ValidateClusterNodeID(id); err != nil {
			return nil, fmt.Errorf("tcpproxy invalid node id: %w", err)
		}
		if _, dup := nodeSet[id]; dup {
			return nil, fmt.Errorf("tcpproxy duplicate node id %q", id)
		}
		addr := strings.TrimSpace(targetAddrs[id])
		if err := validateLoopbackTCPAddr(addr); err != nil {
			return nil, fmt.Errorf("tcpproxy node %q target addr: %w", id, err)
		}
		nodeSet[id] = struct{}{}
		ordered = append(ordered, id)
		targets[id] = addr
	}

	ctx, cancel := context.WithCancel(context.Background())
	p := &Proxy{
		ctx:              ctx,
		cancel:           cancel,
		nodeSet:          nodeSet,
		nodeIDs:          ordered,
		targetAddrs:      targets,
		listeners:        make(map[LinkPair]net.Listener, len(ordered)*(len(ordered)-1)),
		peerAddrs:        make(map[LinkPair]string, len(ordered)*(len(ordered)-1)),
		inboundListeners: make(map[string]net.Listener),
		inboundAddrs:     make(map[string]string),
		closeCh:          make(chan struct{}),
		policyCh:         make(chan struct{}),
		healCh:           make(chan struct{}),
		active:           make(map[uint64]*activeLinkConn),
		isolated:         make(map[string]bool),
		blockedPairs:     make(map[LinkPair]bool),
		ruleCounts:       make(map[uint64]*int64),
	}

	cleanupListeners := func() {
		for _, ln := range p.listeners {
			_ = ln.Close()
		}
		for _, ln := range p.inboundListeners {
			_ = ln.Close()
		}
		cancel()
	}

	for _, from := range ordered {
		for _, to := range ordered {
			if from == to {
				continue
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				cleanupListeners()
				return nil, fmt.Errorf("tcpproxy listen %s->%s: %w", from, to, err)
			}
			pair := LinkPair{From: from, To: to}
			p.listeners[pair] = ln
			p.peerAddrs[pair] = ln.Addr().String()
		}
	}

	if opts.InboundProxy {
		for _, to := range ordered {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				cleanupListeners()
				return nil, fmt.Errorf("tcpproxy inbound listen *->%s: %w", to, err)
			}
			p.inboundListeners[to] = ln
			p.inboundAddrs[to] = ln.Addr().String()
		}
	}

	for pair, ln := range p.listeners {
		p.wg.Add(1)
		go p.acceptLoop(pair.From, pair.To, ln)
	}
	for to, ln := range p.inboundListeners {
		p.wg.Add(1)
		go p.acceptLoop("", to, ln)
	}

	return p, nil
}

func validateLoopbackTCPAddr(addr string) error {
	if addr == "" {
		return errors.New("address must not be empty")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid host:port %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("address %q missing port", addr)
	}
	low := strings.ToLower(strings.Trim(host, "[]"))
	if low != "127.0.0.1" && low != "localhost" && low != "::1" {
		return fmt.Errorf("non-loopback target address %q rejected", addr)
	}
	return nil
}

// PeerAddr returns the proxy loopback address that node `from` should dial to reach node `to`.
func (p *Proxy) PeerAddr(from, to string) string {
	return p.peerAddrs[LinkPair{From: from, To: to}]
}

// PeerMapFor returns a map of peerID -> proxyAddr for every peer reachable from `from`.
func (p *Proxy) PeerMapFor(from string) map[string]string {
	out := make(map[string]string, len(p.nodeIDs))
	for _, to := range p.nodeIDs {
		if to == from {
			continue
		}
		if addr, ok := p.peerAddrs[LinkPair{From: from, To: to}]; ok {
			out[to] = addr
		}
	}
	return out
}

// InboundAddr returns the shared inbound proxy loopback address for `node` when InboundProxy
// is enabled, or empty string otherwise.
func (p *Proxy) InboundAddr(node string) string {
	return p.inboundAddrs[node]
}

// InboundMap returns a copy of nodeID -> inboundProxyAddr for every node when InboundProxy
// is enabled, or an empty map otherwise.
func (p *Proxy) InboundMap() map[string]string {
	out := make(map[string]string, len(p.inboundAddrs))
	for _, id := range p.nodeIDs {
		if addr, ok := p.inboundAddrs[id]; ok {
			out[id] = addr
		}
	}
	return out
}

// IsolateNode partitions node from all other cluster nodes (both inbound and outbound)
// and immediately severs all active TCP sockets involving node.
func (p *Proxy) IsolateNode(node string) (int, error) {
	if _, ok := p.nodeSet[node]; !ok {
		return 0, fmt.Errorf("unknown cluster node %q", node)
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0, net.ErrClosed
	}
	p.isolated[node] = true
	p.bumpPolicyLocked()
	toSever := p.extractMatchingActiveLocked(func(c *activeLinkConn) bool {
		return c.from == node || c.to == node
	})
	p.mu.Unlock()

	severed := severAll(toSever)
	if severed > 0 {
		p.socketsSevered.Add(int64(severed))
	}
	return severed, nil
}

// BlockPair blocks traffic from `from` to `to` (and `to` to `from` when bidirectional is true)
// and immediately severs all active TCP sockets on the blocked link(s).
func (p *Proxy) BlockPair(from, to string, bidirectional bool) (int, error) {
	if _, ok := p.nodeSet[from]; !ok {
		return 0, fmt.Errorf("unknown source node %q", from)
	}
	if _, ok := p.nodeSet[to]; !ok {
		return 0, fmt.Errorf("unknown destination node %q", to)
	}
	if from == to {
		return 0, fmt.Errorf("block_pair requires distinct nodes (got %q -> %q)", from, to)
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0, net.ErrClosed
	}
	p.blockedPairs[LinkPair{From: from, To: to}] = true
	if bidirectional {
		p.blockedPairs[LinkPair{From: to, To: from}] = true
	}
	p.bumpPolicyLocked()
	toSever := p.extractMatchingActiveLocked(func(c *activeLinkConn) bool {
		if c.from == from && c.to == to {
			return true
		}
		return bidirectional && c.from == to && c.to == from
	})
	p.mu.Unlock()

	severed := severAll(toSever)
	if severed > 0 {
		p.socketsSevered.Add(int64(severed))
	}
	return severed, nil
}

// DropNextConn arms a bounded drop rule that immediately resets the next `count` newly
// accepted TCP connections matching (from, to). Either `from` or `to` may be "" or "*"
// as a wildcard.
func (p *Proxy) DropNextConn(from, to string, count int) (uint64, error) {
	nf, nt, err := p.normalizeWildcardPair(from, to)
	if err != nil {
		return 0, err
	}
	if count <= 0 {
		count = 1
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, net.ErrClosed
	}
	p.nextRuleID++
	r := &dropRule{
		id:        p.nextRuleID,
		from:      nf,
		to:        nt,
		remaining: count,
	}
	p.dropRules = append(p.dropRules, r)
	p.ruleCounts[r.id] = &r.triggered
	return r.id, nil
}

// SetDelay configures artificial latency `delay` on connections and forwarded data
// matching (from, to). Either `from` or `to` may be "" or "*" as a wildcard.
func (p *Proxy) SetDelay(from, to string, delay time.Duration) (uint64, error) {
	nf, nt, err := p.normalizeWildcardPair(from, to)
	if err != nil {
		return 0, err
	}
	if delay < 0 {
		return 0, fmt.Errorf("delay must be >= 0 (got %s)", delay)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, net.ErrClosed
	}
	// Replace any prior delay rule targeting the exact same (from, to) pattern.
	filtered := p.delayRules[:0]
	for _, existing := range p.delayRules {
		if existing.from == nf && existing.to == nt {
			continue
		}
		filtered = append(filtered, existing)
	}
	p.delayRules = filtered

	p.nextRuleID++
	id := p.nextRuleID
	var counter int64
	if delay > 0 {
		r := &delayRule{
			id:    id,
			from:  nf,
			to:    nt,
			delay: delay,
		}
		p.delayRules = append(p.delayRules, r)
		p.ruleCounts[id] = &r.triggered
	} else {
		p.ruleCounts[id] = &counter
	}
	p.bumpPolicyLocked()
	return id, nil
}

// HealAll clears all active node isolations, blocked pairs, pending drop rules, and delays,
// immediately waking any goroutines sleeping in artificial delay.
func (p *Proxy) HealAll() int {
	p.mu.Lock()
	cleared := len(p.isolated) + len(p.blockedPairs) + len(p.delayRules)
	for _, dr := range p.dropRules {
		if dr.remaining > 0 {
			cleared++
		}
	}
	p.isolated = make(map[string]bool)
	p.blockedPairs = make(map[LinkPair]bool)
	p.dropRules = nil
	p.delayRules = nil
	if !p.closed {
		close(p.healCh)
		p.healCh = make(chan struct{})
		p.bumpPolicyLocked()
	}
	p.mu.Unlock()

	p.healsApplied.Add(1)
	return cleared
}

// RuleTriggeredCount returns how many times a rule returned by DropNextConn or SetDelay fired.
func (p *Proxy) RuleTriggeredCount(ruleID uint64) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ptr, ok := p.ruleCounts[ruleID]; ok && ptr != nil {
		return atomic.LoadInt64(ptr)
	}
	return 0
}

// Stats returns a point-in-time snapshot of proxy connection and fault counters.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	active := int64(len(p.active))
	p.mu.Unlock()
	return Stats{
		TotalConns:     p.totalConns.Load(),
		ActiveConns:    active,
		SocketsSevered: p.socketsSevered.Load(),
		ConnsBlocked:   p.connsBlocked.Load(),
		ConnsDropped:   p.connsDropped.Load(),
		DelayedOps:     p.delayedOps.Load(),
		HealsApplied:   p.healsApplied.Load(),
	}
}

// Close shuts down all proxy listeners, severs all remaining active connections,
// and waits for every accept and forwarding goroutine to exit cleanly.
func (p *Proxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.wg.Wait()
		return nil
	}
	p.closed = true
	close(p.closeCh)
	p.cancel()
	toSever := make([]*activeLinkConn, 0, len(p.active))
	for id, c := range p.active {
		toSever = append(toSever, c)
		delete(p.active, id)
	}
	listeners := make([]net.Listener, 0, len(p.listeners)+len(p.inboundListeners))
	for _, ln := range p.listeners {
		listeners = append(listeners, ln)
	}
	for _, ln := range p.inboundListeners {
		listeners = append(listeners, ln)
	}
	p.mu.Unlock()

	var firstErr error
	for _, ln := range listeners {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	severAll(toSever)
	p.wg.Wait()
	return firstErr
}

// NodeIDs returns a sorted copy of the cluster node identifiers managed by this proxy.
func (p *Proxy) NodeIDs() []string {
	out := append([]string(nil), p.nodeIDs...)
	sort.Strings(out)
	return out
}

func (p *Proxy) normalizeWildcardPair(from, to string) (string, string, error) {
	nf := strings.TrimSpace(from)
	nt := strings.TrimSpace(to)
	if nf == "*" {
		nf = ""
	}
	if nt == "*" {
		nt = ""
	}
	if nf != "" {
		if _, ok := p.nodeSet[nf]; !ok {
			return "", "", fmt.Errorf("unknown source node %q", nf)
		}
	}
	if nt != "" {
		if _, ok := p.nodeSet[nt]; !ok {
			return "", "", fmt.Errorf("unknown destination node %q", nt)
		}
	}
	if nf != "" && nt != "" && nf == nt {
		return "", "", fmt.Errorf("source and destination node must differ (got %q)", nf)
	}
	return nf, nt, nil
}

func (p *Proxy) bumpPolicyLocked() {
	close(p.policyCh)
	p.policyCh = make(chan struct{})
}

func (p *Proxy) isBlockedLocked(from, to string) bool {
	if p.isolated[from] || p.isolated[to] {
		return true
	}
	return p.blockedPairs[LinkPair{From: from, To: to}]
}

func (p *Proxy) consumeDropLocked(from, to string) bool {
	// Match in strict specificity order: exact pair, destination-specific, source-specific, wildcard.
	specificity := func(r *dropRule) int {
		switch {
		case r.from != "" && r.to != "":
			return 0
		case r.from == "" && r.to != "":
			return 1
		case r.from != "" && r.to == "":
			return 2
		default:
			return 3
		}
	}
	bestIdx := -1
	bestSpec := 99
	for i, r := range p.dropRules {
		if r.remaining <= 0 || !r.matches(from, to) {
			continue
		}
		if s := specificity(r); s < bestSpec {
			bestSpec = s
			bestIdx = i
		}
	}
	if bestIdx < 0 {
		return false
	}
	r := p.dropRules[bestIdx]
	r.remaining--
	atomic.AddInt64(&r.triggered, 1)
	return true
}

func (p *Proxy) delayForLocked(from, to string) (time.Duration, *int64, chan struct{}, chan struct{}) {
	var maxDelay time.Duration
	var bestCounter *int64
	for _, r := range p.delayRules {
		if !r.matches(from, to) || r.delay <= 0 {
			continue
		}
		if r.delay > maxDelay {
			maxDelay = r.delay
			bestCounter = &r.triggered
		}
	}
	return maxDelay, bestCounter, p.policyCh, p.healCh
}

func (p *Proxy) extractMatchingActiveLocked(match func(*activeLinkConn) bool) []*activeLinkConn {
	var out []*activeLinkConn
	for id, c := range p.active {
		if match(c) {
			out = append(out, c)
			delete(p.active, id)
		}
	}
	return out
}

func severAll(conns []*activeLinkConn) int {
	n := 0
	for _, c := range conns {
		if c.sever() {
			n++
		}
	}
	return n
}

func (p *Proxy) acceptLoop(from, to string, ln net.Listener) {
	defer p.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-p.closeCh:
				return
			default:
				continue
			}
		}

		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			abortCloseConn(conn)
			return
		}

		p.wg.Add(1)
		go p.handleConn(from, to, conn)
	}
}

func (p *Proxy) handleConn(from, to string, clientConn net.Conn) {
	defer p.wg.Done()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		abortCloseConn(clientConn)
		return
	}
	if p.isBlockedLocked(from, to) {
		p.mu.Unlock()
		p.connsBlocked.Add(1)
		abortCloseConn(clientConn)
		return
	}
	if p.consumeDropLocked(from, to) {
		p.mu.Unlock()
		p.connsDropped.Add(1)
		abortCloseConn(clientConn)
		return
	}
	delay, delayCounter, policyCh, healCh := p.delayForLocked(from, to)
	p.mu.Unlock()

	if delay > 0 {
		if delayCounter != nil {
			atomic.AddInt64(delayCounter, 1)
		}
		p.delayedOps.Add(1)
		if !p.waitLinkDelay(from, to, from, to, delay, nil, policyCh, healCh) {
			p.mu.Lock()
			blocked := p.closed || p.isBlockedLocked(from, to)
			wasClosed := p.closed
			p.mu.Unlock()
			if blocked {
				if !wasClosed {
					p.connsBlocked.Add(1)
				}
				abortCloseConn(clientConn)
				return
			}
		}
	}

	dialer := &net.Dialer{Timeout: defaultDialTimeout}
	upstreamConn, err := dialer.DialContext(p.ctx, "tcp", p.targetAddrs[to])
	if err != nil {
		abortCloseConn(clientConn)
		return
	}

	p.mu.Lock()
	if p.closed || p.isBlockedLocked(from, to) {
		wasClosed := p.closed
		p.mu.Unlock()
		if !wasClosed {
			p.connsBlocked.Add(1)
		}
		abortCloseConn(clientConn)
		abortCloseConn(upstreamConn)
		return
	}
	p.nextConnID++
	ac := &activeLinkConn{
		id:       p.nextConnID,
		from:     from,
		to:       to,
		client:   clientConn,
		upstream: upstreamConn,
		severCh:  make(chan struct{}),
	}
	p.active[ac.id] = ac
	p.mu.Unlock()

	p.totalConns.Add(1)

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		p.pipe(ac, ac.client, ac.upstream, from, to)
	}()
	go func() {
		defer copyWG.Done()
		p.pipe(ac, ac.upstream, ac.client, to, from)
	}()
	copyWG.Wait()

	p.mu.Lock()
	delete(p.active, ac.id)
	p.mu.Unlock()
	ac.closeGraceful()
}

func (p *Proxy) pipe(ac *activeLinkConn, src, dst net.Conn, linkFrom, linkTo string) {
	buf := make([]byte, 32*1024)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			p.mu.Lock()
			if p.closed || p.isBlockedLocked(ac.from, ac.to) {
				p.mu.Unlock()
				ac.sever()
				return
			}
			delay, delayCounter, policyCh, healCh := p.delayForLocked(linkFrom, linkTo)
			p.mu.Unlock()

			if delay > 0 {
				if delayCounter != nil {
					atomic.AddInt64(delayCounter, 1)
				}
				p.delayedOps.Add(1)
				if !p.waitLinkDelay(ac.from, ac.to, linkFrom, linkTo, delay, ac.severCh, policyCh, healCh) {
					if ac.closed.Load() || p.isClosed() {
						return
					}
					p.mu.Lock()
					blocked := p.isBlockedLocked(ac.from, ac.to)
					p.mu.Unlock()
					if blocked {
						ac.sever()
						return
					}
				}
			}

			if err := writeAllConn(dst, buf[:n]); err != nil {
				ac.sever()
				return
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				closeWriteConn(dst)
				return
			}
			ac.sever()
			return
		}
	}
}

func writeAllConn(dst net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := dst.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func (p *Proxy) waitLinkDelay(connFrom, connTo, delayFrom, delayTo string, d time.Duration, severCh, policyCh, healCh <-chan struct{}) bool {
	deadline := time.Now().Add(d)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return true
		}
		timer := time.NewTimer(rem)
		select {
		case <-timer.C:
			return true
		case <-severCh:
			timer.Stop()
			return false
		case <-healCh:
			timer.Stop()
			return false
		case <-p.closeCh:
			timer.Stop()
			return false
		case <-policyCh:
			timer.Stop()
			p.mu.Lock()
			if p.closed || p.isBlockedLocked(connFrom, connTo) {
				p.mu.Unlock()
				return false
			}
			curDelay, _, nextPolicy, nextHeal := p.delayForLocked(delayFrom, delayTo)
			p.mu.Unlock()
			if curDelay <= 0 {
				return false
			}
			policyCh = nextPolicy
			healCh = nextHeal
		}
	}
}

func (p *Proxy) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}
