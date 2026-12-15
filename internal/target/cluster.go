package target

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/travisjeffery/deeprel/internal/fault"
	"github.com/travisjeffery/deeprel/internal/schema"
	"github.com/travisjeffery/deeprel/internal/tcpproxy"
)

type clusterTopologyDoc struct {
	Nodes map[string]clusterTopologyNode `json:"nodes"`
}

type clusterTopologyNode struct {
	ID               string            `json:"id"`
	Index            int               `json:"index"`
	Addr             string            `json:"addr"`
	ClientAddr       string            `json:"client_addr"`
	InboundProxyAddr string            `json:"inbound_proxy_addr,omitempty"`
	StateDir         string            `json:"state_dir"`
	Peers            map[string]string `json:"peers"`
}

type clusterNodeState struct {
	spec             schema.TargetClusterNodeSpec
	index            int
	stateDir         string
	realPort         int
	realAddr         string
	hasClientPort    bool
	clientPort       int
	clientAddr       string
	inboundProxyPort int
	inboundProxyAddr string
	reserveMu        sync.Mutex
	reserveListeners []net.Listener
	proc             *managedHTTPServer
}

func (ns *clusterNodeState) releaseReservation() {
	if ns == nil {
		return
	}
	ns.reserveMu.Lock()
	lns := ns.reserveListeners
	ns.reserveListeners = nil
	ns.reserveMu.Unlock()
	for _, ln := range lns {
		_ = ln.Close()
	}
}

type proxyFaultRef struct {
	evIdx           int
	ruleID          uint64
	kind            string
	activateOnStart bool
}

type clusterRuntime struct {
	prepared        *Prepared
	mode            string
	seed            int64
	stateDir        string
	runDir          string
	homeDir         string
	tmpDir          string
	faultEventsPath string
	topologyFile    string

	nodeOrder       []string
	nodes           map[string]*clusterNodeState
	proxy           *tcpproxy.Proxy
	httpClient      *http.Client
	readyMode       string
	healthPath      string
	clientPorts     bool
	inboundProxy    bool
	readyTimeout    time.Duration
	shutdownTimeout time.Duration
	proxyFaultRefs  []proxyFaultRef
	closed          bool
}

func newClusterRuntime(
	prepared *Prepared,
	mode string,
	seed int64,
	stateDir, runDir, homeDir, tmpDir, faultEventsPath string,
) (*clusterRuntime, error) {
	m := prepared.Manifest
	cs := m.Cluster
	if cs == nil {
		return nil, errors.New("cluster adapter requires cluster configuration block")
	}

	var specs []schema.TargetClusterNodeSpec
	if len(cs.Nodes) > 0 {
		specs = append(specs, cs.Nodes...)
	} else {
		specs = make([]schema.TargetClusterNodeSpec, cs.NodeCount)
		for i := 0; i < cs.NodeCount; i++ {
			specs[i] = schema.TargetClusterNodeSpec{ID: fmt.Sprintf("node%d", i+1)}
		}
	}

	nodeHasClientPort := make([]bool, len(specs))
	portsNeeded := len(specs)
	for i, sp := range specs {
		hasCP := cs.ClientPorts
		if sp.ClientPort != nil {
			hasCP = *sp.ClientPort
		}
		nodeHasClientPort[i] = hasCP
		if hasCP {
			portsNeeded++
		}
	}

	listeners, ports, err := reserveDistinctLoopbackListeners(portsNeeded)
	if err != nil {
		return nil, err
	}
	releaseUnused := true
	defer func() {
		if releaseUnused {
			for _, ln := range listeners {
				_ = ln.Close()
			}
		}
	}()

	nodeOrder := make([]string, 0, len(specs))
	nodes := make(map[string]*clusterNodeState, len(specs))
	realAddrs := make(map[string]string, len(specs))

	portCursor := 0
	for i, sp := range specs {
		nodeStateDir := filepath.Join(stateDir, "nodes", sp.ID)
		if err := os.MkdirAll(nodeStateDir, 0o755); err != nil {
			return nil, fmt.Errorf("create cluster node %q state dir: %w", sp.ID, err)
		}
		realPort := ports[portCursor]
		realLn := listeners[portCursor]
		portCursor++
		realAddr := fmt.Sprintf("127.0.0.1:%d", realPort)

		hasCP := nodeHasClientPort[i]
		clientPort := realPort
		clientAddr := realAddr
		nodeLns := []net.Listener{realLn}
		if hasCP {
			clientPort = ports[portCursor]
			clientLn := listeners[portCursor]
			portCursor++
			clientAddr = fmt.Sprintf("127.0.0.1:%d", clientPort)
			nodeLns = append(nodeLns, clientLn)
		}
		nodeOrder = append(nodeOrder, sp.ID)
		nodes[sp.ID] = &clusterNodeState{
			spec:             sp,
			index:            i,
			stateDir:         nodeStateDir,
			realPort:         realPort,
			realAddr:         realAddr,
			hasClientPort:    hasCP,
			clientPort:       clientPort,
			clientAddr:       clientAddr,
			reserveListeners: nodeLns,
		}
		realAddrs[sp.ID] = realAddr
	}

	proxy, err := tcpproxy.NewWithOptions(nodeOrder, realAddrs, tcpproxy.Options{
		InboundProxy: cs.InboundProxy,
	})
	if err != nil {
		return nil, fmt.Errorf("start cluster L4 TCP chaos proxy: %w", err)
	}

	if cs.InboundProxy {
		for _, id := range nodeOrder {
			ns := nodes[id]
			inAddr := proxy.InboundAddr(id)
			ns.inboundProxyAddr = inAddr
			if _, portStr, splitErr := net.SplitHostPort(inAddr); splitErr == nil {
				if pNum, convErr := strconv.Atoi(portStr); convErr == nil {
					ns.inboundProxyPort = pNum
				}
			}
		}
	}

	topo := clusterTopologyDoc{Nodes: make(map[string]clusterTopologyNode, len(nodeOrder))}
	for _, id := range nodeOrder {
		ns := nodes[id]
		topo.Nodes[id] = clusterTopologyNode{
			ID:               id,
			Index:            ns.index,
			Addr:             ns.realAddr,
			ClientAddr:       ns.clientAddr,
			InboundProxyAddr: ns.inboundProxyAddr,
			StateDir:         ns.stateDir,
			Peers:            proxy.PeerMapFor(id),
		}
	}
	rawTopo, err := json.MarshalIndent(topo, "", "  ")
	if err != nil {
		_ = proxy.Close()
		return nil, fmt.Errorf("marshal cluster topology: %w", err)
	}
	topoFile := filepath.Join(runDir, "cluster-topology.json")
	if err := os.WriteFile(topoFile, append(rawTopo, '\n'), 0o644); err != nil {
		_ = proxy.Close()
		return nil, fmt.Errorf("write cluster topology: %w", err)
	}

	readyMode := cs.ReadyMode
	if readyMode == "" {
		readyMode = "tcp"
	}
	healthPath := cs.HealthPath
	if readyMode == "http" && healthPath == "" {
		healthPath = "/healthz"
	}
	readyTimeout := defaultReadyTimeout
	if cs.ReadyTimeoutMS > 0 {
		readyTimeout = time.Duration(cs.ReadyTimeoutMS) * time.Millisecond
	}
	shutdownTimeout := defaultShutdownTimeout
	if cs.ShutdownTimeoutMS > 0 {
		shutdownTimeout = time.Duration(cs.ShutdownTimeoutMS) * time.Millisecond
	}

	var hc *http.Client
	if readyMode == "http" {
		hc = buildIsolatedHTTPClient("")
	}

	// Keep per-node reservation listeners held on each clusterNodeState until that
	// node actually starts (or cluster teardown runs) so parallel runs cannot steal them.
	releaseUnused = false

	return &clusterRuntime{
		prepared:        prepared,
		mode:            mode,
		seed:            seed,
		stateDir:        stateDir,
		runDir:          runDir,
		homeDir:         homeDir,
		tmpDir:          tmpDir,
		faultEventsPath: faultEventsPath,
		topologyFile:    topoFile,
		nodeOrder:       nodeOrder,
		nodes:           nodes,
		proxy:           proxy,
		httpClient:      hc,
		readyMode:       readyMode,
		healthPath:      healthPath,
		clientPorts:     cs.ClientPorts,
		inboundProxy:    cs.InboundProxy,
		readyTimeout:    readyTimeout,
		shutdownTimeout: shutdownTimeout,
	}, nil
}

const (
	// Non-ephemeral unprivileged loopback pool below both Linux (32768..60999) and
	// macOS (49152..65535) ephemeral ranges so OS bind(:0) sockets do not steal
	// reserved cluster node ports between reservation release and child bind.
	loopbackPoolStart    = 20000
	loopbackPoolSize     = 12000
	loopbackPortCooldown = 3 * time.Second
)

var (
	loopbackAllocMu     sync.Mutex
	recentLoopbackPorts = make(map[int]time.Time)
	loopbackPoolStrides = []int{7, 11, 13, 17, 19, 23, 29, 31}
)

func reserveDistinctLoopbackPorts(n int) ([]int, func(), error) {
	listeners, ports, err := reserveDistinctLoopbackListeners(n)
	if err != nil {
		return nil, nil, err
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			for _, ln := range listeners {
				_ = ln.Close()
			}
		})
	}
	return ports, release, nil
}

func reserveDistinctLoopbackListeners(n int) ([]net.Listener, []int, error) {
	if n <= 0 {
		return nil, nil, nil
	}
	listeners := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	chosen := make(map[int]struct{}, n)
	closeAll := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}

	offset, stride := randomLoopbackCursor()
	cursor := 0
	for i := 0; i < n; i++ {
		var (
			ln   net.Listener
			port int
			err  error
		)
		// First try randomized ports from the non-ephemeral pool, skipping recently-used
		// ports and retrying cleanly on transient bind collisions.
		const maxPoolAttempts = 128
		for attempt := 0; attempt < maxPoolAttempts; attempt++ {
			cand := loopbackPoolStart + (offset+cursor*stride)%loopbackPoolSize
			cursor++
			if _, dup := chosen[cand]; dup {
				continue
			}
			if isPortCoolingDown(cand) {
				continue
			}
			l, lErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cand))
			if lErr != nil {
				continue
			}
			ln = l
			port = l.Addr().(*net.TCPAddr).Port
			break
		}

		// Fallback to OS-assigned ephemeral loopback port if the pool is unavailable.
		if ln == nil {
			const maxEphemeralAttempts = 8
			for attempt := 0; attempt < maxEphemeralAttempts; attempt++ {
				l, lErr := net.Listen("tcp", "127.0.0.1:0")
				if lErr != nil {
					err = lErr
					continue
				}
				p := l.Addr().(*net.TCPAddr).Port
				if _, dup := chosen[p]; dup {
					_ = l.Close()
					continue
				}
				ln = l
				port = p
				err = nil
				break
			}
		}

		if ln == nil {
			closeAll()
			if err == nil {
				err = errors.New("exhausted loopback port reservation attempts")
			}
			return nil, nil, fmt.Errorf("allocate cluster loopback port %d/%d: %w", i+1, n, err)
		}
		markPortReserved(port)
		chosen[port] = struct{}{}
		listeners = append(listeners, ln)
		ports = append(ports, port)
	}
	return listeners, ports, nil
}

func randomLoopbackCursor() (offset int, stride int) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err == nil {
		v1 := binary.LittleEndian.Uint32(buf[:4])
		v2 := binary.LittleEndian.Uint32(buf[4:])
		return int(v1 % loopbackPoolSize), loopbackPoolStrides[int(v2)%len(loopbackPoolStrides)]
	}
	now := uint64(time.Now().UnixNano())
	return int(now % loopbackPoolSize), loopbackPoolStrides[int(now/7)%len(loopbackPoolStrides)]
}

func isPortCoolingDown(port int) bool {
	now := time.Now()
	loopbackAllocMu.Lock()
	defer loopbackAllocMu.Unlock()
	for p, ts := range recentLoopbackPorts {
		if now.Sub(ts) >= loopbackPortCooldown {
			delete(recentLoopbackPorts, p)
		}
	}
	ts, ok := recentLoopbackPorts[port]
	return ok && now.Sub(ts) < loopbackPortCooldown
}

func markPortReserved(port int) {
	loopbackAllocMu.Lock()
	recentLoopbackPorts[port] = time.Now()
	loopbackAllocMu.Unlock()
}

func (cr *clusterRuntime) releaseAllReservations() {
	if cr == nil {
		return
	}
	for _, id := range cr.nodeOrder {
		if ns := cr.nodes[id]; ns != nil {
			ns.releaseReservation()
		}
	}
}

func sanitizeNodeEnvKey(id string) string {
	var b strings.Builder
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c - 'a' + 'A')
		case (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func (cr *clusterRuntime) clusterVars(base map[string]string) map[string]string {
	vars := make(map[string]string, len(base)+len(cr.nodeOrder)*6+6)
	for k, v := range base {
		vars[k] = v
	}
	allNodes := make([]string, 0, len(cr.nodeOrder))
	allClientNodes := make([]string, 0, len(cr.nodeOrder))
	allInbound := make([]string, 0, len(cr.nodeOrder))
	for _, id := range cr.nodeOrder {
		ns := cr.nodes[id]
		allNodes = append(allNodes, id+"="+ns.realAddr)
		allClientNodes = append(allClientNodes, id+"="+ns.clientAddr)
		key := sanitizeNodeEnvKey(id)
		vars["NODE_ADDR_"+key] = ns.realAddr
		vars["NODE_PORT_"+key] = strconv.Itoa(ns.realPort)
		vars["CLIENT_ADDR_"+key] = ns.clientAddr
		vars["CLIENT_PORT_"+key] = strconv.Itoa(ns.clientPort)
		if cr.inboundProxy && ns.inboundProxyAddr != "" {
			allInbound = append(allInbound, id+"="+ns.inboundProxyAddr)
			vars["INBOUND_PROXY_ADDR_"+key] = ns.inboundProxyAddr
			vars["INBOUND_PROXY_PORT_"+key] = strconv.Itoa(ns.inboundProxyPort)
		}
	}
	vars["ALL_NODES"] = strings.Join(allNodes, ",")
	vars["ALL_CLIENT_NODES"] = strings.Join(allClientNodes, ",")
	if cr.inboundProxy {
		vars["ALL_INBOUND_PROXIES"] = strings.Join(allInbound, ",")
	}
	vars["CLUSTER_TOPOLOGY_FILE"] = cr.topologyFile
	return vars
}

func (cr *clusterRuntime) nodeVars(base map[string]string, ns *clusterNodeState) map[string]string {
	vars := cr.clusterVars(base)
	vars["NODE_ID"] = ns.spec.ID
	vars["NODE_INDEX"] = strconv.Itoa(ns.index)
	vars["NODE_STATE_DIR"] = ns.stateDir
	vars["NODE_PORT"] = strconv.Itoa(ns.realPort)
	vars["NODE_ADDR"] = ns.realAddr
	vars["PORT"] = strconv.Itoa(ns.realPort)
	vars["ADDR"] = ns.realAddr
	vars["CLIENT_PORT"] = strconv.Itoa(ns.clientPort)
	vars["CLIENT_ADDR"] = ns.clientAddr
	if cr.inboundProxy && ns.inboundProxyAddr != "" {
		vars["INBOUND_PROXY_ADDR"] = ns.inboundProxyAddr
		vars["INBOUND_PROXY_PORT"] = strconv.Itoa(ns.inboundProxyPort)
	}

	peersMap := cr.proxy.PeerMapFor(ns.spec.ID)
	peerPairs := make([]string, 0, len(peersMap))
	for _, otherID := range cr.nodeOrder {
		if otherID == ns.spec.ID {
			continue
		}
		pAddr := peersMap[otherID]
		peerPairs = append(peerPairs, otherID+"="+pAddr)
		vars["PEER_ADDR_"+sanitizeNodeEnvKey(otherID)] = pAddr
	}
	vars["PEERS"] = strings.Join(peerPairs, ",")
	return vars
}

func (cr *clusterRuntime) buildNodeArgv(ns *clusterNodeState, vars map[string]string) []string {
	m := cr.prepared.Manifest
	var base []string
	switch {
	case len(ns.spec.Command) > 0:
		base = expandSlice(ns.spec.Command, vars)
	case len(m.Command) > 0:
		base = expandSlice(m.Command, vars)
	case cr.prepared.BinaryPath != "":
		base = []string{cr.prepared.BinaryPath}
	}
	if len(base) == 0 {
		return nil
	}
	base[0] = resolveCommandBinary(base[0], cr.prepared.WorkDir)
	if len(m.Args) > 0 {
		base = append(base, expandSlice(m.Args, vars)...)
	}
	if len(ns.spec.Args) > 0 {
		base = append(base, expandSlice(ns.spec.Args, vars)...)
	}
	if cr.mode != "" {
		if ov, ok := m.Modes[cr.mode]; ok && len(ov.Args) > 0 {
			base = append(base, expandSlice(ov.Args, vars)...)
		}
	}
	return base
}

func (cr *clusterRuntime) buildNodeEnv(ns *clusterNodeState, vars map[string]string) []string {
	extra := map[string]string{
		"DEEPREL_NODE_ID":               ns.spec.ID,
		"DEEPREL_NODE_INDEX":            strconv.Itoa(ns.index),
		"DEEPREL_NODE_STATE_DIR":        ns.stateDir,
		"DEEPREL_NODE_PORT":             strconv.Itoa(ns.realPort),
		"DEEPREL_NODE_ADDR":             ns.realAddr,
		"PORT":                          strconv.Itoa(ns.realPort),
		"ADDR":                          ns.realAddr,
		"DEEPREL_CLIENT_PORT":           strconv.Itoa(ns.clientPort),
		"DEEPREL_CLIENT_ADDR":           ns.clientAddr,
		"DEEPREL_PEERS":                 vars["PEERS"],
		"DEEPREL_ALL_NODES":             vars["ALL_NODES"],
		"DEEPREL_ALL_CLIENT_NODES":      vars["ALL_CLIENT_NODES"],
		"DEEPREL_CLUSTER_TOPOLOGY_FILE": cr.topologyFile,
	}
	if cr.inboundProxy && ns.inboundProxyAddr != "" {
		extra["DEEPREL_INBOUND_PROXY_ADDR"] = ns.inboundProxyAddr
		extra["DEEPREL_INBOUND_PROXY_PORT"] = strconv.Itoa(ns.inboundProxyPort)
		extra["DEEPREL_ALL_INBOUND_PROXIES"] = vars["ALL_INBOUND_PROXIES"]
	}
	for _, otherID := range cr.nodeOrder {
		key := sanitizeNodeEnvKey(otherID)
		extra["DEEPREL_NODE_ADDR_"+key] = cr.nodes[otherID].realAddr
		extra["DEEPREL_CLIENT_ADDR_"+key] = cr.nodes[otherID].clientAddr
		if cr.inboundProxy && cr.nodes[otherID].inboundProxyAddr != "" {
			extra["DEEPREL_INBOUND_PROXY_ADDR_"+key] = cr.nodes[otherID].inboundProxyAddr
		}
		if otherID != ns.spec.ID {
			extra["DEEPREL_PEER_ADDR_"+key] = vars["PEER_ADDR_"+key]
		}
	}
	for k, v := range ns.spec.Env {
		extra[k] = expandString(v, vars)
	}
	return mergeEnvSlice(
		buildTargetEnv(cr.prepared, cr.mode, vars, cr.stateDir, cr.runDir, cr.homeDir, cr.tmpDir, cr.seed, nil, "", cr.faultEventsPath),
		extra,
	)
}

func (cr *clusterRuntime) buildClusterStepEnv(vars map[string]string, st *schema.Step, obsFile string) []string {
	extra := map[string]string{
		"DEEPREL_ALL_NODES":             vars["ALL_NODES"],
		"DEEPREL_ALL_CLIENT_NODES":      vars["ALL_CLIENT_NODES"],
		"DEEPREL_CLUSTER_TOPOLOGY_FILE": cr.topologyFile,
	}
	if cr.inboundProxy {
		extra["DEEPREL_ALL_INBOUND_PROXIES"] = vars["ALL_INBOUND_PROXIES"]
	}
	for _, id := range cr.nodeOrder {
		key := sanitizeNodeEnvKey(id)
		extra["DEEPREL_NODE_ADDR_"+key] = cr.nodes[id].realAddr
		extra["DEEPREL_CLIENT_ADDR_"+key] = cr.nodes[id].clientAddr
		if cr.inboundProxy && cr.nodes[id].inboundProxyAddr != "" {
			extra["DEEPREL_INBOUND_PROXY_ADDR_"+key] = cr.nodes[id].inboundProxyAddr
		}
	}
	return mergeEnvSlice(
		buildTargetEnv(cr.prepared, cr.mode, vars, cr.stateDir, cr.runDir, cr.homeDir, cr.tmpDir, cr.seed, st, obsFile, cr.faultEventsPath),
		extra,
	)
}

func mergeEnvSlice(base []string, overrides map[string]string) []string {
	envMap := make(map[string]string, len(base)+len(overrides))
	for _, kv := range base {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	for k, v := range overrides {
		envMap[k] = v
	}
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out
}

func (cr *clusterRuntime) checkRunningNodes(tracker *runTracker) error {
	for _, id := range cr.nodeOrder {
		ns := cr.nodes[id]
		if ns.proc == nil {
			continue
		}
		if !ns.proc.done {
			select {
			case err := <-ns.proc.waitCh:
				ns.proc.done = true
				ns.proc.exitErr = err
			default:
				continue
			}
		}
		srv := ns.proc
		ns.proc = nil
		if !reapProcessGroup(srv.pgid) {
			tracker.leakedProcesses++
		}
		stderr := srv.stderrBuf.String()
		stdout := srv.stdoutBuf.String()
		combined := strings.TrimSpace(stderr)
		if combined == "" {
			combined = strings.TrimSpace(stdout)
		}
		if detectUsageError(stderr, extractExitCode(srv.exitErr)) {
			return fmt.Errorf("cluster node %q usage/flag error: %s", id, trimPreview(stderr))
		}
		if sig := detectCrashSignature(stderr + "\n" + stdout); sig != "" {
			if tracker.anyFaultTriggered {
				recordPostFaultCrash(tracker, fmt.Sprintf("cluster node %q crashed after fault (%s): %s", id, sig, trimPreview(combined)))
				continue
			}
			return fmt.Errorf("cluster node %q emitted crash/traceback (%s): %s", id, sig, trimPreview(combined))
		}
		if isSignaledExit(srv.exitErr) {
			if tracker.anyFaultTriggered {
				recordPostFaultCrash(tracker, fmt.Sprintf("cluster node %q terminated by signal after fault (%v): %s", id, srv.exitErr, trimPreview(combined)))
				continue
			}
			return fmt.Errorf("cluster node %q terminated unexpectedly by signal: %v (%s)", id, srv.exitErr, trimPreview(combined))
		}
		if srv.exitErr != nil {
			if tracker.anyFaultTriggered {
				tracker.recoveryFailed = true
				tracker.postFaultFailures++
				if tracker.recoveryReason == "" {
					tracker.recoveryReason = fmt.Sprintf("cluster node %q exited abnormally after fault: %v (%s)", id, srv.exitErr, trimPreview(combined))
				}
				continue
			}
			return fmt.Errorf("cluster node %q exited unexpectedly before fault: %v (%s)", id, srv.exitErr, trimPreview(combined))
		}
	}
	return nil
}

func (cr *clusterRuntime) startNode(ctx context.Context, nodeID string, base map[string]string, tracker *runTracker) error {
	ns, ok := cr.nodes[nodeID]
	if !ok {
		return fmt.Errorf("unknown cluster node %q", nodeID)
	}
	if ns.proc != nil {
		if !ns.proc.done {
			select {
			case err := <-ns.proc.waitCh:
				ns.proc.done = true
				ns.proc.exitErr = err
			default:
				return nil
			}
		}
		if err := cr.checkRunningNodes(tracker); err != nil {
			return err
		}
	}

	vars := cr.nodeVars(base, ns)
	argv := cr.buildNodeArgv(ns, vars)
	if len(argv) == 0 {
		return fmt.Errorf("cluster node %q resolved empty command", nodeID)
	}
	env := cr.buildNodeEnv(ns, vars)

	// Release this node's loopback port reservation immediately before spawning the daemon
	// so parallel runs cannot claim the port while earlier steps/nodes start up.
	ns.releaseReservation()

	const maxBindRetries = 2
	for attempt := 0; ; attempt++ {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir = ns.stateDir
		cmd.Env = env
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		stdoutBuf := &limitedBuffer{max: maxCapturedOutput}
		stderrBuf := &limitedBuffer{max: maxCapturedOutput}
		cmd.Stdout = stdoutBuf
		cmd.Stderr = stderrBuf

		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start cluster node %q (%q): %w", nodeID, argv[0], err)
		}
		srv := &managedHTTPServer{
			cmd:       cmd,
			pgid:      cmd.Process.Pid,
			waitCh:    make(chan error, 1),
			stdoutBuf: stdoutBuf,
			stderrBuf: stderrBuf,
		}
		go func() {
			srv.waitCh <- cmd.Wait()
		}()

		readyErr := cr.waitNodeReady(ctx, ns, srv)
		if readyErr == nil {
			ns.proc = srv
			tracker.clusterNodesStarted++
			return nil
		}

		exitedBeforeStop := srv.done
		preStopExitErr := srv.exitErr
		if leaked := stopHTTPServer(srv, cr.shutdownTimeout, true); leaked {
			tracker.leakedProcesses++
		}
		stderr := srv.stderrBuf.String()
		stdout := srv.stdoutBuf.String()
		combined := strings.TrimSpace(stderr)
		if combined == "" {
			combined = strings.TrimSpace(stdout)
		}
		allOutput := strings.TrimSpace(stderr + "\n" + stdout)
		if ctx.Err() != nil {
			return fmt.Errorf("cluster node %q startup canceled: %w", nodeID, ctx.Err())
		}
		// Retry transient pre-fault loopback bind collisions cleanly.
		if !tracker.anyFaultTriggered && exitedBeforeStop && attempt < maxBindRetries &&
			strings.Contains(strings.ToLower(allOutput), "address already in use") {
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-timer.C:
				continue
			case <-ctx.Done():
				timer.Stop()
				return fmt.Errorf("cluster node %q startup canceled: %w", nodeID, ctx.Err())
			}
		}
		if detectUsageError(stderr, extractExitCode(preStopExitErr)) {
			return fmt.Errorf("cluster node %q usage/flag error: %s", nodeID, trimPreview(stderr))
		}
		if sig := detectCrashSignature(stderr + "\n" + stdout); sig != "" {
			if tracker.anyFaultTriggered {
				tracker.pendingOnDiskRecovery = false
				tracker.pendingClusterFaultStep = false
				recordPostFaultCrash(tracker, fmt.Sprintf("cluster node %q crashed during post-fault startup (%s): %s", nodeID, sig, trimPreview(combined)))
				return nil
			}
			return fmt.Errorf("cluster node %q crashed during startup (%s): %s", nodeID, sig, trimPreview(combined))
		}
		if exitedBeforeStop && isSignaledExit(preStopExitErr) {
			if tracker.anyFaultTriggered {
				tracker.pendingOnDiskRecovery = false
				tracker.pendingClusterFaultStep = false
				recordPostFaultCrash(tracker, fmt.Sprintf("cluster node %q terminated by signal during post-fault startup (%v): %s", nodeID, preStopExitErr, trimPreview(combined)))
				return nil
			}
			return fmt.Errorf("cluster node %q terminated by signal during startup: %v: %s", nodeID, preStopExitErr, trimPreview(combined))
		}
		if tracker.anyFaultTriggered {
			tracker.pendingOnDiskRecovery = false
			tracker.pendingClusterFaultStep = false
			tracker.recoveryFailed = true
			tracker.postFaultFailures++
			if tracker.recoveryReason == "" {
				if combined != "" {
					tracker.recoveryReason = fmt.Sprintf("node %s: %v (%s)", nodeID, readyErr, trimPreview(combined))
				} else {
					tracker.recoveryReason = fmt.Sprintf("node %s: %v", nodeID, readyErr)
				}
			}
			return nil
		}
		return fmt.Errorf("cluster node %q failed baseline startup: %w (%s)", nodeID, readyErr, trimPreview(combined))
	}
}

func (cr *clusterRuntime) waitNodeReady(ctx context.Context, ns *clusterNodeState, srv *managedHTTPServer) error {
	deadline := time.NewTimer(cr.readyTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()

	probeTCP := func(addr string) bool {
		d := net.Dialer{Timeout: 200 * time.Millisecond}
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}

	lastReason := fmt.Sprintf("peer_addr %s (tcp)", ns.realAddr)
	probe := func() bool {
		if !probeTCP(ns.realAddr) {
			lastReason = fmt.Sprintf("peer_addr %s (tcp)", ns.realAddr)
			return false
		}
		if cr.readyMode == "http" {
			probeCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
			defer cancel()
			label := "peer_addr"
			probeAddr := ns.realAddr
			if ns.hasClientPort && ns.clientAddr != ns.realAddr {
				label = "client_addr"
				probeAddr = ns.clientAddr
			}
			healthURL := "http://" + probeAddr + cr.healthPath
			req, err := newIsolatedHTTPRequest(probeCtx, http.MethodGet, healthURL, nil)
			if err != nil {
				lastReason = fmt.Sprintf("%s %s (%s): %v", label, probeAddr, healthURL, err)
				return false
			}
			resp, err := cr.httpClient.Do(req)
			if err != nil {
				lastReason = fmt.Sprintf("%s %s (%s): %v", label, probeAddr, healthURL, err)
				return false
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return true
			}
			lastReason = fmt.Sprintf("%s %s (%s): HTTP %d", label, probeAddr, healthURL, resp.StatusCode)
			return false
		}
		if ns.hasClientPort && ns.clientAddr != ns.realAddr {
			if !probeTCP(ns.clientAddr) {
				lastReason = fmt.Sprintf("client_addr %s (tcp)", ns.clientAddr)
				return false
			}
		}
		return true
	}

	if probe() {
		return nil
	}
	for {
		select {
		case err := <-srv.waitCh:
			srv.done = true
			srv.exitErr = err
			if err != nil {
				return fmt.Errorf("cluster node %q exited before ready: %w", ns.spec.ID, err)
			}
			return fmt.Errorf("cluster node %q exited with code 0 before ready", ns.spec.ID)
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("cluster node %q did not become ready on %s within %s", ns.spec.ID, lastReason, cr.readyTimeout)
		case <-ticker.C:
			if probe() {
				return nil
			}
		}
	}
}

func (cr *clusterRuntime) stopNode(nodeID string, tracker *runTracker, immediateKill bool) error {
	ns, ok := cr.nodes[nodeID]
	if !ok {
		return fmt.Errorf("unknown cluster node %q", nodeID)
	}
	if ns.proc == nil {
		return nil
	}
	srv := ns.proc
	ns.proc = nil
	if leaked := stopHTTPServer(srv, cr.shutdownTimeout, immediateKill); leaked {
		tracker.leakedProcesses++
	}
	stderr := srv.stderrBuf.String()
	stdout := srv.stdoutBuf.String()
	if sig := detectCrashSignature(stderr + "\n" + stdout); sig != "" {
		if tracker.anyFaultTriggered {
			recordPostFaultCrash(tracker, fmt.Sprintf("cluster node %q crashed during post-fault stop (%s): %s", nodeID, sig, trimPreview(stderr)))
		} else {
			return fmt.Errorf("cluster node %q emitted crash/traceback during stop (%s): %s", nodeID, sig, trimPreview(stderr))
		}
	}
	return nil
}

func (cr *clusterRuntime) sigkillNode(nodeID string, stepIdx int, tracker *runTracker) (schema.FaultEvent, error) {
	ns, ok := cr.nodes[nodeID]
	if !ok {
		return schema.FaultEvent{}, fmt.Errorf("unknown cluster node %q", nodeID)
	}
	if ns.proc == nil {
		return schema.FaultEvent{
			StepIndex: stepIdx,
			Kind:      fault.KindSIGKILLNode,
			At:        nodeID,
			Triggered: false,
			Detail:    fmt.Sprintf("cluster node %q was not running", nodeID),
		}, nil
	}
	killed, leaked, crashErr := sigkillHTTPServer(ns.proc)
	ns.proc = nil
	if leaked {
		tracker.leakedProcesses++
	}
	if crashErr != nil {
		if tracker.anyFaultTriggered {
			recordPostFaultCrash(tracker, fmt.Sprintf("cluster node %q: %v", nodeID, crashErr))
		} else {
			return schema.FaultEvent{}, fmt.Errorf("cluster node %q: %w", nodeID, crashErr)
		}
	}
	if killed {
		tracker.anyFaultTriggered = true
		tracker.clusterSigkills++
	}
	detail := fmt.Sprintf("sent SIGKILL to cluster node %q process group", nodeID)
	if !killed {
		detail = fmt.Sprintf("cluster node %q had already exited before SIGKILL", nodeID)
	}
	return schema.FaultEvent{
		StepIndex: stepIdx,
		Kind:      fault.KindSIGKILLNode,
		At:        nodeID,
		Triggered: killed,
		Detail:    detail,
	}, nil
}

func (cr *clusterRuntime) syncProxyFaults(faultsApplied []schema.FaultEvent, tracker *runTracker) {
	if cr == nil || cr.proxy == nil {
		return
	}
	for _, ref := range cr.proxyFaultRefs {
		if ref.evIdx < 0 || ref.evIdx >= len(faultsApplied) {
			continue
		}
		if ref.activateOnStart {
			if tracker.clusterNodesStarted > 0 && !faultsApplied[ref.evIdx].Triggered {
				faultsApplied[ref.evIdx].Triggered = true
				tracker.anyFaultTriggered = true
			}
			continue
		}
		cnt := cr.proxy.RuleTriggeredCount(ref.ruleID)
		if cnt > 0 {
			faultsApplied[ref.evIdx].Triggered = true
			tracker.anyFaultTriggered = true
			tracker.pendingClusterFaultStep = false
			if !strings.Contains(faultsApplied[ref.evIdx].Detail, "fired=") {
				faultsApplied[ref.evIdx].Detail += fmt.Sprintf(" (fired=%d)", cnt)
			}
		}
	}
	st := cr.proxy.Stats()
	if st.SocketsSevered > 0 || st.ConnsBlocked > 0 || st.ConnsDropped > 0 || st.DelayedOps > 0 {
		tracker.pendingClusterFaultStep = false
	}
}

func (cr *clusterRuntime) teardown(tracker *runTracker, checkCrashes bool, immediateKill bool) error {
	if cr == nil || cr.closed {
		return nil
	}
	cr.closed = true
	cr.releaseAllReservations()
	var firstErr error
	for _, id := range cr.nodeOrder {
		if checkCrashes {
			if err := cr.stopNode(id, tracker, immediateKill); err != nil && firstErr == nil {
				firstErr = err
			}
		} else if ns := cr.nodes[id]; ns != nil && ns.proc != nil {
			srv := ns.proc
			ns.proc = nil
			if leaked := stopHTTPServer(srv, cr.shutdownTimeout, immediateKill); leaked {
				tracker.leakedProcesses++
			}
		}
	}
	if cr.proxy != nil {
		_ = cr.proxy.Close()
		st := cr.proxy.Stats()
		tracker.proxySocketsSevered = st.SocketsSevered
		tracker.proxyConnsBlocked = st.ConnsBlocked
		tracker.proxyConnsDropped = st.ConnsDropped
		tracker.proxyDelayedOps = st.DelayedOps
		tracker.proxyLeakedConns = st.ActiveConns
	}
	if cr.httpClient != nil {
		cr.httpClient.CloseIdleConnections()
	}
	return firstErr
}

func resolveNodeArg(st schema.Step) string {
	if n := strings.TrimSpace(st.Args["node"]); n != "" {
		return n
	}
	if n := strings.TrimSpace(st.Key); n != "" {
		return n
	}
	return strings.TrimSpace(st.At)
}

func resolvePairArgs(st schema.Step) (from, to string) {
	from = strings.TrimSpace(st.Args["from"])
	to = strings.TrimSpace(st.Args["to"])
	if from == "" && to == "" {
		if st.Key != "" && st.Value != "" {
			from = strings.TrimSpace(st.Key)
			to = strings.TrimSpace(st.Value)
		} else if st.Key != "" {
			to = strings.TrimSpace(st.Key)
		} else if st.At != "" {
			if lhs, rhs, ok := strings.Cut(st.At, "->"); ok {
				from = strings.TrimSpace(lhs)
				to = strings.TrimSpace(rhs)
			} else {
				to = strings.TrimSpace(st.At)
			}
		}
	}
	if to == "" && st.Args["node"] != "" {
		to = strings.TrimSpace(st.Args["node"])
	}
	return from, to
}

func (cr *clusterRuntime) resolveDelayArgs(st schema.Step) (from, to string, delayMS int, err error) {
	delayMS = st.TimeoutMS
	if delayMS == 0 {
		for _, k := range []string{"delay_ms", "ms", "timeout_ms"} {
			if raw := strings.TrimSpace(st.Args[k]); raw != "" {
				n, convErr := strconv.Atoi(raw)
				if convErr != nil || n < 0 {
					return "", "", 0, fmt.Errorf("invalid delay %s=%q", k, raw)
				}
				delayMS = n
				break
			}
		}
	}
	from = strings.TrimSpace(st.Args["from"])
	to = strings.TrimSpace(st.Args["to"])
	if to == "" {
		to = strings.TrimSpace(st.Args["node"])
	}
	if from == "" && to == "" {
		if st.Key != "" && st.Value != "" {
			// Support compact token "delay:node2:150" where Value is delay_ms and not a node ID.
			if delayMS == 0 {
				if _, isNode := cr.nodes[st.Value]; !isNode {
					if n, convErr := strconv.Atoi(strings.TrimSpace(st.Value)); convErr == nil && n >= 0 {
						return "", strings.TrimSpace(st.Key), n, nil
					}
				}
			}
			from = strings.TrimSpace(st.Key)
			to = strings.TrimSpace(st.Value)
		} else if st.Key != "" {
			to = strings.TrimSpace(st.Key)
		} else if st.At != "" {
			if lhs, rhs, ok := strings.Cut(st.At, "->"); ok {
				from = strings.TrimSpace(lhs)
				to = strings.TrimSpace(rhs)
			} else {
				to = strings.TrimSpace(st.At)
			}
		}
	}
	return from, to, delayMS, nil
}

func isClusterControlOp(op string) bool {
	switch op {
	case "start_cluster", "stop_cluster", "start_node", "stop_node", "restart_node",
		"sigkill_node", "isolate_node", "block_pair", "drop_next_conn", "delay", "heal_all",
		"wait", "sleep":
		return true
	default:
		return false
	}
}

func (cr *clusterRuntime) execClusterFault(
	kind string,
	st schema.Step,
	stepIdx int,
	faultsApplied *[]schema.FaultEvent,
	tracker *runTracker,
) error {
	switch kind {
	case fault.KindSIGKILLNode:
		nodeID := resolveNodeArg(st)
		if nodeID == "" {
			return fmt.Errorf("step %d: sigkill_node requires target node id (key, at, or args.node)", stepIdx)
		}
		ev, err := cr.sigkillNode(nodeID, stepIdx, tracker)
		if err != nil {
			return err
		}
		*faultsApplied = append(*faultsApplied, ev)
		return nil

	case fault.KindIsolateNode:
		nodeID := resolveNodeArg(st)
		if nodeID == "" {
			return fmt.Errorf("step %d: isolate_node requires target node id (key, at, or args.node)", stepIdx)
		}
		severed, err := cr.proxy.IsolateNode(nodeID)
		if err != nil {
			return fmt.Errorf("step %d: isolate_node: %w", stepIdx, err)
		}
		triggered := tracker.clusterNodesStarted > 0 || severed > 0
		if triggered {
			tracker.anyFaultTriggered = true
		}
		if severed == 0 {
			tracker.pendingClusterFaultStep = true
		}
		evIdx := len(*faultsApplied)
		*faultsApplied = append(*faultsApplied, schema.FaultEvent{
			StepIndex: stepIdx,
			Kind:      fault.KindIsolateNode,
			At:        nodeID,
			Triggered: triggered,
			Detail:    fmt.Sprintf("isolated cluster node %q (severed %d active socket(s))", nodeID, severed),
		})
		if !triggered {
			cr.proxyFaultRefs = append(cr.proxyFaultRefs, proxyFaultRef{
				evIdx:           evIdx,
				kind:            fault.KindIsolateNode,
				activateOnStart: true,
			})
		}
		return nil

	case fault.KindBlockPair:
		from, to := resolvePairArgs(st)
		if from == "" || to == "" {
			return fmt.Errorf("step %d: block_pair requires both source and destination nodes (key+value or args.from+args.to)", stepIdx)
		}
		bidir := strings.EqualFold(strings.TrimSpace(st.Args["bidirectional"]), "true")
		severed, err := cr.proxy.BlockPair(from, to, bidir)
		if err != nil {
			return fmt.Errorf("step %d: block_pair: %w", stepIdx, err)
		}
		triggered := tracker.clusterNodesStarted > 0 || severed > 0
		if triggered {
			tracker.anyFaultTriggered = true
		}
		if severed == 0 {
			tracker.pendingClusterFaultStep = true
		}
		arrow := "->"
		if bidir {
			arrow = "<->"
		}
		evIdx := len(*faultsApplied)
		*faultsApplied = append(*faultsApplied, schema.FaultEvent{
			StepIndex: stepIdx,
			Kind:      fault.KindBlockPair,
			At:        from + arrow + to,
			Triggered: triggered,
			Detail:    fmt.Sprintf("blocked link %s%s%s (severed %d active socket(s))", from, arrow, to, severed),
		})
		if !triggered {
			cr.proxyFaultRefs = append(cr.proxyFaultRefs, proxyFaultRef{
				evIdx:           evIdx,
				kind:            fault.KindBlockPair,
				activateOnStart: true,
			})
		}
		return nil

	case fault.KindDropNextConn:
		from, to := resolvePairArgs(st)
		if from == "" && to == "" {
			return fmt.Errorf("step %d: drop_next_conn requires target node or pair (key/value or args.from/args.to)", stepIdx)
		}
		cnt := st.Count
		if cnt <= 0 {
			cnt = 1
		}
		ruleID, err := cr.proxy.DropNextConn(from, to, cnt)
		if err != nil {
			return fmt.Errorf("step %d: drop_next_conn: %w", stepIdx, err)
		}
		tracker.pendingClusterFaultStep = true
		label := formatLinkLabel(from, to)
		evIdx := len(*faultsApplied)
		*faultsApplied = append(*faultsApplied, schema.FaultEvent{
			StepIndex: stepIdx,
			Kind:      fault.KindDropNextConn,
			At:        label,
			Triggered: false,
			Detail:    fmt.Sprintf("armed drop_next_conn x%d on %s", cnt, label),
		})
		cr.proxyFaultRefs = append(cr.proxyFaultRefs, proxyFaultRef{
			evIdx:  evIdx,
			ruleID: ruleID,
			kind:   fault.KindDropNextConn,
		})
		return nil

	case fault.KindDelay:
		from, to, delayMS, err := cr.resolveDelayArgs(st)
		if err != nil {
			return fmt.Errorf("step %d: %w", stepIdx, err)
		}
		if from == "" && to == "" {
			return fmt.Errorf("step %d: delay requires target node or pair (key/value or args.from/args.to)", stepIdx)
		}
		if delayMS <= 0 {
			return fmt.Errorf("step %d: delay requires positive timeout_ms (or args.delay_ms)", stepIdx)
		}
		ruleID, err := cr.proxy.SetDelay(from, to, time.Duration(delayMS)*time.Millisecond)
		if err != nil {
			return fmt.Errorf("step %d: delay: %w", stepIdx, err)
		}
		tracker.pendingClusterFaultStep = true
		label := formatLinkLabel(from, to)
		evIdx := len(*faultsApplied)
		*faultsApplied = append(*faultsApplied, schema.FaultEvent{
			StepIndex: stepIdx,
			Kind:      fault.KindDelay,
			At:        label,
			Triggered: false,
			Detail:    fmt.Sprintf("configured %dms TCP delay on %s", delayMS, label),
		})
		cr.proxyFaultRefs = append(cr.proxyFaultRefs, proxyFaultRef{
			evIdx:  evIdx,
			ruleID: ruleID,
			kind:   fault.KindDelay,
		})
		return nil

	case fault.KindHealAll:
		cleared := cr.proxy.HealAll()
		*faultsApplied = append(*faultsApplied, schema.FaultEvent{
			StepIndex: stepIdx,
			Kind:      fault.KindHealAll,
			Triggered: false,
			Detail:    fmt.Sprintf("healed cluster network (%d active rule(s) cleared)", cleared),
		})
		return nil

	default:
		return fmt.Errorf("step %d: unsupported cluster fault kind %q", stepIdx, kind)
	}
}

func formatLinkLabel(from, to string) string {
	f := from
	if f == "" {
		f = "*"
	}
	t := to
	if t == "" {
		t = "*"
	}
	return f + "->" + t
}

func (cr *clusterRuntime) runClusterStep(
	ctx context.Context,
	st schema.Step,
	stepIdx int,
	activeFault *armedFault,
	bVars map[string]string,
	stepTimeout time.Duration,
	readOnlySet map[string]struct{},
	faultsApplied *[]schema.FaultEvent,
	tracker *runTracker,
) (schema.FaultEvent, bool, error) {
	if err := cr.checkRunningNodes(tracker); err != nil {
		return schema.FaultEvent{}, false, err
	}

	untriggeredArmed := func(detail string) (schema.FaultEvent, bool, error) {
		if activeFault == nil {
			return schema.FaultEvent{}, false, nil
		}
		return schema.FaultEvent{
			StepIndex: activeFault.stepIndex,
			Kind:      activeFault.step.Kind,
			At:        activeFault.step.At,
			Path:      activeFault.step.Path,
			Triggered: false,
			Detail:    detail,
		}, true, nil
	}

	switch st.Op {
	case "start_cluster":
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
		tracker.pendingClusterFaultStep = false
		for _, id := range cr.nodeOrder {
			if err := cr.startNode(ctx, id, bVars, tracker); err != nil {
				return schema.FaultEvent{}, false, err
			}
		}
		cr.syncProxyFaults(*faultsApplied, tracker)
		return untriggeredArmed("start_cluster step did not trigger armed fault")

	case "stop_cluster":
		for _, id := range cr.nodeOrder {
			if err := cr.stopNode(id, tracker, false); err != nil {
				return schema.FaultEvent{}, false, err
			}
		}
		return untriggeredArmed("stop_cluster step did not trigger armed fault")

	case "start_node":
		nodeID := resolveNodeArg(st)
		if nodeID == "" {
			return schema.FaultEvent{}, false, fmt.Errorf("step %d: start_node requires node id", stepIdx)
		}
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
		tracker.pendingClusterFaultStep = false
		if err := cr.startNode(ctx, nodeID, bVars, tracker); err != nil {
			return schema.FaultEvent{}, false, err
		}
		cr.syncProxyFaults(*faultsApplied, tracker)
		return untriggeredArmed("start_node step did not trigger armed fault")

	case "stop_node":
		nodeID := resolveNodeArg(st)
		if nodeID == "" {
			return schema.FaultEvent{}, false, fmt.Errorf("step %d: stop_node requires node id", stepIdx)
		}
		if err := cr.stopNode(nodeID, tracker, false); err != nil {
			return schema.FaultEvent{}, false, err
		}
		return untriggeredArmed("stop_node step did not trigger armed fault")

	case "restart_node":
		nodeID := resolveNodeArg(st)
		if nodeID == "" {
			return schema.FaultEvent{}, false, fmt.Errorf("step %d: restart_node requires node id", stepIdx)
		}
		tracker.stepsExecuted++
		tracker.pendingOnDiskRecovery = false
		tracker.pendingClusterFaultStep = false
		if err := cr.stopNode(nodeID, tracker, false); err != nil {
			return schema.FaultEvent{}, false, err
		}
		if err := cr.startNode(ctx, nodeID, bVars, tracker); err != nil {
			return schema.FaultEvent{}, false, err
		}
		cr.syncProxyFaults(*faultsApplied, tracker)
		return untriggeredArmed("restart_node step did not trigger armed fault")

	case "sigkill_node", "isolate_node", "block_pair", "drop_next_conn", "delay", "heal_all":
		if err := cr.execClusterFault(st.Op, st, stepIdx, faultsApplied, tracker); err != nil {
			return schema.FaultEvent{}, false, err
		}
		return untriggeredArmed(st.Op + " step did not trigger prior armed fault")

	case "wait", "sleep":
		if _, hasTpl := cr.prepared.Manifest.StepTemplates[st.Op]; !hasTpl {
			ms := st.TimeoutMS
			if ms <= 0 {
				ms = 50
			}
			d := time.Duration(ms) * time.Millisecond
			if d > stepTimeout {
				d = stepTimeout
			}
			timer := time.NewTimer(d)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return schema.FaultEvent{}, false, ctx.Err()
			}
			tracker.stepsExecuted++
			tracker.pendingClusterFaultStep = false
			cr.syncProxyFaults(*faultsApplied, tracker)
			if err := cr.checkRunningNodes(tracker); err != nil {
				return schema.FaultEvent{}, false, err
			}
			return untriggeredArmed("wait step did not trigger armed fault")
		}
	}

	// Execute workload step via cluster.step_cmd.
	m := cr.prepared.Manifest
	if len(m.Cluster.StepCmd) == 0 {
		return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s): cluster adapter requires cluster.step_cmd for workload steps", stepIdx, st.Op)
	}

	cVars := cr.clusterVars(bVars)
	vars := stepVars(cVars, st)
	argv := buildClusterStepArgv(cr.prepared, st, vars)
	if len(argv) == 0 {
		return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s): cluster.step_cmd resolved empty argv", stepIdx, st.Op)
	}

	beforeOffset := fileSizeOrZero(cr.faultEventsPath)
	env := cr.buildClusterStepEnv(vars, &st, "")
	sr, err := execManagedSubprocess(ctx, managedExecConfig{
		Argv:    argv,
		Dir:     cr.stateDir,
		Env:     env,
		Timeout: stepTimeout,
		Armed:   activeFault,
	})
	if err != nil {
		return schema.FaultEvent{}, false, err
	}
	if sr.Leaked {
		tracker.leakedProcesses++
	}

	cr.syncProxyFaults(*faultsApplied, tracker)
	newRecs, _ := readNewFaultEvents(cr.faultEventsPath, beforeOffset)
	svcEv, svcHasEv := applyRecordedServiceFaultEvents(stepIdx, activeFault, sr, newRecs, tracker)

	tracker.stepsExecuted++
	tracker.pendingOnDiskRecovery = false
	tracker.pendingClusterFaultStep = false

	if detectUsageError(sr.Stderr, sr.ExitCode) {
		return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) cluster step_cmd usage/flag error: %s", stepIdx, st.Op, trimPreview(sr.Stderr))
	}
	if sig := detectCrashSignature(sr.Stderr); sig != "" {
		faultActive := tracker.anyFaultTriggered || (activeFault != nil && sr.FaultTriggered) || (svcHasEv && svcEv.Triggered)
		if !faultActive {
			return schema.FaultEvent{}, false, fmt.Errorf("step %d (%s) cluster step_cmd emitted crash/traceback (%s): %s", stepIdx, st.Op, sig, trimPreview(sr.Stderr))
		}
		ev := svcEv
		hasEv := svcHasEv
		if !hasEv && activeFault != nil {
			hasEv = true
			ev = schema.FaultEvent{
				StepIndex: activeFault.stepIndex,
				Kind:      activeFault.step.Kind,
				At:        activeFault.step.At,
				Path:      activeFault.step.Path,
				Triggered: sr.FaultTriggered,
				Detail:    sr.FaultDetail,
			}
			if sr.FaultTriggered {
				tracker.anyFaultTriggered = true
			}
		}
		recordPostFaultCrash(tracker, fmt.Sprintf("step %d (%s) cluster step_cmd crashed after fault (%s): %s", stepIdx, st.Op, sig, trimPreview(sr.Stderr)))
		return ev, hasEv, nil
	}

	ev := svcEv
	hasEv := svcHasEv
	if activeFault != nil && !fault.IsServiceFaultKind(activeFault.step.Kind) {
		hasEv = true
		ev = schema.FaultEvent{
			StepIndex: activeFault.stepIndex,
			Kind:      activeFault.step.Kind,
			At:        activeFault.step.At,
			Path:      activeFault.step.Path,
			Triggered: sr.FaultTriggered,
			Detail:    sr.FaultDetail,
		}
		if sr.FaultTriggered {
			tracker.anyFaultTriggered = true
		}
	}

	if err := cr.checkRunningNodes(tracker); err != nil {
		return ev, hasEv, err
	}

	if activeFault != nil && !fault.IsServiceFaultKind(activeFault.step.Kind) && sr.FaultTriggered {
		switch activeFault.step.Kind {
		case fault.KindSIGKILL, fault.KindPartialWrite:
			if !sr.KilledBySIGKILL {
				return ev, true, fmt.Errorf("step %d (%s) armed %s did not terminate via SIGKILL (exit=%d)", stepIdx, st.Op, activeFault.step.Kind, sr.ExitCode)
			}
			recordInDoubtStep(tracker, st)
			return ev, true, nil
		case fault.KindTimeout:
			if sr.TimedOut {
				tracker.timeoutFaults++
				recordInDoubtStep(tracker, st)
				return ev, true, nil
			}
		case fault.KindFailpoint:
			if sr.TimedOut {
				return ev, true, fmt.Errorf("step %d (%s) timed out unexpectedly after failpoint activation", stepIdx, st.Op)
			}
			if sr.KilledBySIGKILL || sr.Signal != 0 {
				return ev, true, fmt.Errorf("step %d (%s) terminated abnormally after failpoint activation (signal=%v)", stepIdx, st.Op, sr.Signal)
			}
			recordInDoubtStep(tracker, st)
			return ev, true, nil
		case fault.KindClosedPipe:
			if sr.TimedOut {
				return ev, true, fmt.Errorf("step %d (%s) timed out unexpectedly after closed_pipe activation", stepIdx, st.Op)
			}
			tracker.epipeRuns++
			if sr.Signal != 0 {
				if sr.Signal == syscall.SIGPIPE && activeFault.step.At == "" {
					tracker.epipeSignaledSIGPIPE++
					recordInDoubtStep(tracker, st)
					return ev, true, nil
				}
				return ev, true, fmt.Errorf("step %d (%s) terminated unexpectedly by signal %v after closed_pipe", stepIdx, st.Op, sr.Signal)
			}
			if sr.ExitCode == 0 {
				tracker.epipeSilentZeroExits++
			} else {
				tracker.epipeNonZeroExits++
			}
			recordInDoubtStep(tracker, st)
			return ev, true, nil
		}
	}

	if sr.TimedOut {
		return ev, hasEv, fmt.Errorf("step %d (%s) cluster step_cmd timed out unexpectedly", stepIdx, st.Op)
	}
	if sr.KilledBySIGKILL || sr.Signal != 0 {
		if tracker.anyFaultTriggered && !sr.KilledBySIGKILL {
			recordPostFaultCrash(tracker, fmt.Sprintf("step %d (%s) cluster step_cmd terminated by signal %v after fault", stepIdx, st.Op, sr.Signal))
			return ev, hasEv, nil
		}
		return ev, hasEv, fmt.Errorf("step %d (%s) cluster step_cmd terminated unexpectedly by signal %v", stepIdx, st.Op, sr.Signal)
	}
	if sr.ExitCode != 0 {
		if len(readOnlySet) > 0 && strings.Contains(strings.ToLower(sr.Stderr), "permission denied") {
			return ev, hasEv, nil
		}
		if tracker.anyFaultTriggered && tracker.clusterNodesStarted > 0 {
			tracker.postFaultFailures++
			tracker.recoveryFailed = true
			if tracker.recoveryReason == "" {
				detail := trimPreview(sr.Stderr)
				if detail == "" {
					detail = fmt.Sprintf("cluster step %d (%s) exited with code %d", stepIdx, st.Op, sr.ExitCode)
				}
				tracker.recoveryReason = detail
			}
			return ev, hasEv, nil
		}
		return ev, hasEv, fmt.Errorf("step %d (%s) cluster step_cmd exited with code %d before any fault: %s", stepIdx, st.Op, sr.ExitCode, trimPreview(sr.Stderr))
	}

	recordAckedStep(tracker, st)
	return ev, hasEv, nil
}

func buildClusterStepArgv(prepared *Prepared, st schema.Step, vars map[string]string) []string {
	m := prepared.Manifest
	argv := expandSlice(m.Cluster.StepCmd, vars)
	if len(argv) == 0 {
		return nil
	}
	argv[0] = resolveCommandBinary(argv[0], prepared.WorkDir)
	if tpl, ok := m.StepTemplates[st.Op]; ok && tpl.Args != nil {
		return append(argv, expandSlice(tpl.Args, vars)...)
	}
	if tpl, ok := m.StepTemplates["*"]; ok && tpl.Args != nil {
		return append(argv, expandSlice(tpl.Args, vars)...)
	}
	if st.Op != "" && st.Op != "run" && st.Op != "exec" && st.Op != "invoke" {
		argv = append(argv, "--op", st.Op)
	}
	if st.Key != "" {
		argv = append(argv, "--key", st.Key)
	}
	if st.Value != "" {
		argv = append(argv, "--value", st.Value)
	}
	if st.Path != "" {
		argv = append(argv, "--path", st.Path)
	}
	if st.Generation != 0 {
		argv = append(argv, "--generation", strconv.FormatInt(st.Generation, 10))
	}
	if st.Bytes > 0 {
		argv = append(argv, "--bytes", strconv.Itoa(st.Bytes))
	}
	if st.Count > 0 {
		argv = append(argv, "--count", strconv.Itoa(st.Count))
	}
	if len(st.Args) > 0 {
		keys := make([]string, 0, len(st.Args))
		for k := range st.Args {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			argv = append(argv, "--arg", k+"="+st.Args[k])
		}
	}
	return argv
}
