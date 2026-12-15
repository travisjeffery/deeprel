package target_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/travisjeffery/deeprel/internal/oracle"
	"github.com/travisjeffery/deeprel/internal/schema"
	"github.com/travisjeffery/deeprel/internal/shrink"
	"github.com/travisjeffery/deeprel/internal/target"
)

func writeSyntheticClusterRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	goMod := "module example.com/clusterdemo\n\ngo 1.24\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}

	src := `package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type topologyDoc struct {
	Nodes map[string]struct {
		ID         string            ` + "`json:\"id\"`" + `
		Addr       string            ` + "`json:\"addr\"`" + `
		ClientAddr string            ` + "`json:\"client_addr\"`" + `
		StateDir   string            ` + "`json:\"state_dir\"`" + `
		Peers      map[string]string ` + "`json:\"peers\"`" + `
	} ` + "`json:\"nodes\"`" + `
}

type nodeState struct {
	mu           sync.Mutex
	id           string
	mode         string
	stateDir     string
	peers        map[string]string
	persistent   map[string]net.Conn
	severs       int
	staleWrites  int
	ackedWrites  int
	replicatedTo int
}

func (n *nodeState) logEvent(name string, payload map[string]any) {
	path := filepath.Join(n.stateDir, "events.jsonl")
	payload["node"] = n.id
	payload["event"] = name
	raw, _ := json.Marshal(payload)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	_, _ = f.Write(append(raw, '\n'))
	_ = f.Sync()
	_ = f.Close()
}

func (n *nodeState) connectPersistentPeers() int {
	n.mu.Lock()
	peersCopy := make(map[string]string, len(n.peers))
	for k, v := range n.peers {
		peersCopy[k] = v
	}
	n.mu.Unlock()

	connected := 0
	for peerID, addr := range peersCopy {
		n.mu.Lock()
		_, already := n.persistent[peerID]
		n.mu.Unlock()
		if already {
			connected++
			continue
		}
		c, err := net.DialTimeout("tcp", addr, 400*time.Millisecond)
		if err != nil {
			continue
		}
		// Send initial HELLO over persistent link and verify PONG.
		_ = c.SetDeadline(time.Now().Add(400 * time.Millisecond))
		_, wErr := io.WriteString(c, "HELLO "+n.id+"\n")
		if wErr != nil {
			_ = c.Close()
			continue
		}
		r := bufio.NewReader(c)
		line, rErr := r.ReadString('\n')
		if rErr != nil || !strings.HasPrefix(strings.TrimSpace(line), "PONG") {
			_ = c.Close()
			continue
		}
		_ = c.SetDeadline(time.Time{})

		n.mu.Lock()
		n.persistent[peerID] = c
		n.mu.Unlock()
		connected++

		// Watch persistent connection for immediate severing on partition/isolation!
		go func(pid string, conn net.Conn, reader *bufio.Reader) {
			_, err := reader.ReadString('\n')
			_ = conn.Close()
			n.mu.Lock()
			if cur, ok := n.persistent[pid]; ok && cur == conn {
				delete(n.persistent, pid)
			}
			n.severs++
			n.mu.Unlock()
			n.logEvent("socket_severed", map[string]any{"peer": pid, "err": fmt.Sprintf("%v", err)})
		}(peerID, c, r)
	}
	return connected
}

func (n *nodeState) replicatePeer(peerID, key, val string) (int64, error) {
	addr := n.peers[peerID]
	if addr == "" {
		return 0, fmt.Errorf("unknown peer %s", peerID)
	}
	start := time.Now()
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return time.Since(start).Milliseconds(), err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(750 * time.Millisecond))
	if _, err := io.WriteString(c, fmt.Sprintf("REPL %s %s\n", key, val)); err != nil {
		return time.Since(start).Milliseconds(), err
	}
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return elapsed, err
	}
	if !strings.HasPrefix(strings.TrimSpace(line), "OK") {
		return elapsed, fmt.Errorf("bad repl ack: %q", strings.TrimSpace(line))
	}
	return elapsed, nil
}

func runDaemon(mode string) int {
	nodeID := os.Getenv("DEEPREL_NODE_ID")
	peerAddr := os.Getenv("DEEPREL_NODE_ADDR")
	clientAddr := os.Getenv("DEEPREL_CLIENT_ADDR")
	stateDir := os.Getenv("DEEPREL_NODE_STATE_DIR")
	if nodeID == "" || peerAddr == "" || stateDir == "" {
		fmt.Fprintln(os.Stderr, "missing DEEPREL_NODE_* env vars")
		return 2
	}

	// Simulate crash-on-restart bug when marker file already exists from prior run.
	bootMarker := filepath.Join(stateDir, "boot.count")
	bootCount := 0
	if raw, err := os.ReadFile(bootMarker); err == nil {
		bootCount, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
	}
	bootCount++
	_ = os.WriteFile(bootMarker, []byte(strconv.Itoa(bootCount)+"\n"), 0o644)
	if mode == "crash-on-restart" && bootCount > 1 {
		fmt.Fprintln(os.Stderr, "panic: corrupted journal state on restart")
		return 2
	}

	peers := make(map[string]string)
	for _, entry := range strings.Split(os.Getenv("DEEPREL_PEERS"), ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(entry), "="); ok && k != "" && v != "" {
			peers[k] = v
		}
	}

	ns := &nodeState{
		id:         nodeID,
		mode:       mode,
		stateDir:   stateDir,
		peers:      peers,
		persistent: make(map[string]net.Conn),
	}

	peerLn, err := net.Listen("tcp", peerAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen peer %s: %v\n", peerAddr, err)
		return 1
	}
	defer peerLn.Close()

	clientLn, err := net.Listen("tcp", clientAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen client %s: %v\n", clientAddr, err)
		return 1
	}
	defer clientLn.Close()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = peerLn.Close()
		_ = clientLn.Close()
		ns.mu.Lock()
		for _, c := range ns.persistent {
			_ = c.Close()
		}
		ns.mu.Unlock()
	}()

	// Peer TCP protocol server (keeps HELLO connections open persistently until severed!).
	go func() {
		for {
			conn, err := peerLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					fields := strings.Fields(line)
					if len(fields) == 0 {
						continue
					}
					switch fields[0] {
					case "HELLO":
						_, _ = io.WriteString(c, "PONG "+nodeID+"\n")
					case "REPL":
						if len(fields) >= 3 {
							ns.logEvent("replicated", map[string]any{"key": fields[1], "value": fields[2]})
						}
						_, _ = io.WriteString(c, "OK\n")
					default:
						_, _ = io.WriteString(c, "ERR unknown\n")
					}
				}
			}(conn)
		}
	}()

	// Client TCP protocol server.
	for {
		conn, err := clientLn.Accept()
		if err != nil {
			return 0
		}
		go func(c net.Conn) {
			defer c.Close()
			r := bufio.NewReader(c)
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				return
			}
			switch fields[0] {
			case "CONNECT_PEERS":
				cnt := ns.connectPersistentPeers()
				_, _ = fmt.Fprintf(c, "OK connected=%d\n", cnt)
			case "WRITE":
				if len(fields) < 3 {
					_, _ = io.WriteString(c, "ERR args\n")
					return
				}
				key, val := fields[1], fields[2]
				acks := 0
				for pid := range ns.peers {
					if _, rErr := ns.replicatePeer(pid, key, val); rErr == nil {
						acks++
					}
				}
				// Majority quorum for 3 nodes requires at least 1 peer ack (self + 1 peer = 2/3).
				if acks >= 1 {
					ns.mu.Lock()
					ns.ackedWrites++
					ns.mu.Unlock()
					ns.logEvent("commit", map[string]any{"key": key, "value": val, "acks": acks})
					_, _ = fmt.Fprintf(c, "OK acks=%d\n", acks)
					return
				}
				// Isolated node without quorum!
				if ns.mode == "buggy" {
					// Bug: stale partitioned leader accepts write without quorum!
					ns.mu.Lock()
					ns.staleWrites++
					ns.mu.Unlock()
					ns.logEvent("stale_commit", map[string]any{"key": key, "value": val})
					_, _ = io.WriteString(c, "OK stale=1\n")
					return
				}
				// Fixed: fences stale leader write cleanly when quorum unreachable.
				ns.logEvent("fenced_reject", map[string]any{"key": key, "value": val})
				_, _ = io.WriteString(c, "FENCED no_quorum\n")
			case "PING_PEER":
				if len(fields) < 2 {
					_, _ = io.WriteString(c, "ERR peer\n")
					return
				}
				ms, pErr := ns.replicatePeer(fields[1], "ping", "1")
				if pErr != nil {
					ns.logEvent("ping_failed", map[string]any{"peer": fields[1], "ms": ms})
					_, _ = fmt.Fprintf(c, "FAIL ms=%d err=%v\n", ms, pErr)
					return
				}
				ns.logEvent("ping_ok", map[string]any{"peer": fields[1], "ms": ms})
				_, _ = fmt.Fprintf(c, "OK ms=%d\n", ms)
			default:
				_, _ = io.WriteString(c, "ERR cmd\n")
			}
		}(conn)
	}
}

func loadTopology() (*topologyDoc, error) {
	raw, err := os.ReadFile(os.Getenv("DEEPREL_CLUSTER_TOPOLOGY_FILE"))
	if err != nil {
		return nil, err
	}
	var doc topologyDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

func sendClientCmd(addr, line string) (string, error) {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		return "", err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(resp), nil
}

type kvList []string

func (k *kvList) String() string { return strings.Join(*k, ",") }
func (k *kvList) Set(v string) error {
	*k = append(*k, v)
	return nil
}

func runClient(args []string) int {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	op := fs.String("op", "", "")
	key := fs.String("key", "", "")
	val := fs.String("value", "", "")
	var rawArgs kvList
	fs.Var(&rawArgs, "arg", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	argMap := make(map[string]string)
	for _, kv := range rawArgs {
		if k, v, ok := strings.Cut(kv, "="); ok {
			argMap[k] = v
		}
	}
	topo, err := loadTopology()
	if err != nil {
		fmt.Fprintf(os.Stderr, "load topology: %v\n", err)
		return 1
	}
	nodeID := argMap["node"]
	if nodeID == "" {
		nodeID = "node1"
	}
	node, ok := topo.Nodes[nodeID]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown node %s\n", nodeID)
		return 2
	}
	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	recordClient := func(entry map[string]any) {
		raw, _ := json.Marshal(entry)
		f, err := os.OpenFile(filepath.Join(stateDir, "client.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			_, _ = f.Write(append(raw, '\n'))
			_ = f.Sync()
			_ = f.Close()
		}
	}

	switch *op {
	case "connect_peers":
		resp, err := sendClientCmd(node.ClientAddr, "CONNECT_PEERS")
		if err != nil {
			fmt.Fprintf(os.Stderr, "connect_peers failed: %v\n", err)
			return 1
		}
		recordClient(map[string]any{"op": "connect_peers", "resp": resp})
		return 0
	case "write":
		k, v := *key, *val
		if k == "" {
			k = "k1"
		}
		if v == "" {
			v = "v1"
		}
		resp, err := sendClientCmd(node.ClientAddr, fmt.Sprintf("WRITE %s %s", k, v))
		if err != nil {
			fmt.Fprintf(os.Stderr, "write failed: %v\n", err)
			return 1
		}
		recordClient(map[string]any{"op": "write", "node": nodeID, "key": k, "resp": resp})
		return 0
	case "ping_peer":
		peer := argMap["peer"]
		if peer == "" {
			peer = *key
		}
		resp, err := sendClientCmd(node.ClientAddr, "PING_PEER "+peer)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ping_peer failed: %v\n", err)
			return 1
		}
		recordClient(map[string]any{"op": "ping_peer", "node": nodeID, "peer": peer, "resp": resp})
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown op: %s\n", *op)
		return 2
	}
}

func runObserve() int {
	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	obsPath := os.Getenv("DEEPREL_OBSERVATION_FILE")
	topo, err := loadTopology()
	if err != nil {
		fmt.Fprintf(os.Stderr, "observe topology: %v\n", err)
		return 1
	}

	staleWrites := 0
	severs := 0
	fencedRejects := 0
	pingFails := 0
	maxPingMS := 0
	bootCounts := 0

	nodeIDs := make([]string, 0, len(topo.Nodes))
	for id := range topo.Nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	for _, id := range nodeIDs {
		nd := topo.Nodes[id]
		if raw, err := os.ReadFile(filepath.Join(nd.StateDir, "boot.count")); err == nil {
			if n, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
				bootCounts += n
			}
		}
		raw, err := os.ReadFile(filepath.Join(nd.StateDir, "events.jsonl"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			fmt.Fprintf(os.Stderr, "read events: %v\n", err)
			return 1
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				continue
			}
			switch ev["event"] {
			case "stale_commit":
				staleWrites++
			case "socket_severed":
				severs++
			case "fenced_reject":
				fencedRejects++
			case "ping_failed":
				pingFails++
			case "ping_ok":
				if ms, ok := ev["ms"].(float64); ok && int(ms) > maxPingMS {
					maxPingMS = int(ms)
				}
			}
		}
	}

	// Read client log to verify any client write ran.
	clientOps := 0
	if raw, err := os.ReadFile(filepath.Join(stateDir, "client.jsonl")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.TrimSpace(line) != "" {
				clientOps++
			}
		}
	}

	obs := map[string]any{
		"schema":    1,
		"kind":      "deeprel-observation",
		"exercised": bootCounts > 0 || clientOps > 0,
		"metrics": map[string]float64{
			"stale_writes":       float64(staleWrites),
			"daemon_severs_seen": float64(severs),
			"fenced_rejects":     float64(fencedRejects),
			"ping_failures":      float64(pingFails),
			"max_ping_ms":        float64(maxPingMS),
			"total_node_boots":   float64(bootCounts),
		},
		"facts": map[string]any{
			"stale_leader_accepted": staleWrites > 0,
		},
	}
	raw, _ := json.MarshalIndent(obs, "", "  ")
	if err := os.WriteFile(obsPath, append(raw, '\n'), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write obs: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: clusterdemo <daemon|client|observe>")
		os.Exit(2)
	}
	sub := os.Args[1]
	switch sub {
	case "daemon":
		fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
		mode := fs.String("mode", "buggy", "")
		if err := fs.Parse(os.Args[2:]); err != nil {
			os.Exit(2)
		}
		os.Exit(runDaemon(*mode))
	case "client":
		os.Exit(runClient(os.Args[2:]))
	case "observe":
		os.Exit(runObserve())
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", sub)
		os.Exit(2)
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestClusterAdapterL4TCPChaosProxySeveringShrinkAndLifecycle(t *testing.T) {
	ctx := context.Background()
	repo := writeSyntheticClusterRepo(t)
	manifestPath := filepath.Join(repo, "deeprel-target.json")

	manifest := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "cluster-demo",
		Adapter: schema.TargetAdapterCluster,
		WorkDir: ".",
		Build: &schema.TargetBuildSpec{
			Cmd: []string{"go", "build", "-buildvcs=false", "-o", "${BIN}", "."},
		},
		Command: []string{"${BIN}", "daemon"},
		Modes: map[string]schema.TargetModeOverride{
			"buggy":            {Args: []string{"--mode", "buggy"}},
			"fixed":            {Args: []string{"--mode", "fixed"}},
			"crash-on-restart": {Args: []string{"--mode", "crash-on-restart"}},
		},
		Cluster: &schema.TargetClusterSpec{
			NodeCount:         3,
			ReadyTimeoutMS:    5000,
			ShutdownTimeoutMS: 1000,
			ClientPorts:       true,
			StepCmd:           []string{"${BIN}", "client"},
			ReadyMode:         "tcp",
		},
		ObserveCmd: []string{"${BIN}", "observe"},
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
			Assertions: []schema.Assertion{
				{Name: "no_stale_leader_writes", Metric: "stale_writes", Op: "eq", Value: 0},
			},
		},
	}
	rawM, err := schema.MarshalTargetManifest(manifest)
	if err != nil {
		t.Fatalf("MarshalTargetManifest: %v", err)
	}
	if err := os.WriteFile(manifestPath, append(rawM, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	m, absM, err := target.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	prep, err := target.Prepare(ctx, m, absM)
	if err != nil {
		t.Fatalf("Prepare cluster: %v", err)
	}
	defer prep.Close()

	eval := func(c *schema.Cassette, mode string) schema.Verdict {
		res := target.Execute(ctx, prep, c, target.RunOptions{Mode: mode, StepTimeout: 8 * time.Second})
		eff := target.EffectiveCassetteForOracle(c, m)
		return oracle.Evaluate(eff, res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}

	// 1. isolate_node with immediate active-socket severing -> buggy confirmed (exit 1), fixed refuted (exit 0), shrunk to minimal!
	bloatedIsolate := &schema.Cassette{
		Schema:  1,
		ID:      "cluster-isolate-stale-leader",
		Fixture: m.Name,
		Oracle:  m.Oracle,
		Steps: []schema.Step{
			{Op: "noop"},
			{Op: "start_cluster"},
			{Op: "connect_peers", Args: map[string]string{"node": "node1"}},
			{Op: "write", Key: "k-before", Value: "10", Args: map[string]string{"node": "node1"}},
			{Op: "noop"},
			{Op: "isolate_node", Key: "node1"},
			{Op: "wait", TimeoutMS: 40},
			{Op: "write", Key: "k-stale", Value: "99", Args: map[string]string{"node": "node1"}},
			{Op: "noop"},
		},
	}

	vBuggy := eval(bloatedIsolate, "buggy")
	if vBuggy.Status != schema.StatusConfirmed || vBuggy.ExitCode != schema.ExitConfirmed {
		t.Fatalf("isolate buggy expected confirmed/1, got %s/%d: %s (obs=%+v)", vBuggy.Status, vBuggy.ExitCode, vBuggy.Summary, vBuggy.Observation)
	}
	if vBuggy.Observation.Metrics["proxy_sockets_severed"] < 2 {
		t.Fatalf("expected >= 2 active sockets immediately severed on isolate_node(node1), got %v", vBuggy.Observation.Metrics["proxy_sockets_severed"])
	}
	if vBuggy.Observation.Metrics["daemon_severs_seen"] < 2 {
		t.Fatalf("expected daemon to observe >= 2 immediate active-socket severs, got %v", vBuggy.Observation.Metrics["daemon_severs_seen"])
	}
	if vBuggy.Observation.Metrics["leaked_processes"] != 0 || vBuggy.Observation.Metrics["proxy_leaked_conns"] != 0 {
		t.Fatalf("expected zero leaked processes/conns, got procs=%v conns=%v",
			vBuggy.Observation.Metrics["leaked_processes"], vBuggy.Observation.Metrics["proxy_leaked_conns"])
	}
	if ft, ok := vBuggy.Observation.Facts["faults_triggered"].(float64); !ok || ft < 1 {
		t.Fatalf("expected observation.facts.faults_triggered >= 1, got %+v", vBuggy.Observation.Facts)
	}

	vFixed := eval(bloatedIsolate, "fixed")
	if vFixed.Status != schema.StatusRefuted || vFixed.ExitCode != schema.ExitPass {
		t.Fatalf("isolate fixed expected refuted/0, got %s/%d: %s", vFixed.Status, vFixed.ExitCode, vFixed.Summary)
	}
	if vFixed.Observation.Metrics["fenced_rejects"] < 1 {
		t.Fatalf("expected fixed leader to fence isolated write, metrics=%+v", vFixed.Observation.Metrics)
	}

	// Shrink the bloated 9-step cluster cassette to minimal and verify Schema 1 round-trip!
	sres, err := shrink.Minimize(ctx, bloatedIsolate, func(_ context.Context, steps []schema.Step) schema.Verdict {
		cand := *bloatedIsolate
		cand.Steps = steps
		return eval(&cand, "buggy")
	}, shrink.Options{MaxEvaluations: 64})
	if err != nil {
		t.Fatalf("shrink cluster isolate: %v", err)
	}
	if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) >= len(bloatedIsolate.Steps) {
		t.Fatalf("expected 1-minimal reduction from %d steps, got stats=%+v steps=%+v", len(bloatedIsolate.Steps), sres.Stats, sres.Cassette.Steps)
	}
	if len(sres.Cassette.Steps) > 4 {
		t.Fatalf("expected shrunk cluster cassette <= 4 steps, got %d: %+v", len(sres.Cassette.Steps), sres.Cassette.Steps)
	}
	rawS1, err := schema.ExportSchema1(sres.Cassette)
	if err != nil {
		t.Fatalf("ExportSchema1 cluster: %v", err)
	}
	parsedS1, err := schema.ParseSchema1(rawS1)
	if err != nil {
		t.Fatalf("ParseSchema1 cluster: %v", err)
	}
	if v := eval(parsedS1, "buggy"); v.Status != schema.StatusConfirmed {
		t.Fatalf("shrunk Schema 1 cluster buggy expected confirmed, got %s: %s", v.Status, v.Summary)
	}
	if v := eval(parsedS1, "fixed"); v.Status != schema.StatusRefuted {
		t.Fatalf("shrunk Schema 1 cluster fixed expected refuted, got %s: %s", v.Status, v.Summary)
	}

	// 2. sigkill_node + restart_node lifecycle (healthy restart vs post-fault recovery crash).
	sigkillCas := &schema.Cassette{
		Schema:  1,
		ID:      "cluster-sigkill-restart",
		Fixture: m.Name,
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "sigkill_node", Key: "node2"},
			{Op: "restart_node", Key: "node2"},
			{Op: "ping_peer", Key: "node2", Args: map[string]string{"node": "node1"}},
		},
	}
	vHealthyRestart := eval(sigkillCas, "fixed")
	if vHealthyRestart.Status != schema.StatusRefuted || vHealthyRestart.ExitCode != schema.ExitPass {
		t.Fatalf("sigkill+restart fixed expected refuted/0, got %s/%d: %s", vHealthyRestart.Status, vHealthyRestart.ExitCode, vHealthyRestart.Summary)
	}
	if vHealthyRestart.Observation.Metrics["cluster_sigkills"] != 1 || vHealthyRestart.Observation.Metrics["total_node_boots"] != 4 {
		t.Fatalf("expected 1 sigkill and 4 total node boots (3 initial + 1 restart), got metrics=%+v", vHealthyRestart.Observation.Metrics)
	}
	vCrashRestart := eval(sigkillCas, "crash-on-restart")
	if vCrashRestart.Status != schema.StatusConfirmed || vCrashRestart.ExitCode != schema.ExitConfirmed {
		t.Fatalf("sigkill+restart crash-on-restart expected confirmed/1, got %s/%d: %s", vCrashRestart.Status, vCrashRestart.ExitCode, vCrashRestart.Summary)
	}

	// 3. block_pair + heal_all: blocks node1->node2 while node1->node3 stays reachable, then heal_all restores node1->node2.
	blockPairCas := &schema.Cassette{
		Schema:  1,
		ID:      "cluster-block-pair",
		Fixture: m.Name,
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
			Assertions: []schema.Assertion{
				{Name: "blocked_ping_failed_once", Metric: "ping_failures", Op: "eq", Value: 1},
			},
		},
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "block_pair", Key: "node1", Value: "node2"},
			{Op: "ping_peer", Key: "node2", Args: map[string]string{"node": "node1"}}, // fails (blocked)
			{Op: "ping_peer", Key: "node3", Args: map[string]string{"node": "node1"}}, // succeeds (unblocked)
			{Op: "heal_all"},
			{Op: "ping_peer", Key: "node2", Args: map[string]string{"node": "node1"}}, // succeeds (healed)
		},
	}
	vBP := eval(blockPairCas, "fixed")
	if vBP.Status != schema.StatusRefuted || vBP.ExitCode != schema.ExitPass {
		t.Fatalf("block_pair + heal_all expected refuted/0, got %s/%d: %s (obs=%+v)", vBP.Status, vBP.ExitCode, vBP.Summary, vBP.Observation)
	}
	if vBP.Observation.Metrics["proxy_conns_blocked"] < 1 {
		t.Fatalf("expected proxy_conns_blocked >= 1, got %+v", vBP.Observation.Metrics)
	}

	// 4. drop_next_conn: un-dialed -> inconclusive/3; dialed -> triggered & proxy_conns_dropped >= 1!
	dropUndialed := &schema.Cassette{
		Schema:  1,
		ID:      "cluster-drop-undialed",
		Fixture: m.Name,
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "drop_next_conn", Key: "node1", Value: "node2", Count: 1},
			{Op: "wait", TimeoutMS: 20},
		},
	}
	if v := eval(dropUndialed, "fixed"); v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
		t.Fatalf("un-dialed drop_next_conn expected inconclusive/3, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}
	dropDialed := &schema.Cassette{
		Schema:  1,
		ID:      "cluster-drop-dialed",
		Fixture: m.Name,
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
			Assertions: []schema.Assertion{
				{Name: "one_drop_failure", Metric: "ping_failures", Op: "eq", Value: 1},
			},
		},
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "drop_next_conn", Key: "node1", Value: "node2", Count: 1},
			{Op: "ping_peer", Key: "node2", Args: map[string]string{"node": "node1"}}, // dropped
			{Op: "ping_peer", Key: "node2", Args: map[string]string{"node": "node1"}}, // succeeds
		},
	}
	vDrop := eval(dropDialed, "fixed")
	if vDrop.Status != schema.StatusRefuted || vDrop.ExitCode != schema.ExitPass {
		t.Fatalf("dialed drop_next_conn expected refuted/0, got %s/%d: %s (obs=%+v)", vDrop.Status, vDrop.ExitCode, vDrop.Summary, vDrop.Observation)
	}
	if vDrop.Observation.Metrics["proxy_conns_dropped"] != 1 {
		t.Fatalf("expected proxy_conns_dropped=1, got %v", vDrop.Observation.Metrics["proxy_conns_dropped"])
	}

	// 5. delay: injects measurable TCP latency and sets proxy_delayed_ops >= 1.
	delayCas := &schema.Cassette{
		Schema:  1,
		ID:      "cluster-delay",
		Fixture: m.Name,
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
			Assertions: []schema.Assertion{
				{Name: "observed_delay", Metric: "max_ping_ms", Op: "gte", Value: 50},
			},
		},
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "delay", Key: "node2", TimeoutMS: 75},
			{Op: "ping_peer", Key: "node2", Args: map[string]string{"node": "node1"}},
			{Op: "heal_all"},
		},
	}
	vDelay := eval(delayCas, "fixed")
	if vDelay.Status != schema.StatusRefuted || vDelay.ExitCode != schema.ExitPass {
		t.Fatalf("delay expected refuted/0, got %s/%d: %s (obs=%+v)", vDelay.Status, vDelay.ExitCode, vDelay.Summary, vDelay.Observation)
	}
	if vDelay.Observation.Metrics["proxy_delayed_ops"] < 1 {
		t.Fatalf("expected proxy_delayed_ops >= 1, got %+v", vDelay.Observation.Metrics)
	}

	// 6. heal_all alone MUST NOT satisfy require_fault_triggered: true -> inconclusive/3.
	healOnly := &schema.Cassette{
		Schema:  1,
		ID:      "cluster-heal-only",
		Fixture: m.Name,
		Oracle:  &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: true},
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "heal_all"},
		},
	}
	if v := eval(healOnly, "fixed"); v.Status != schema.StatusInconclusive || v.ExitCode != schema.ExitInconclusive {
		t.Fatalf("heal_all alone expected inconclusive/3, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}
}

func TestExternalObservationFactsFaultsTriggeredWithShrink(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	// Custom CLI harness that injects its own external chaos step without built-in op:"fault"
	// and reports observation.facts.faults_triggered via observe_cmd.
	driverPath := filepath.Join(work, "driver.sh")
	driverSrc := `#!/bin/sh
set -eu
case "$DEEPREL_STEP_OP" in
  seed)
    echo "seeded" > "$DEEPREL_STATE_DIR/seeded"
    ;;
  ext_partition)
    echo "1" > "$DEEPREL_STATE_DIR/ext_faults"
    ;;
  probe)
    # Even if ext_partition didn't run, simulate a naive probe that flags a violation;
    # require_fault_triggered + observation.facts.faults_triggered must stop shrink from dropping ext_partition!
    echo "violated" > "$DEEPREL_STATE_DIR/violated"
    ;;
esac
`
	if err := os.WriteFile(driverPath, []byte(driverSrc), 0o755); err != nil {
		t.Fatal(err)
	}

	obsPath := filepath.Join(work, "observe.sh")
	obsSrc := `#!/bin/sh
set -eu
faults=0
if [ -f "$DEEPREL_STATE_DIR/ext_faults" ]; then
  faults=1
fi
viol=0
if [ -f "$DEEPREL_STATE_DIR/violated" ]; then
  viol=1
fi
cat <<EOF > "$DEEPREL_OBSERVATION_FILE"
{
  "schema": 1,
  "kind": "deeprel-observation",
  "exercised": true,
  "metrics": {"custom_violations": $viol},
  "facts": {"faults_triggered": $faults}
}
EOF
`
	if err := os.WriteFile(obsPath, []byte(obsSrc), 0o755); err != nil {
		t.Fatal(err)
	}

	m := &schema.TargetManifest{
		Schema:     1,
		Kind:       "deeprel-target",
		Name:       "external-cluster-bridge",
		Adapter:    schema.TargetAdapterCLI,
		WorkDir:    work,
		Command:    []string{driverPath},
		ObserveCmd: []string{obsPath},
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantCustomAssertions,
			RequireFaultTriggered: true,
			Assertions: []schema.Assertion{
				{Name: "no_custom_violations", Metric: "custom_violations", Op: "eq", Value: 0},
			},
		},
	}
	mPath := filepath.Join(work, "deeprel-target.json")
	rawM, err := schema.MarshalTargetManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mPath, append(rawM, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	prep, err := target.Prepare(ctx, m, mPath)
	if err != nil {
		t.Fatalf("Prepare external bridge: %v", err)
	}
	defer prep.Close()

	bloated := &schema.Cassette{
		Schema:  1,
		ID:      "external-fault-accounting",
		Fixture: m.Name,
		Oracle:  m.Oracle,
		Steps: []schema.Step{
			{Op: "seed"},
			{Op: "ext_partition"},
			{Op: "seed"},
			{Op: "probe"},
		},
	}

	eval := func(steps []schema.Step) schema.Verdict {
		cand := *bloated
		cand.Steps = steps
		res := target.Execute(ctx, prep, &cand, target.RunOptions{StepTimeout: 5 * time.Second})
		return oracle.Evaluate(target.EffectiveCassetteForOracle(&cand, m), res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	}

	// Baseline confirms via observation.facts.faults_triggered == 1 even with zero op:"fault" steps!
	v := eval(bloated.Steps)
	if v.Status != schema.StatusConfirmed || v.ExitCode != schema.ExitConfirmed {
		t.Fatalf("external faults_triggered expected confirmed/1, got %s/%d: %s", v.Status, v.ExitCode, v.Summary)
	}

	// Dropping ext_partition produces faults_triggered == 0 -> MUST be inconclusive/3, NEVER confirmed!
	vNoFault := eval([]schema.Step{{Op: "probe"}})
	if vNoFault.Status != schema.StatusInconclusive || vNoFault.ExitCode != schema.ExitInconclusive {
		t.Fatalf("without ext_partition expected inconclusive/3, got %s/%d: %s", vNoFault.Status, vNoFault.ExitCode, vNoFault.Summary)
	}

	// Shrinking MUST preserve BOTH ext_partition and probe (cannot collapse to vacuous 1-step [probe])!
	sres, err := shrink.Minimize(ctx, bloated, func(_ context.Context, steps []schema.Step) schema.Verdict {
		return eval(steps)
	}, shrink.Options{MaxEvaluations: 64})
	if err != nil {
		t.Fatalf("shrink external fault: %v", err)
	}
	if !sres.Stats.OneMinimal || len(sres.Cassette.Steps) != 2 {
		t.Fatalf("expected 1-minimal 2-step [ext_partition, probe], got stats=%+v steps=%+v", sres.Stats, sres.Cassette.Steps)
	}
	if sres.Cassette.Steps[0].Op != "ext_partition" || sres.Cassette.Steps[1].Op != "probe" {
		t.Fatalf("unexpected shrunk steps: %+v", sres.Cassette.Steps)
	}
}

func TestClusterStepCmdNonServiceFaultAccounting(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	// Lightweight loopback TCP daemon so start_cluster passes readiness cleanly.
	nodeSrc := `package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	addr := os.Getenv("DEEPREL_NODE_ADDR")
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen failed: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
}
`
	if err := os.WriteFile(filepath.Join(work, "go.mod"), []byte("module example.com/stepfaultcluster\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "main.go"), []byte(nodeSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	stepScript := filepath.Join(work, "step.sh")
	stepSrc := `#!/bin/sh
set -eu
case "$DEEPREL_STEP_OP" in
  slow_write)
    echo "in-flight" > "$DEEPREL_STATE_DIR/in_flight"
    sleep 5
    ;;
  pipe_write)
    echo "pipe-payload-line"
    ;;
  verify_post)
    if [ "${DEEPREL_MODE:-buggy}" = "buggy" ] && [ -f "$DEEPREL_STATE_DIR/in_flight" ]; then
      echo "post-fault reconciliation failed after timed-out write" >&2
      exit 1
    fi
    ;;
esac
`
	if err := os.WriteFile(stepScript, []byte(stepSrc), 0o755); err != nil {
		t.Fatal(err)
	}

	m := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "cluster-step-nonservice-fault",
		Adapter: schema.TargetAdapterCluster,
		WorkDir: work,
		Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-o", "${BIN}", "."}},
		Command: []string{"${BIN}"},
		Cluster: &schema.TargetClusterSpec{
			NodeCount: 2,
			ReadyMode: "tcp",
			StepCmd:   []string{stepScript},
		},
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
		},
	}
	mPath := filepath.Join(work, "deeprel-target.json")
	rawM, err := schema.MarshalTargetManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mPath, append(rawM, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	prep, err := target.Prepare(ctx, m, mPath)
	if err != nil {
		t.Fatalf("Prepare cluster step fault target: %v", err)
	}
	defer prep.Close()

	// 1. Armed fault:timeout on cluster.step_cmd must populate FaultEvent{Kind:"timeout", Triggered:true}
	// and set tracker.anyFaultTriggered so post-fault verify_post failure confirms (exit 1), not exit 3 or exit 2.
	timeoutCas := &schema.Cassette{
		Schema:  1,
		ID:      "cluster-step-timeout",
		Fixture: m.Name,
		Oracle:  m.Oracle,
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "fault", Kind: "timeout", TimeoutMS: 120},
			{Op: "slow_write"},
			{Op: "verify_post"},
		},
	}
	buggyRes := target.Execute(ctx, prep, timeoutCas, target.RunOptions{Mode: "buggy", StepTimeout: 5 * time.Second})
	buggyVerdict := oracle.Evaluate(target.EffectiveCassetteForOracle(timeoutCas, m), buggyRes.Observation, buggyRes.FaultsApplied, buggyRes.HarnessErr, buggyRes.ErrorDetail, buggyRes.Duration.Milliseconds())
	if buggyVerdict.Status != schema.StatusConfirmed || buggyVerdict.ExitCode != schema.ExitConfirmed {
		t.Fatalf("expected confirmed/1 for post-timeout cluster step failure, got %s/%d: %s (faults=%+v)", buggyVerdict.Status, buggyVerdict.ExitCode, buggyVerdict.Summary, buggyRes.FaultsApplied)
	}
	foundTimeout := false
	for _, fe := range buggyRes.FaultsApplied {
		if fe.Kind == "timeout" && fe.Triggered {
			foundTimeout = true
		}
	}
	if !foundTimeout {
		t.Fatalf("expected triggered timeout FaultEvent in FaultsApplied, got %+v", buggyRes.FaultsApplied)
	}

	// Fixed negative control after triggered timeout must be refuted (exit 0), not inconclusive (exit 3).
	fixedRes := target.Execute(ctx, prep, timeoutCas, target.RunOptions{Mode: "fixed", StepTimeout: 5 * time.Second})
	fixedVerdict := oracle.Evaluate(target.EffectiveCassetteForOracle(timeoutCas, m), fixedRes.Observation, fixedRes.FaultsApplied, fixedRes.HarnessErr, fixedRes.ErrorDetail, fixedRes.Duration.Milliseconds())
	if fixedVerdict.Status != schema.StatusRefuted || fixedVerdict.ExitCode != schema.ExitPass {
		t.Fatalf("expected refuted/0 for fixed cluster step after timeout, got %s/%d: %s (faults=%+v)", fixedVerdict.Status, fixedVerdict.ExitCode, fixedVerdict.Summary, fixedRes.FaultsApplied)
	}

	// 2. Armed fault:closed_pipe on cluster.step_cmd must also record Triggered:true cleanly.
	pipeCas := &schema.Cassette{
		Schema:  1,
		ID:      "cluster-step-closed-pipe",
		Fixture: m.Name,
		Oracle:  m.Oracle,
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "fault", Kind: "closed_pipe"},
			{Op: "pipe_write"},
		},
	}
	pipeRes := target.Execute(ctx, prep, pipeCas, target.RunOptions{Mode: "fixed", StepTimeout: 5 * time.Second})
	pipeVerdict := oracle.Evaluate(target.EffectiveCassetteForOracle(pipeCas, m), pipeRes.Observation, pipeRes.FaultsApplied, pipeRes.HarnessErr, pipeRes.ErrorDetail, pipeRes.Duration.Milliseconds())
	if pipeVerdict.Status != schema.StatusRefuted || pipeVerdict.ExitCode != schema.ExitPass {
		t.Fatalf("expected refuted/0 for cluster step closed_pipe, got %s/%d: %s (faults=%+v)", pipeVerdict.Status, pipeVerdict.ExitCode, pipeVerdict.Summary, pipeRes.FaultsApplied)
	}
	foundPipe := false
	for _, fe := range pipeRes.FaultsApplied {
		if fe.Kind == "closed_pipe" && fe.Triggered {
			foundPipe = true
		}
	}
	if !foundPipe {
		t.Fatalf("expected triggered closed_pipe FaultEvent in FaultsApplied, got %+v", pipeRes.FaultsApplied)
	}
}

func TestClusterPerNodeClientPortOptOutAndClearReadinessErrors(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	nodeSrc := `package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func main() {
	nodeID := os.Getenv("DEEPREL_NODE_ID")
	peerAddr := os.Getenv("DEEPREL_NODE_ADDR")
	clientAddr := os.Getenv("DEEPREL_CLIENT_ADDR")
	stateDir := os.Getenv("DEEPREL_NODE_STATE_DIR")

	_ = os.WriteFile(filepath.Join(stateDir, "client_addr.txt"), []byte(clientAddr), 0o644)

	if os.Getenv("FAIL_PEER") == "1" && nodeID == "node1" {
		// Deliberately do not bind peer_addr.
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		<-sigCh
		return
	}

	if os.Getenv("FAIL_HTTP") == "1" && nodeID == "node1" {
		ln, err := net.Listen("tcp", peerAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen http: %v\n", err)
			os.Exit(1)
		}
		defer ln.Close()
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
		})}
		go func() { _ = srv.Serve(ln) }()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		<-sigCh
		_ = srv.Close()
		return
	}

	peerLn, err := net.Listen("tcp", peerAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen peer %s: %v\n", peerAddr, err)
		os.Exit(1)
	}
	defer peerLn.Close()
	go func() {
		for {
			c, err := peerLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	if clientAddr != "" && clientAddr != peerAddr && !(os.Getenv("FAIL_CLIENT") == "1" && nodeID == "node1") {
		clientLn, err := net.Listen("tcp", clientAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen client %s: %v\n", clientAddr, err)
			os.Exit(1)
		}
		defer clientLn.Close()
		go func() {
			for {
				c, err := clientLn.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
}
`
	if err := os.WriteFile(filepath.Join(work, "go.mod"), []byte("module example.com/clientportcluster\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "main.go"), []byte(nodeSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	stepScript := filepath.Join(work, "verify_client_ports.sh")
	stepSrc := `#!/bin/sh
set -eu
if [ -z "${DEEPREL_CLIENT_ADDR_NODE1:-}" ] || [ "$DEEPREL_CLIENT_ADDR_NODE1" = "$DEEPREL_NODE_ADDR_NODE1" ]; then
  echo "expected node1 to have a distinct client port (node=$DEEPREL_NODE_ADDR_NODE1 client=$DEEPREL_CLIENT_ADDR_NODE1)" >&2
  exit 1
fi
if [ "$DEEPREL_CLIENT_ADDR_MOCK" != "$DEEPREL_NODE_ADDR_MOCK" ]; then
  echo "expected mock node with client_port:false to not allocate a separate client port (node=$DEEPREL_NODE_ADDR_MOCK client=$DEEPREL_CLIENT_ADDR_MOCK)" >&2
  exit 1
fi
`
	if err := os.WriteFile(stepScript, []byte(stepSrc), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("per_node_client_port_false", func(t *testing.T) {
		noClientPort := false
		m := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "cluster-client-port-optout",
			Adapter: schema.TargetAdapterCluster,
			WorkDir: work,
			Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-o", "${BIN}", "."}},
			Command: []string{"${BIN}"},
			Cluster: &schema.TargetClusterSpec{
				ClientPorts:    true,
				ReadyMode:      "tcp",
				ReadyTimeoutMS: 3000,
				StepCmd:        []string{stepScript},
				Nodes: []schema.TargetClusterNodeSpec{
					{ID: "node1"},
					{ID: "mock", ClientPort: &noClientPort},
				},
			},
			Oracle: &schema.OracleSpec{
				Invariant:             oracle.InvariantTargetContract,
				RequireFaultTriggered: true,
			},
		}
		mPath := filepath.Join(work, "deeprel-target.json")
		prep, err := target.Prepare(ctx, m, mPath)
		if err != nil {
			t.Fatalf("Prepare client_port opt-out cluster: %v", err)
		}
		defer prep.Close()

		cas := &schema.Cassette{
			Schema: 1,
			Oracle: m.Oracle,
			Steps: []schema.Step{
				{Op: "start_cluster"},
				{Op: "verify_ports"},
				{Op: "fault", Kind: "sigkill_node", Key: "mock"},
				{Op: "start_node", Key: "mock"},
			},
		}
		res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 5 * time.Second})
		v := oracle.Evaluate(target.EffectiveCassetteForOracle(cas, m), res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
		if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
			t.Fatalf("expected refuted/0 with mock client_port:false, got %s/%d: %s (err=%v)", v.Status, v.ExitCode, v.Summary, res.HarnessErr)
		}
	})

	t.Run("readiness_errors_label_peer_vs_client_addr", func(t *testing.T) {
		cases := []struct {
			name        string
			env         map[string]string
			clientPorts bool
			readyMode   string
			healthPath  string
			wantSub     string
			notSub      string
		}{
			{
				name:        "tcp_peer_addr_timeout",
				env:         map[string]string{"FAIL_PEER": "1"},
				clientPorts: true,
				readyMode:   "tcp",
				wantSub:     "peer_addr ",
				notSub:      "client_addr ",
			},
			{
				name:        "tcp_client_addr_timeout",
				env:         map[string]string{"FAIL_CLIENT": "1"},
				clientPorts: true,
				readyMode:   "tcp",
				wantSub:     "client_addr ",
			},
			{
				name:        "http_peer_addr_503",
				env:         map[string]string{"FAIL_HTTP": "1"},
				clientPorts: false,
				readyMode:   "http",
				healthPath:  "/healthz",
				wantSub:     "peer_addr ",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := &schema.TargetManifest{
					Schema:  1,
					Kind:    "deeprel-target",
					Name:    "cluster-ready-" + tc.name,
					Adapter: schema.TargetAdapterCluster,
					WorkDir: work,
					Env:     tc.env,
					Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-o", "${BIN}", "."}},
					Command: []string{"${BIN}"},
					Cluster: &schema.TargetClusterSpec{
						NodeCount:      1,
						ClientPorts:    tc.clientPorts,
						ReadyMode:      tc.readyMode,
						HealthPath:     tc.healthPath,
						ReadyTimeoutMS: 450,
					},
				}
				mPath := filepath.Join(work, "ready-"+tc.name+".json")
				prep, err := target.Prepare(ctx, m, mPath)
				if err != nil {
					t.Fatalf("Prepare %s: %v", tc.name, err)
				}
				defer prep.Close()

				cas := &schema.Cassette{
					Schema: 1,
					Oracle: &schema.OracleSpec{Invariant: oracle.InvariantTargetContract, RequireFaultTriggered: false, RequireFaultTriggeredSet: true},
					Steps:  []schema.Step{{Op: "start_cluster"}},
				}
				res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 5 * time.Second})
				if res.HarnessErr == nil {
					t.Fatalf("%s: expected readiness failure HarnessErr, got nil", tc.name)
				}
				msg := res.HarnessErr.Error()
				if !strings.Contains(msg, tc.wantSub) {
					t.Fatalf("%s: expected error containing %q, got: %s", tc.name, tc.wantSub, msg)
				}
				if tc.notSub != "" && strings.Contains(msg, tc.notSub) {
					t.Fatalf("%s: expected error NOT containing %q, got: %s", tc.name, tc.notSub, msg)
				}
				if tc.readyMode == "http" && !strings.Contains(msg, "503") {
					t.Fatalf("%s: expected HTTP status 503 detail in readiness error, got: %s", tc.name, msg)
				}
			})
		}
	})
}

func TestClusterInboundProxySingleAdvertisedAddressE2E(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	src := `package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type topologyDoc struct {
	Nodes map[string]struct {
		ID               string ` + "`json:\"id\"`" + `
		Addr             string ` + "`json:\"addr\"`" + `
		InboundProxyAddr string ` + "`json:\"inbound_proxy_addr\"`" + `
	} ` + "`json:\"nodes\"`" + `
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "daemon":
		os.Exit(runDaemon())
	case "client":
		os.Exit(runClient())
	case "observe":
		os.Exit(runObserve())
	default:
		os.Exit(2)
	}
}

func runDaemon() int {
	nodeID := os.Getenv("DEEPREL_NODE_ID")
	listenAddr := os.Getenv("DEEPREL_NODE_ADDR")
	advAddr := os.Getenv("DEEPREL_INBOUND_PROXY_ADDR")
	advPort := os.Getenv("DEEPREL_INBOUND_PROXY_PORT")
	allAdv := os.Getenv("DEEPREL_ALL_INBOUND_PROXIES")
	if advAddr == "" || advPort == "" || allAdv == "" || advAddr == listenAddr {
		fmt.Fprintf(os.Stderr, "missing/invalid inbound proxy env: addr=%q port=%q all=%q listen=%q\n", advAddr, advPort, allAdv, listenAddr)
		return 1
	}
	for _, k := range []string{"DEEPREL_INBOUND_PROXY_ADDR_NODE1", "DEEPREL_INBOUND_PROXY_ADDR_NODE2", "DEEPREL_INBOUND_PROXY_ADDR_NODE3"} {
		if os.Getenv(k) == "" {
			fmt.Fprintf(os.Stderr, "missing env %s\n", k)
			return 1
		}
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", listenAddr, err)
		return 1
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(line) == "PING" {
					_, _ = fmt.Fprintf(c, "PONG %s %s\n", nodeID, advAddr)
				}
			}(conn)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
	return 0
}

func runClient() int {
	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	topoPath := os.Getenv("DEEPREL_CLUSTER_TOPOLOGY_FILE")
	raw, err := os.ReadFile(topoPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read topology: %v\n", err)
		return 1
	}
	var topo topologyDoc
	if err := json.Unmarshal(raw, &topo); err != nil {
		fmt.Fprintf(os.Stderr, "parse topology: %v\n", err)
		return 1
	}

	targetNode := os.Getenv("DEEPREL_STEP_KEY")
	label := os.Getenv("DEEPREL_STEP_VALUE")
	nd, ok := topo.Nodes[targetNode]
	if !ok || nd.InboundProxyAddr == "" || nd.InboundProxyAddr == nd.Addr {
		fmt.Fprintf(os.Stderr, "invalid inbound_proxy_addr for %q: %+v\n", targetNode, nd)
		return 1
	}

	start := time.Now()
	conn, err := net.DialTimeout("tcp", nd.InboundProxyAddr, 400*time.Millisecond)
	okPing := false
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	} else {
		_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))
		if _, werr := fmt.Fprint(conn, "PING\n"); werr != nil {
			errMsg = werr.Error()
		} else if reply, rerr := bufio.NewReader(conn).ReadString('\n'); rerr != nil {
			errMsg = rerr.Error()
		} else if strings.HasPrefix(strings.TrimSpace(reply), "PONG "+targetNode+" "+nd.InboundProxyAddr) {
			okPing = true
		} else {
			errMsg = "unexpected reply: " + strings.TrimSpace(reply)
		}
		_ = conn.Close()
	}
	elapsedMS := time.Since(start).Milliseconds()

	rec, _ := json.Marshal(map[string]any{
		"label":      label,
		"node":       targetNode,
		"ok":         okPing,
		"elapsed_ms": elapsedMS,
		"err":        errMsg,
	})
	f, err := os.OpenFile(filepath.Join(stateDir, "inbound.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open inbound.jsonl: %v\n", err)
		return 1
	}
	_, _ = f.Write(append(rec, '\n'))
	_ = f.Close()
	return 0
}

func runObserve() int {
	stateDir := os.Getenv("DEEPREL_STATE_DIR")
	obsPath := os.Getenv("DEEPREL_OBSERVATION_FILE")
	raw, err := os.ReadFile(filepath.Join(stateDir, "inbound.jsonl"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read inbound.jsonl: %v\n", err)
		return 1
	}
	results := make(map[string]bool)
	delays := make(map[string]float64)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var rec struct {
			Label     string  ` + "`json:\"label\"`" + `
			OK        bool    ` + "`json:\"ok\"`" + `
			ElapsedMS float64 ` + "`json:\"elapsed_ms\"`" + `
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		results[rec.Label] = rec.OK
		delays[rec.Label] = rec.ElapsedMS
	}
	okMetric := func(label string, want bool) float64 {
		if got, ok := results[label]; ok && got == want {
			return 1
		}
		return 0
	}
	obs := map[string]any{
		"schema":    1,
		"kind":      "deeprel-observation",
		"exercised": len(results) > 0,
		"metrics": map[string]float64{
			"before_ok":      okMetric("before", true),
			"isolated_fail":  okMetric("isolated", false),
			"healed_ok":      okMetric("healed", true),
			"dropped_fail":   okMetric("dropped", false),
			"after_drop_ok":  okMetric("after_drop", true),
			"delayed_ok":     okMetric("delayed", true),
			"delayed_ms":     delays["delayed"],
		},
	}
	out, _ := json.MarshalIndent(obs, "", "  ")
	if err := os.WriteFile(obsPath, append(out, '\n'), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write obs: %v\n", err)
		return 1
	}
	return 0
}
`
	if err := os.WriteFile(filepath.Join(work, "go.mod"), []byte("module example.com/inboundcluster\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	m := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "inbound-proxy-cluster",
		Adapter: schema.TargetAdapterCluster,
		WorkDir: work,
		Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-o", "${BIN}", "."}},
		Command: []string{"${BIN}", "daemon"},
		Cluster: &schema.TargetClusterSpec{
			NodeCount:    3,
			InboundProxy: true,
			ReadyMode:    "tcp",
			StepCmd:      []string{"${BIN}", "client"},
		},
		ObserveCmd: []string{"${BIN}", "observe"},
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
			Assertions: []schema.Assertion{
				{Name: "before_ok", Metric: "before_ok", Op: "eq", Value: 1},
				{Name: "isolated_fail", Metric: "isolated_fail", Op: "eq", Value: 1},
				{Name: "healed_ok", Metric: "healed_ok", Op: "eq", Value: 1},
				{Name: "dropped_fail", Metric: "dropped_fail", Op: "eq", Value: 1},
				{Name: "after_drop_ok", Metric: "after_drop_ok", Op: "eq", Value: 1},
				{Name: "delayed_ok", Metric: "delayed_ok", Op: "eq", Value: 1},
				{Name: "delayed_latency_seen", Metric: "delayed_ms", Op: "gte", Value: 90},
			},
		},
	}
	mPath := filepath.Join(work, "deeprel-target.json")
	prep, err := target.Prepare(ctx, m, mPath)
	if err != nil {
		t.Fatalf("Prepare inbound_proxy cluster: %v", err)
	}
	defer prep.Close()

	cas := &schema.Cassette{
		Schema: 1,
		Oracle: m.Oracle,
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "ping", Key: "node1", Value: "before"},
			{Op: "fault", Kind: "isolate_node", Key: "node1"},
			{Op: "ping", Key: "node1", Value: "isolated"},
			{Op: "fault", Kind: "heal_all"},
			{Op: "ping", Key: "node1", Value: "healed"},
			{Op: "fault", Kind: "drop_next_conn", Key: "node2", Count: 1},
			{Op: "ping", Key: "node2", Value: "dropped"},
			{Op: "ping", Key: "node2", Value: "after_drop"},
			{Op: "fault", Kind: "delay", Key: "node3", TimeoutMS: 120},
			{Op: "ping", Key: "node3", Value: "delayed"},
		},
	}
	res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 10 * time.Second})
	v := oracle.Evaluate(target.EffectiveCassetteForOracle(cas, m), res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
		t.Fatalf("expected refuted/0 for inbound_proxy E2E, got %s/%d: %s\nmetrics=%+v\nfaults=%+v\nharnessErr=%v",
			v.Status, v.ExitCode, v.Summary, res.Observation.Metrics, res.FaultsApplied, res.HarnessErr)
	}
	// Verify drop_next_conn and delay on inbound proxy both recorded Triggered:true.
	triggeredKinds := map[string]bool{}
	for _, fe := range res.FaultsApplied {
		if fe.Triggered {
			triggeredKinds[fe.Kind] = true
		}
	}
	for _, want := range []string{"isolate_node", "drop_next_conn", "delay"} {
		if !triggeredKinds[want] {
			t.Fatalf("expected %q to record Triggered:true via inbound proxy, got faults=%+v", want, res.FaultsApplied)
		}
	}
}

func TestClusterBindCollisionRetryWithStderrBannerAndStdoutBindError(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()

	nodeSrc := `package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func main() {
	stateDir := os.Getenv("DEEPREL_NODE_STATE_DIR")
	peerAddr := os.Getenv("DEEPREL_NODE_ADDR")
	marker := filepath.Join(stateDir, "first-attempt-seen")

	fmt.Fprintln(os.Stderr, "starting cluster node daemon")
	if _, err := os.Stat(marker); os.IsNotExist(err) {
		_ = os.WriteFile(marker, []byte("1"), 0o644)
		// Emit bind error on stdout while stderr is non-empty.
		fmt.Fprintf(os.Stdout, "listen tcp %s: bind: address already in use\n", peerAddr)
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", peerAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", peerAddr, err)
		os.Exit(1)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
}
`
	if err := os.WriteFile(filepath.Join(work, "go.mod"), []byte("module example.com/bindretrycluster\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "main.go"), []byte(nodeSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	m := &schema.TargetManifest{
		Schema:  1,
		Kind:    "deeprel-target",
		Name:    "cluster-bind-retry-stdout",
		Adapter: schema.TargetAdapterCluster,
		WorkDir: work,
		Build:   &schema.TargetBuildSpec{Cmd: []string{"go", "build", "-o", "${BIN}", "."}},
		Command: []string{"${BIN}"},
		Cluster: &schema.TargetClusterSpec{
			NodeCount:      1,
			ReadyMode:      "tcp",
			ReadyTimeoutMS: 3000,
		},
		Oracle: &schema.OracleSpec{
			Invariant:             oracle.InvariantTargetContract,
			RequireFaultTriggered: true,
		},
	}
	prep, err := target.Prepare(ctx, m, filepath.Join(work, "deeprel-target.json"))
	if err != nil {
		t.Fatalf("Prepare bind-retry cluster: %v", err)
	}
	defer prep.Close()

	cas := &schema.Cassette{
		Schema: 1,
		Oracle: m.Oracle,
		Steps: []schema.Step{
			{Op: "start_cluster"},
			{Op: "fault", Kind: "sigkill_node", Key: "node1"},
			{Op: "start_node", Key: "node1"},
		},
	}
	res := target.Execute(ctx, prep, cas, target.RunOptions{StepTimeout: 10 * time.Second})
	v := oracle.Evaluate(target.EffectiveCassetteForOracle(cas, m), res.Observation, res.FaultsApplied, res.HarnessErr, res.ErrorDetail, res.Duration.Milliseconds())
	if v.Status != schema.StatusRefuted || v.ExitCode != schema.ExitPass {
		t.Fatalf("expected bind collision on stdout with non-empty stderr to retry cleanly -> refuted/0, got %s/%d: %s (err=%v)",
			v.Status, v.ExitCode, v.Summary, res.HarnessErr)
	}
}
