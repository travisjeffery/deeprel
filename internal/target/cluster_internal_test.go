package target

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/travisjeffery/deeprel/internal/schema"
)

func TestClusterPortReservationNoCollisionWithProxy(t *testing.T) {
	// Exercise 16 nodes with client_ports=true and inbound_proxy=true (32 node/client ports
	// + 240 pair proxy listeners + 16 inbound proxy listeners) across repeated trials to
	// guarantee reserved node ports stay held until release and never collide with tcpproxy.
	const (
		trials    = 15
		nodeCount = schema.MaxClusterNodes
	)
	for trial := 0; trial < trials; trial++ {
		work := t.TempDir()
		stateDir := t.TempDir()
		runDir := t.TempDir()
		homeDir := t.TempDir()
		tmpDir := t.TempDir()

		m := &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "port-reservation-test",
			Adapter: schema.TargetAdapterCluster,
			WorkDir: work,
			Command: []string{"/bin/true"},
			Cluster: &schema.TargetClusterSpec{
				NodeCount:    nodeCount,
				ClientPorts:  true,
				InboundProxy: true,
			},
		}
		prep := &Prepared{
			Manifest: m,
			WorkDir:  work,
		}
		cr, err := newClusterRuntime(prep, "", 1, stateDir, runDir, homeDir, tmpDir, "")
		if err != nil {
			t.Fatalf("trial %d: newClusterRuntime: %v", trial, err)
		}

		seen := make(map[string]string, nodeCount*3+nodeCount*(nodeCount-1))
		record := func(addr, owner string) {
			if prev, dup := seen[addr]; dup {
				cr.releaseAllReservations()
				_ = cr.proxy.Close()
				t.Fatalf("trial %d: port collision on %s between %s and %s", trial, addr, prev, owner)
			}
			seen[addr] = owner
		}

		for _, id := range cr.nodeOrder {
			ns := cr.nodes[id]
			record(ns.realAddr, fmt.Sprintf("node(%s).real", id))
			record(ns.clientAddr, fmt.Sprintf("node(%s).client", id))
			record(ns.inboundProxyAddr, fmt.Sprintf("node(%s).inbound_proxy", id))
			for peerID, proxyAddr := range cr.proxy.PeerMapFor(id) {
				record(proxyAddr, fmt.Sprintf("proxy(%s->%s)", id, peerID))
			}
		}

		// Before release, reservation listeners must actively guard node/client ports.
		firstNode := cr.nodes[cr.nodeOrder[0]]
		if probeLn, probeErr := net.Listen("tcp", firstNode.realAddr); probeErr == nil {
			_ = probeLn.Close()
			cr.releaseAllReservations()
			_ = cr.proxy.Close()
			t.Fatalf("trial %d: expected realAddr %s to stay reserved until node start/release", trial, firstNode.realAddr)
		}

		// Release reservations (matching per-node handoff right before cmd.Start) and verify
		// every node/client port can be bound while tcpproxy listeners remain active.
		cr.releaseAllReservations()
		bound := make([]net.Listener, 0, nodeCount*2)
		for _, id := range cr.nodeOrder {
			ns := cr.nodes[id]
			lnReal, err := net.Listen("tcp", ns.realAddr)
			if err != nil {
				for _, l := range bound {
					_ = l.Close()
				}
				_ = cr.proxy.Close()
				t.Fatalf("trial %d: node %s realAddr %s failed to bind while proxy active: %v", trial, id, ns.realAddr, err)
			}
			bound = append(bound, lnReal)
			lnClient, err := net.Listen("tcp", ns.clientAddr)
			if err != nil {
				for _, l := range bound {
					_ = l.Close()
				}
				_ = cr.proxy.Close()
				t.Fatalf("trial %d: node %s clientAddr %s failed to bind while proxy active: %v", trial, id, ns.clientAddr, err)
			}
			bound = append(bound, lnClient)
		}
		for _, l := range bound {
			_ = l.Close()
		}
		if err := cr.proxy.Close(); err != nil {
			t.Fatalf("trial %d: proxy.Close: %v", trial, err)
		}
	}
}

func TestClusterParallelPortReservationNoBindCollisions(t *testing.T) {
	const workers = 8
	const rounds = 4

	var wg sync.WaitGroup
	errCh := make(chan error, workers*rounds)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				work := t.TempDir()
				m := &schema.TargetManifest{
					Schema:  1,
					Kind:    "deeprel-target",
					Name:    fmt.Sprintf("parallel-%d-%d", workerID, r),
					Adapter: schema.TargetAdapterCluster,
					WorkDir: work,
					Command: []string{"/bin/true"},
					Cluster: &schema.TargetClusterSpec{
						NodeCount:    3,
						ClientPorts:  true,
						InboundProxy: true,
					},
				}
				prep := &Prepared{Manifest: m, WorkDir: work}
				cr, err := newClusterRuntime(prep, "", int64(workerID*100+r), t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir(), "")
				if err != nil {
					errCh <- fmt.Errorf("worker %d round %d newClusterRuntime: %w", workerID, r, err)
					return
				}
				var bound []net.Listener
				for _, id := range cr.nodeOrder {
					ns := cr.nodes[id]
					ns.releaseReservation()
					l1, err := net.Listen("tcp", ns.realAddr)
					if err != nil {
						for _, l := range bound {
							_ = l.Close()
						}
						cr.releaseAllReservations()
						_ = cr.proxy.Close()
						errCh <- fmt.Errorf("worker %d round %d bind %s realAddr %s: %w", workerID, r, id, ns.realAddr, err)
						return
					}
					bound = append(bound, l1)
					l2, err := net.Listen("tcp", ns.clientAddr)
					if err != nil {
						for _, l := range bound {
							_ = l.Close()
						}
						cr.releaseAllReservations()
						_ = cr.proxy.Close()
						errCh <- fmt.Errorf("worker %d round %d bind %s clientAddr %s: %w", workerID, r, id, ns.clientAddr, err)
						return
					}
					bound = append(bound, l2)
				}
				for _, l := range bound {
					_ = l.Close()
				}
				if err := cr.proxy.Close(); err != nil {
					errCh <- fmt.Errorf("worker %d round %d proxy.Close: %w", workerID, r, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestParseGoTestJSONStreamOversizedEscapedLine(t *testing.T) {
	// Simulate a single JSON event line exceeding maxCapturedOutput+64KiB via heavy JSON escaping
	// (e.g., control chars escaped as \u0001 -> 6 bytes per byte) followed by a failing test + FAIL.
	hugePayload := strings.Repeat("\x01", 80*1024) // ~480 KiB once JSON-encoded
	evHuge, err := json.Marshal(goTestJSONEvent{
		Action:  "output",
		Package: "example.com/huge",
		Test:    "TestNoise",
		Output:  hugePayload + "\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(evHuge) <= maxCapturedOutput+64*1024 {
		t.Fatalf("expected encoded JSON line > %d bytes, got %d", maxCapturedOutput+64*1024, len(evHuge))
	}

	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/huge"}`,
		`{"Action":"run","Package":"example.com/huge","Test":"TestNoise"}`,
		string(evHuge),
		`{"Action":"pass","Package":"example.com/huge","Test":"TestNoise"}`,
		`{"Action":"run","Package":"example.com/huge","Test":"TestAfterHuge"}`,
		`{"Action":"output","Package":"example.com/huge","Test":"TestAfterHuge","Output":"    huge_test.go:12: assertion after huge line\n"}`,
		`{"Action":"output","Package":"example.com/huge","Test":"TestAfterHuge","Output":"--- FAIL: TestAfterHuge (0.00s)\n"}`,
		`{"Action":"fail","Package":"example.com/huge","Test":"TestAfterHuge"}`,
		`{"Action":"output","Package":"example.com/huge","Output":"FAIL\n"}`,
		`{"Action":"fail","Package":"example.com/huge"}`,
	}, "\n") + "\n"

	parsed := parseGoTestJSONStream(stream)
	if parsed.runCount != 2 || parsed.passCount != 1 || parsed.failCount != 1 || !parsed.allPackagesFinished {
		t.Fatalf("unexpected parse result after oversized JSON line: %+v", parsed)
	}
	joined := strings.Join(parsed.failedOutput, "\n")
	if !strings.Contains(joined, "assertion after huge line") || !strings.Contains(joined, "--- FAIL: TestAfterHuge") {
		t.Fatalf("expected failure output after oversized JSON line, got:\n%s", joined)
	}
}

func TestParseGoTestJSONStreamBuildOutputAndBuildFailEvents(t *testing.T) {
	// Go 1.24+ build-output events omit Package and carry ImportPath; they must not create
	// a phantom "" package state that flips allPackagesFinished to false.
	streamWithBuildWarn := strings.Join([]string{
		`{"ImportPath":"example.com/cgowarn","Action":"build-output","Output":"# example.com/cgowarn\n"}`,
		`{"ImportPath":"example.com/cgowarn","Action":"build-output","Output":"warn.go:4:2: warning: benign\n"}`,
		`{"Action":"start","Package":"example.com/cgowarn"}`,
		`{"Action":"run","Package":"example.com/cgowarn","Test":"TestRecovered"}`,
		`{"Action":"output","Package":"example.com/cgowarn","Test":"TestRecovered","Output":"2026/01/01 recovered panic: caught\n"}`,
		`{"Action":"output","Package":"example.com/cgowarn","Test":"TestRecovered","Output":"    warn_test.go:12: caught failure\n"}`,
		`{"Action":"output","Package":"example.com/cgowarn","Test":"TestRecovered","Output":"--- FAIL: TestRecovered (0.00s)\n"}`,
		`{"Action":"fail","Package":"example.com/cgowarn","Test":"TestRecovered"}`,
		`{"Action":"output","Package":"example.com/cgowarn","Output":"FAIL\n"}`,
		`{"Action":"fail","Package":"example.com/cgowarn"}`,
	}, "\n") + "\n"

	parsed := parseGoTestJSONStream(streamWithBuildWarn)
	if !parsed.allPackagesFinished || parsed.failCount != 1 || parsed.failedBuild != "" {
		t.Fatalf("build-output must not break allPackagesFinished: %+v", parsed)
	}
	if sig := detectUnrecoveredGoTestCrash(parsed, "2026/01/01 recovered panic: caught\n", 1); sig != "" {
		t.Fatalf("expected no crash signature after clean FAIL with build-output, got %q", sig)
	}

	streamWithBuildFail := strings.Join([]string{
		`{"ImportPath":"example.com/broken","Action":"build-output","Output":"broken.go:3:1: syntax error\n"}`,
		`{"ImportPath":"example.com/broken","Action":"build-fail"}`,
	}, "\n") + "\n"
	parsedFail := parseGoTestJSONStream(streamWithBuildFail)
	if parsedFail.failedBuild != "example.com/broken" {
		t.Fatalf("expected failedBuild=example.com/broken from build-fail event, got %+v", parsedFail)
	}
}

func TestBuildGoTestArgvStripsManifestRunPreservesDashArgs(t *testing.T) {
	prep := &Prepared{
		WorkDir: t.TempDir(),
		Manifest: &schema.TargetManifest{
			Schema:  1,
			Kind:    "deeprel-target",
			Name:    "argv-strip-test",
			Adapter: schema.TargetAdapterGoTest,
			Command: []string{"go", "test", "-v", "-run", "^TestDefault$", "--run=^TestAlsoDefault$", "-test.run", "^TestThird$", "--test.run=^TestFourth$", "./...", "-args", "-run", "keep-binary-flag"},
		},
	}

	got := buildGoTestArgv(prep, "", schema.Step{Op: "test", Key: "^TestSpecific$"}, nil)
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "-run ^TestSpecific$") {
		t.Fatalf("expected explicit step -run ^TestSpecific$, got: %v", got)
	}
	for _, oldPat := range []string{"^TestDefault$", "^TestAlsoDefault$", "^TestThird$", "^TestFourth$"} {
		if strings.Contains(joined, oldPat) {
			t.Fatalf("expected manifest run filter %q stripped before -args, got: %v", oldPat, got)
		}
	}
	if !strings.HasSuffix(joined, "-args -run keep-binary-flag") {
		t.Fatalf("expected -args tail preserved verbatim, got: %v", got)
	}
}
