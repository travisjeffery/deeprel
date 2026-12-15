package tcpproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					_ = conn.Close()
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
				}()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cleanup := func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
	return ln.Addr().String(), cleanup
}

func roundTripLine(conn net.Conn, msg string, timeout time.Duration) (string, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if _, err := io.WriteString(conn, msg+"\n"); err != nil {
		return "", err
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func TestProxyActiveSocketSeveringPartitionAndHeal(t *testing.T) {
	addr1, stop1 := startEchoServer(t)
	defer stop1()
	addr2, stop2 := startEchoServer(t)
	defer stop2()
	addr3, stop3 := startEchoServer(t)
	defer stop3()

	proxy, err := New(
		[]string{"node1", "node2", "node3"},
		map[string]string{"node1": addr1, "node2": addr2, "node3": addr3},
	)
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}
	defer func() {
		if err := proxy.Close(); err != nil {
			t.Fatalf("Close proxy: %v", err)
		}
		if st := proxy.Stats(); st.ActiveConns != 0 {
			t.Fatalf("expected 0 active conns after Close, got %d", st.ActiveConns)
		}
	}()

	// Establish persistent connections: node1->node2, node3->node1, and node2->node3.
	c12, err := net.DialTimeout("tcp", proxy.PeerAddr("node1", "node2"), time.Second)
	if err != nil {
		t.Fatalf("dial node1->node2: %v", err)
	}
	defer c12.Close()
	c31, err := net.DialTimeout("tcp", proxy.PeerAddr("node3", "node1"), time.Second)
	if err != nil {
		t.Fatalf("dial node3->node1: %v", err)
	}
	defer c31.Close()
	c23, err := net.DialTimeout("tcp", proxy.PeerAddr("node2", "node3"), time.Second)
	if err != nil {
		t.Fatalf("dial node2->node3: %v", err)
	}
	defer c23.Close()

	for name, c := range map[string]net.Conn{"c12": c12, "c31": c31, "c23": c23} {
		got, err := roundTripLine(c, "ping-"+name, time.Second)
		if err != nil || got != "ping-"+name {
			t.Fatalf("%s baseline echo failed: got=%q err=%v", name, got, err)
		}
	}

	// Isolate node1: MUST immediately sever BOTH c12 (outbound) and c31 (inbound), leaving c23 intact!
	severed, err := proxy.IsolateNode("node1")
	if err != nil {
		t.Fatalf("IsolateNode: %v", err)
	}
	if severed != 2 {
		t.Fatalf("expected 2 active sockets severed on isolate(node1), got %d", severed)
	}

	// Verify c12 and c31 fail immediately without waiting for timeout.
	for name, c := range map[string]net.Conn{"c12": c12, "c31": c31} {
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 16)
		_, rErr := c.Read(buf)
		if rErr == nil {
			t.Fatalf("expected severed socket %s to fail Read immediately", name)
		}
		if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("severed socket %s timed out instead of immediate sever: %v", name, rErr)
		}
	}

	// Verify unaffected link node2->node3 continues working cleanly.
	if got, err := roundTripLine(c23, "still-alive", time.Second); err != nil || got != "still-alive" {
		t.Fatalf("c23 should survive node1 isolation: got=%q err=%v", got, err)
	}

	// New connections involving node1 are blocked immediately.
	blockedConn, err := net.DialTimeout("tcp", proxy.PeerAddr("node1", "node2"), time.Second)
	if err == nil {
		defer blockedConn.Close()
		if _, rtErr := roundTripLine(blockedConn, "blocked", 500*time.Millisecond); rtErr == nil {
			t.Fatal("expected new connection on isolated link to fail")
		}
	}
	waitCondition(t, time.Second, func() bool { return proxy.Stats().ConnsBlocked >= 1 })

	// HealAll restores connectivity.
	if cleared := proxy.HealAll(); cleared == 0 {
		t.Fatal("expected HealAll to clear at least 1 active rule")
	}
	reconn, err := net.DialTimeout("tcp", proxy.PeerAddr("node1", "node2"), time.Second)
	if err != nil {
		t.Fatalf("redial after HealAll failed: %v", err)
	}
	defer reconn.Close()
	if got, err := roundTripLine(reconn, "healed", time.Second); err != nil || got != "healed" {
		t.Fatalf("roundtrip after HealAll failed: got=%q err=%v", got, err)
	}
}

func TestProxyDirectedBlockPairDropNextConnAndDelay(t *testing.T) {
	addr1, stop1 := startEchoServer(t)
	defer stop1()
	addr2, stop2 := startEchoServer(t)
	defer stop2()

	proxy, err := New(
		[]string{"node1", "node2"},
		map[string]string{"node1": addr1, "node2": addr2},
	)
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}
	defer proxy.Close()

	// Directed block_pair: block node1->node2 only; node2->node1 stays healthy!
	c12, err := net.DialTimeout("tcp", proxy.PeerAddr("node1", "node2"), time.Second)
	if err != nil {
		t.Fatalf("dial c12: %v", err)
	}
	defer c12.Close()
	c21, err := net.DialTimeout("tcp", proxy.PeerAddr("node2", "node1"), time.Second)
	if err != nil {
		t.Fatalf("dial c21: %v", err)
	}
	defer c21.Close()

	if _, err := roundTripLine(c12, "ok12", time.Second); err != nil {
		t.Fatalf("c12 baseline: %v", err)
	}
	if _, err := roundTripLine(c21, "ok21", time.Second); err != nil {
		t.Fatalf("c21 baseline: %v", err)
	}

	severed, err := proxy.BlockPair("node1", "node2", false)
	if err != nil || severed != 1 {
		t.Fatalf("BlockPair(node1, node2): severed=%d err=%v (want 1, nil)", severed, err)
	}
	_ = c12.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := c12.Read(make([]byte, 8)); err == nil {
		t.Fatal("expected c12 to be severed on directed block_pair")
	}
	if got, err := roundTripLine(c21, "reverse-still-ok", time.Second); err != nil || got != "reverse-still-ok" {
		t.Fatalf("expected reverse direction c21 to remain open: got=%q err=%v", got, err)
	}
	proxy.HealAll()

	// DropNextConn: drop exactly the next 2 connections on node1->node2, then allow the 3rd.
	dropID, err := proxy.DropNextConn("node1", "node2", 2)
	if err != nil {
		t.Fatalf("DropNextConn: %v", err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		c, dErr := net.DialTimeout("tcp", proxy.PeerAddr("node1", "node2"), time.Second)
		if dErr == nil {
			_, rtErr := roundTripLine(c, fmt.Sprintf("drop-%d", attempt), 500*time.Millisecond)
			_ = c.Close()
			if rtErr == nil {
				t.Fatalf("drop_next_conn attempt %d unexpectedly succeeded", attempt)
			}
		}
	}
	waitCondition(t, time.Second, func() bool { return proxy.RuleTriggeredCount(dropID) == 2 })

	cPass, err := net.DialTimeout("tcp", proxy.PeerAddr("node1", "node2"), time.Second)
	if err != nil {
		t.Fatalf("3rd conn after drop_next_conn(2) failed to dial: %v", err)
	}
	defer cPass.Close()
	if got, err := roundTripLine(cPass, "third-passes", time.Second); err != nil || got != "third-passes" {
		t.Fatalf("3rd conn after drop_next_conn(2) failed: got=%q err=%v", got, err)
	}

	// Delay: inject 80ms delay on links to node2 and verify latency + instant wakeup on HealAll/Close.
	delayID, err := proxy.SetDelay("", "node2", 80*time.Millisecond)
	if err != nil {
		t.Fatalf("SetDelay: %v", err)
	}
	start := time.Now()
	if got, err := roundTripLine(cPass, "delayed", 2*time.Second); err != nil || got != "delayed" {
		t.Fatalf("delayed echo failed: got=%q err=%v", got, err)
	}
	if elapsed := time.Since(start); elapsed < 65*time.Millisecond {
		t.Fatalf("expected delayed roundtrip >= 65ms, took %s", elapsed)
	}
	if cnt := proxy.RuleTriggeredCount(delayID); cnt < 1 {
		t.Fatalf("expected delay rule trigger count >= 1, got %d", cnt)
	}

	// Verify huge delay wakes immediately on Close() without hanging.
	if _, err := proxy.SetDelay("", "node2", 30*time.Second); err != nil {
		t.Fatalf("SetDelay 30s: %v", err)
	}
	doneWrite := make(chan struct{})
	go func() {
		defer close(doneWrite)
		_, _ = roundTripLine(cPass, "canceled-by-close", 5*time.Second)
	}()
	time.Sleep(25 * time.Millisecond)
	closeStart := time.Now()
	if err := proxy.Close(); err != nil {
		t.Fatalf("Close with active 30s delay: %v", err)
	}
	if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
		t.Fatalf("Close hung during active delay: took %s", elapsed)
	}
	<-doneWrite
}

func TestProxyRejectsNonLoopbackAndUnknownNodes(t *testing.T) {
	if _, err := New([]string{"node1"}, map[string]string{"node1": "10.0.0.1:8080"}); err == nil {
		t.Fatal("expected non-loopback target address rejection")
	}
	if _, err := New([]string{"node1", "node1"}, map[string]string{"node1": "127.0.0.1:8080"}); err == nil {
		t.Fatal("expected duplicate node ID rejection")
	}

	addr1, stop1 := startEchoServer(t)
	defer stop1()
	p, err := New([]string{"node1"}, map[string]string{"node1": addr1})
	if err != nil {
		t.Fatalf("New single-node proxy: %v", err)
	}
	defer p.Close()

	if _, err := p.IsolateNode("missing"); err == nil {
		t.Fatal("expected unknown node error on IsolateNode")
	}
	if _, err := p.BlockPair("node1", "node1", false); err == nil {
		t.Fatal("expected self block_pair error")
	}
	if got := p.InboundAddr("node1"); got != "" {
		t.Fatalf("expected empty InboundAddr when InboundProxy is disabled, got %q", got)
	}
}

func TestProxyInboundProxySingleAdvertisedAddress(t *testing.T) {
	addr1, stop1 := startEchoServer(t)
	defer stop1()
	addr2, stop2 := startEchoServer(t)
	defer stop2()
	addr3, stop3 := startEchoServer(t)
	defer stop3()

	proxy, err := NewWithOptions(
		[]string{"node1", "node2", "node3"},
		map[string]string{"node1": addr1, "node2": addr2, "node3": addr3},
		Options{InboundProxy: true},
	)
	if err != nil {
		t.Fatalf("NewWithOptions(InboundProxy): %v", err)
	}
	defer func() {
		if err := proxy.Close(); err != nil {
			t.Fatalf("Close inbound proxy: %v", err)
		}
		if st := proxy.Stats(); st.ActiveConns != 0 {
			t.Fatalf("expected 0 active conns after Close, got %d", st.ActiveConns)
		}
	}()

	inMap := proxy.InboundMap()
	if len(inMap) != 3 {
		t.Fatalf("expected 3 inbound proxy addresses, got %+v", inMap)
	}
	seen := make(map[string]struct{})
	for _, id := range []string{"node1", "node2", "node3"} {
		a := proxy.InboundAddr(id)
		if a == "" {
			t.Fatalf("missing InboundAddr for %s", id)
		}
		if _, dup := seen[a]; dup {
			t.Fatalf("duplicate inbound proxy address %q", a)
		}
		seen[a] = struct{}{}
	}

	// Baseline echo via single-advertised inbound proxy addresses.
	c2, err := net.DialTimeout("tcp", proxy.InboundAddr("node2"), time.Second)
	if err != nil {
		t.Fatalf("dial inbound node2: %v", err)
	}
	defer c2.Close()
	c3, err := net.DialTimeout("tcp", proxy.InboundAddr("node3"), time.Second)
	if err != nil {
		t.Fatalf("dial inbound node3: %v", err)
	}
	defer c3.Close()
	if got, err := roundTripLine(c2, "hello-n2", time.Second); err != nil || got != "hello-n2" {
		t.Fatalf("inbound node2 echo failed: got=%q err=%v", got, err)
	}
	if got, err := roundTripLine(c3, "hello-n3", time.Second); err != nil || got != "hello-n3" {
		t.Fatalf("inbound node3 echo failed: got=%q err=%v", got, err)
	}

	// IsolateNode(node2) must immediately sever active inbound conn to node2 and block new ones,
	// while leaving inbound conn to node3 intact.
	severed, err := proxy.IsolateNode("node2")
	if err != nil {
		t.Fatalf("IsolateNode(node2): %v", err)
	}
	if severed != 1 {
		t.Fatalf("expected 1 severed inbound socket for node2, got %d", severed)
	}
	_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, rErr := c2.Read(make([]byte, 8)); rErr == nil {
		t.Fatal("expected severed inbound socket to fail Read")
	}
	if got, err := roundTripLine(c3, "n3-still-ok", time.Second); err != nil || got != "n3-still-ok" {
		t.Fatalf("inbound node3 should survive node2 isolation: got=%q err=%v", got, err)
	}
	if blockedConn, dErr := net.DialTimeout("tcp", proxy.InboundAddr("node2"), time.Second); dErr == nil {
		defer blockedConn.Close()
		if _, rtErr := roundTripLine(blockedConn, "blocked", 500*time.Millisecond); rtErr == nil {
			t.Fatal("expected new inbound connection to isolated node2 to fail")
		}
	}
	waitCondition(t, time.Second, func() bool { return proxy.Stats().ConnsBlocked >= 1 })

	proxy.HealAll()

	// DropNextConn("", "node2", 2) drops next 2 inbound dials to node2 and allows the 3rd.
	dropID, err := proxy.DropNextConn("", "node2", 2)
	if err != nil {
		t.Fatalf("DropNextConn inbound node2: %v", err)
	}
	for i := 0; i < 2; i++ {
		if dc, dErr := net.DialTimeout("tcp", proxy.InboundAddr("node2"), time.Second); dErr == nil {
			_, rtErr := roundTripLine(dc, "drop", 500*time.Millisecond)
			_ = dc.Close()
			if rtErr == nil {
				t.Fatalf("drop attempt %d unexpectedly succeeded", i+1)
			}
		}
	}
	waitCondition(t, time.Second, func() bool { return proxy.RuleTriggeredCount(dropID) == 2 })

	c2Pass, err := net.DialTimeout("tcp", proxy.InboundAddr("node2"), time.Second)
	if err != nil {
		t.Fatalf("3rd inbound dial to node2 failed: %v", err)
	}
	defer c2Pass.Close()
	if got, err := roundTripLine(c2Pass, "after-drop", time.Second); err != nil || got != "after-drop" {
		t.Fatalf("3rd inbound dial failed: got=%q err=%v", got, err)
	}

	// SetDelay("", "node2", 75ms) injects measurable latency on inbound traffic to node2.
	delayID, err := proxy.SetDelay("", "node2", 75*time.Millisecond)
	if err != nil {
		t.Fatalf("SetDelay inbound node2: %v", err)
	}
	start := time.Now()
	if got, err := roundTripLine(c2Pass, "delayed-in", 2*time.Second); err != nil || got != "delayed-in" {
		t.Fatalf("delayed inbound echo failed: got=%q err=%v", got, err)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("expected delayed inbound roundtrip >= 60ms, took %s", elapsed)
	}
	if proxy.RuleTriggeredCount(delayID) < 1 {
		t.Fatalf("expected inbound delay rule trigger count >= 1, got %d", proxy.RuleTriggeredCount(delayID))
	}
}

func waitCondition(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("condition not satisfied within %s", timeout)
}
