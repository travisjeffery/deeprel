package target

import (
	"fmt"
	"net"
	"testing"

	"github.com/travisjeffery/deeprel/internal/schema"
)

func TestClusterPortReservationNoCollisionWithProxy(t *testing.T) {
	// Exercise 16 nodes with client_ports=true (32 node/client ports + 240 proxy listeners)
	// across repeated trials to guarantee reserved node ports never collide with tcpproxy.New.
	const (
		trials    = 25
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
				NodeCount:   nodeCount,
				ClientPorts: true,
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

		seen := make(map[string]string, nodeCount*2+nodeCount*(nodeCount-1))
		record := func(addr, owner string) {
			if prev, dup := seen[addr]; dup {
				t.Fatalf("trial %d: port collision on %s between %s and %s", trial, addr, prev, owner)
			}
			seen[addr] = owner
		}

		for _, id := range cr.nodeOrder {
			ns := cr.nodes[id]
			record(ns.realAddr, fmt.Sprintf("node(%s).real", id))
			record(ns.clientAddr, fmt.Sprintf("node(%s).client", id))
			for peerID, proxyAddr := range cr.proxy.PeerMapFor(id) {
				record(proxyAddr, fmt.Sprintf("proxy(%s->%s)", id, peerID))
			}
		}

		// Verify released node/client ports can actually be bound while tcpproxy listeners remain active.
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
