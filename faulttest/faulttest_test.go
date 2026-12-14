package faulttest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHTTPServerTimeoutRedirectAndMidBodyDrop(t *testing.T) {
	t.Run("cross_host_302_redirect_and_header_leak_detection", func(t *testing.T) {
		ctrl := NewController(ArmedSpec{Kind: KindHTTPRedirect, At: "/upstream"})
		srv := NewHTTPServer(ctrl, nil)
		defer srv.Close()

		// Buggy client follows cross-host redirects and forwards custom headers.
		buggyClient := &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				req.Header.Set("X-Internal-Token", via[0].Header.Get("X-Internal-Token"))
				return nil
			},
		}
		req, _ := http.NewRequest(http.MethodGet, srv.URL()+"/upstream/data", nil)
		req.Header.Set("X-Internal-Token", "secret-val")
		resp, err := buggyClient.Do(req)
		if err != nil {
			t.Fatalf("buggy client request failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		if !srv.RedirectSink().HeaderLeaked("X-Internal-Token") {
			t.Fatal("expected RedirectSink to detect leaked X-Internal-Token header")
		}
		if srv.RedirectSink().RequestCount() != 1 {
			t.Fatalf("expected 1 redirect sink request, got %d", srv.RedirectSink().RequestCount())
		}
		if ctrl.TriggeredCount() != 1 {
			t.Fatalf("expected 1 triggered fault, got %d", ctrl.TriggeredCount())
		}

		// Fixed client refuses cross-host redirects.
		srv.RedirectSink().Reset()
		fixedClient := &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > 0 && req.URL.Host != via[0].URL.Host {
					return errors.New("cross-host redirect refused")
				}
				return nil
			},
		}
		req2, _ := http.NewRequest(http.MethodGet, srv.URL()+"/upstream/data", nil)
		req2.Header.Set("X-Internal-Token", "secret-val")
		if _, err := fixedClient.Do(req2); err == nil {
			t.Fatal("expected fixed client to refuse cross-host redirect")
		}
		if srv.RedirectSink().RequestCount() != 0 {
			t.Fatalf("expected 0 redirect sink requests for fixed client, got %d", srv.RedirectSink().RequestCount())
		}
	})

	t.Run("mid_body_tcp_drop_produces_truncated_read_error", func(t *testing.T) {
		ctrl := NewController(ArmedSpec{Kind: KindHTTPBodyDrop, At: "/stream", Bytes: 20})
		srv := NewHTTPServer(ctrl, nil)
		defer srv.Close()

		resp, err := http.Get(srv.URL() + "/stream")
		if err != nil {
			t.Fatalf("initial GET headers failed: %v", err)
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		if readErr == nil {
			t.Fatalf("expected mid-body read error, got clean body (%d bytes)", len(body))
		}
		if len(body) > 20 {
			t.Fatalf("expected at most 20 partial bytes before drop, got %d", len(body))
		}
		if ctrl.TriggeredCount() != 1 {
			t.Fatalf("expected 1 triggered fault, got %d", ctrl.TriggeredCount())
		}
	})

	t.Run("http_timeout_honors_client_deadline_and_closes_cleanly", func(t *testing.T) {
		ctrl := NewController(ArmedSpec{Kind: KindHTTPTimeout, At: "/slow", TimeoutMS: 5000})
		srv := NewHTTPServer(ctrl, nil)
		defer srv.Close()

		client := &http.Client{Timeout: 80 * time.Millisecond}
		start := time.Now()
		_, err := client.Get(srv.URL() + "/slow")
		if err == nil {
			t.Fatal("expected HTTP client timeout error")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("HTTP timeout waited too long: %s", elapsed)
		}
		if ctrl.TriggeredCount() != 1 {
			t.Fatalf("expected 1 triggered fault, got %d", ctrl.TriggeredCount())
		}
	})

	t.Run("wrap_transport_in_process_faults", func(t *testing.T) {
		ctrl := NewController(ArmedSpec{Kind: KindHTTPBodyDrop, At: "/items", Bytes: 10})
		client := &http.Client{Transport: WrapTransport(http.DefaultTransport, ctrl)}
		resp, err := client.Get("http://127.0.0.1:1/items")
		if err != nil {
			t.Fatalf("WrapTransport body drop failed before body read: %v", err)
		}
		defer resp.Body.Close()
		data, rErr := io.ReadAll(resp.Body)
		if !errors.Is(rErr, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF, got %v", rErr)
		}
		if len(data) != 10 {
			t.Fatalf("expected 10 bytes before drop, got %d", len(data))
		}
	})
}

func TestSQLInjectorLockTimeoutStaleTxAndAdvisoryLockLeak(t *testing.T) {
	t.Run("lock_timeout_and_stale_tx", func(t *testing.T) {
		ctrl := NewController(ArmedSpec{Kind: KindSQLLockTimeout, At: "UPDATE leases", TimeoutMS: 20})
		db, mem := OpenMemoryDB(ctrl)
		defer db.Close()

		tx, err := db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		_, err = tx.Exec("UPDATE leases SET holder = 'n1'")
		if !errors.Is(err, ErrLockTimeout) {
			t.Fatalf("expected ErrLockTimeout, got %v", err)
		}
		_ = tx.Rollback()
		if mem.RolledBackTxCount() != 1 || ctrl.TriggeredCount() != 1 {
			t.Fatalf("unexpected tx/fault counts: rb=%d triggered=%d", mem.RolledBackTxCount(), ctrl.TriggeredCount())
		}

		// Stale transaction poisons commit.
		ctrl2 := NewController(ArmedSpec{Kind: KindSQLStaleTx, At: "COMMIT"})
		db2, _ := OpenMemoryDB(ctrl2)
		defer db2.Close()

		tx2, err := db2.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("BeginTx 2: %v", err)
		}
		if _, err := tx2.Exec("INSERT INTO items VALUES (1)"); err != nil {
			t.Fatalf("Exec in tx2: %v", err)
		}
		if err := tx2.Commit(); !errors.Is(err, ErrStaleTransaction) {
			t.Fatalf("expected ErrStaleTransaction on Commit, got %v", err)
		}
		if ctrl2.TriggeredCount() != 1 {
			t.Fatalf("expected 1 stale tx fault triggered, got %d", ctrl2.TriggeredCount())
		}
	})

	t.Run("advisory_unlock_failure_exposes_pool_lock_leak_vs_badconn_fix", func(t *testing.T) {
		ctrl := NewController(ArmedSpec{Kind: KindSQLError, At: "pg_advisory_unlock", Value: "unlock failed"})
		db, mem := OpenMemoryDB(ctrl)
		defer db.Close()
		db.SetMaxOpenConns(2)

		// Buggy pattern: return conn to pool without discarding when unlock fails.
		runWithLock := func(discardOnUnlockErr bool) error {
			conn, err := db.Conn(context.Background())
			if err != nil {
				return err
			}
			if _, err := conn.ExecContext(context.Background(), "SELECT pg_advisory_lock(42)"); err != nil {
				_ = conn.Close()
				return err
			}
			_, unlockErr := conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock(42)")
			if unlockErr != nil && discardOnUnlockErr {
				// Discard the poisoned connection from the pool via driver.ErrBadConn.
				_ = conn.Raw(func(_ any) error { return driver.ErrBadConn })
				_ = conn.Close()
				return unlockErr
			}
			_ = conn.Close()
			return unlockErr
		}

		if err := runWithLock(false); err == nil {
			t.Fatal("expected injected unlock error")
		}
		if leaked := mem.LeakedLocks(); len(leaked) != 1 || leaked[0] != "42" {
			t.Fatalf("expected leaked advisory lock [42], got %v", leaked)
		}

		// Fixed pattern: discarding poisoned connection via driver.ErrBadConn releases the session lock!
		ctrlFixed := NewController(ArmedSpec{Kind: KindSQLError, At: "pg_advisory_unlock", Value: "unlock failed"})
		dbFixed, memFixed := OpenMemoryDB(ctrlFixed)
		defer dbFixed.Close()
		db = dbFixed
		if err := runWithLock(true); err == nil {
			t.Fatal("expected injected unlock error on fixed run too")
		}
		if leaked := memFixed.LeakedLocks(); len(leaked) != 0 {
			t.Fatalf("expected 0 leaked locks after discarding poisoned conn, got %v", leaked)
		}
		if memFixed.ClosedConnCount() < 1 {
			t.Fatalf("expected discarded conn to be closed, closed=%d", memFixed.ClosedConnCount())
		}
	})
}

func TestContextFaultHelpersAndEnvEventsFile(t *testing.T) {
	tmp := t.TempDir()
	eventsFile := filepath.Join(tmp, "fault-events.jsonl")

	t.Setenv(EnvFaultKind, KindCtxCancel)
	t.Setenv(EnvFaultAt, "cleanup")
	t.Setenv(EnvFaultEventsFile, eventsFile)

	ctrl := FromEnv()
	ctx, cancel := ContextFromController(context.Background(), ctrl, "cleanup")
	defer cancel()
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", ctx.Err())
	}
	if ctrl.TriggeredCount() != 1 {
		t.Fatalf("expected 1 triggered event, got %d", ctrl.TriggeredCount())
	}

	// Verify events file received strict JSONL record.
	raw, err := os.ReadFile(eventsFile)
	if err != nil {
		t.Fatalf("read events file: %v", err)
	}
	if !strings.Contains(string(raw), `"kind":"ctx_cancel"`) {
		t.Fatalf("unexpected events file content: %s", string(raw))
	}

	// Deterministic CancelGate cancels synchronously on 2nd tick without sleep.
	gateCtrl := NewController(ArmedSpec{Kind: KindCtxCancel, At: "flight", Count: 2})
	gate := NewCancelGate(context.Background(), gateCtrl, "flight", 1)
	defer gate.Close()
	if gate.Tick() || gate.Ctx().Err() != nil {
		t.Fatal("gate should not cancel on 1st tick when Count=2")
	}
	if !gate.Tick() || !errors.Is(gate.Ctx().Err(), context.Canceled) {
		t.Fatal("gate should cancel synchronously on 2nd tick")
	}
	if gateCtrl.TriggeredCount() != 1 {
		t.Fatalf("expected 1 gate cancel event, got %d", gateCtrl.TriggeredCount())
	}

	// DeadlineAfter records fault strictly before ctx.Done() unblocks.
	dCtrl := NewController()
	dCtx, dCancel := DeadlineAfter(context.Background(), dCtrl, "wait", 25*time.Millisecond)
	defer dCancel()
	<-dCtx.Done()
	if !errors.Is(dCtx.Err(), context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", dCtx.Err())
	}
	if dCtrl.TriggeredCount() != 1 {
		t.Fatalf("expected deterministic trigger recorded before Done(), got %d", dCtrl.TriggeredCount())
	}

	// ExpiredContext immediately expires.
	eCtrl := NewController()
	eCtx, eCancel := ExpiredContext(context.Background(), eCtrl, "lease")
	defer eCancel()
	if !errors.Is(eCtx.Err(), context.DeadlineExceeded) {
		t.Fatalf("expected immediate context.DeadlineExceeded, got %v", eCtx.Err())
	}
	if eCtrl.TriggeredCount() != 1 {
		t.Fatalf("expected 1 expired context trigger, got %d", eCtrl.TriggeredCount())
	}

	// ObservationFacts reports numeric faults_triggered.
	facts := eCtrl.ObservationFacts()
	if got, ok := facts["faults_triggered"].(float64); !ok || got != 1 {
		t.Fatalf("unexpected ObservationFacts: %+v", facts)
	}
	// Ensure sql.ErrTxDone reference compiles and standard sql package integration stays clean.
	_ = sql.ErrTxDone
}
