package faulttest

import (
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

// strictStmtOnlyDriver omits driver.QueryerContext and driver.ExecerContext so wrappedConn
// exercises the prepareInner + stmt.Query fallback path, and rejects Rows.Next if stmt was
// closed prematurely (enforcing database/sql/driver.Stmt's contract).
type strictStmtOnlyDriver struct {
	mu       sync.Mutex
	stmts    []*strictStmt
	failNext bool
}

func (d *strictStmtOnlyDriver) Open(_ string) (driver.Conn, error) {
	return &strictStmtOnlyConn{drv: d}, nil
}

type strictStmtOnlyConn struct {
	drv *strictStmtOnlyDriver
}

func (c *strictStmtOnlyConn) Prepare(query string) (driver.Stmt, error) {
	st := &strictStmt{drv: c.drv, query: query}
	c.drv.mu.Lock()
	c.drv.stmts = append(c.drv.stmts, st)
	c.drv.mu.Unlock()
	return st, nil
}
func (c *strictStmtOnlyConn) Close() error              { return nil }
func (c *strictStmtOnlyConn) Begin() (driver.Tx, error) { return strictTx{}, nil }

type strictTx struct{}

func (strictTx) Commit() error   { return nil }
func (strictTx) Rollback() error { return nil }

type strictStmt struct {
	drv    *strictStmtOnlyDriver
	query  string
	closed atomic.Bool
}

func (s *strictStmt) Close() error {
	s.closed.Store(true)
	return nil
}
func (s *strictStmt) NumInput() int { return -1 }
func (s *strictStmt) Exec(_ []driver.Value) (driver.Result, error) {
	if s.closed.Load() {
		return nil, errors.New("stmt closed before Exec")
	}
	return driver.RowsAffected(1), nil
}
func (s *strictStmt) Query(_ []driver.Value) (driver.Rows, error) {
	if s.closed.Load() {
		return nil, errors.New("stmt closed before Query")
	}
	if strings.Contains(s.query, "FAIL_QUERY") {
		return nil, errors.New("simulated query error")
	}
	return &strictRows{stmt: s, vals: []string{"alpha", "beta"}}, nil
}

type strictRows struct {
	stmt *strictStmt
	vals []string
	idx  int
}

func (r *strictRows) Columns() []string { return []string{"v"} }
func (r *strictRows) Close() error      { return nil }
func (r *strictRows) Next(dest []driver.Value) error {
	if r.stmt.closed.Load() {
		return errors.New("driver.Stmt contract violated: stmt closed while Rows still in use")
	}
	if r.idx >= len(r.vals) {
		return io.EOF
	}
	dest[0] = r.vals[r.idx]
	r.idx++
	return nil
}

func TestSQLInjectorQueryContextStmtOnlyDriverRowsLifecycle(t *testing.T) {
	drv := &strictStmtOnlyDriver{}
	ctrl := NewController() // zero faults armed
	inj := NewSQLInjector(ctrl)
	db := sql.OpenDB(inj.WrapConnector(ConnectorFromDriver(drv, "strict-dsn")))
	defer db.Close()

	rows, err := db.QueryContext(context.Background(), "SELECT v FROM items")
	if err != nil {
		t.Fatalf("QueryContext on stmt-only driver failed: %v", err)
	}
	var got []string
	for rows.Next() {
		drv.mu.Lock()
		st := drv.stmts[len(drv.stmts)-1]
		drv.mu.Unlock()
		if st.closed.Load() {
			t.Fatal("stmt was closed prematurely while scanning rows")
		}
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		got = append(got, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows.Err: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("rows.Close: %v", err)
	}
	if len(got) != 2 || got[0] != "alpha" || got[1] != "beta" {
		t.Fatalf("unexpected scanned rows: %+v", got)
	}
	drv.mu.Lock()
	firstStmt := drv.stmts[0]
	drv.mu.Unlock()
	if !firstStmt.closed.Load() {
		t.Fatal("expected stmt to be closed once rows.Close() completed")
	}

	// Query failure path must still close the prepared stmt immediately (no leak).
	if _, err := db.QueryContext(context.Background(), "SELECT FAIL_QUERY"); err == nil {
		t.Fatal("expected simulated query error")
	}
	drv.mu.Lock()
	errStmt := drv.stmts[len(drv.stmts)-1]
	drv.mu.Unlock()
	if !errStmt.closed.Load() {
		t.Fatal("expected stmt to be closed immediately when stmt.Query fails")
	}
}

func TestContextFaultRecordingOrderingAndContract(t *testing.T) {
	t.Run("cancel_gate_records_before_unblocking_waiters", func(t *testing.T) {
		for iter := 0; iter < 40; iter++ {
			eventsFile := filepath.Join(t.TempDir(), "events.jsonl")
			t.Setenv(EnvFaultEventsFile, eventsFile)
			ctrl := NewController(ArmedSpec{Kind: KindCtxCancel, At: "gate", Count: 1})
			gate := NewCancelGate(context.Background(), ctrl, "gate", 1)

			var wg sync.WaitGroup
			errCh := make(chan error, 8)
			for w := 0; w < 4; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-gate.Ctx().Done()
					if ctrl.TriggeredCount() == 0 {
						errCh <- errors.New("waiter woke on <-gate.Ctx().Done() before RecordTriggered completed")
						return
					}
					raw, err := os.ReadFile(eventsFile)
					if err != nil || !strings.Contains(string(raw), `"kind":"ctx_cancel"`) {
						errCh <- errors.New("events file missing ctx_cancel record when waiter woke")
						return
					}
				}()
			}
			// Concurrent tickers must also see completed trigger and canceled state.
			for w := 0; w < 2; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if gate.Tick() {
						if ctrl.TriggeredCount() == 0 || !errors.Is(gate.Ctx().Err(), context.Canceled) {
							errCh <- errors.New("Tick() returned true before RecordTriggered + cancel completed")
						}
					}
				}()
			}
			wg.Wait()
			gate.Close()
			close(errCh)
			for err := range errCh {
				t.Fatalf("iter %d: %v", iter, err)
			}
		}
	})

	t.Run("deadline_after_honors_context_contract_and_records_before_done", func(t *testing.T) {
		for iter := 0; iter < 30; iter++ {
			eventsFile := filepath.Join(t.TempDir(), "events.jsonl")
			t.Setenv(EnvFaultEventsFile, eventsFile)
			ctrl := NewController()
			ctx, cancel := DeadlineAfter(context.Background(), ctrl, "dl", 5*time.Millisecond)

			var wg sync.WaitGroup
			errCh := make(chan error, 8)
			// Tight poller verifies Context.Err() is NEVER non-nil while Done() is still open,
			// and once non-nil, TriggeredCount() >= 1 and disk event is already persisted.
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					if err := ctx.Err(); err != nil {
						select {
						case <-ctx.Done():
						default:
							errCh <- errors.New("DeadlineAfter violated Context.Err contract: non-nil Err while Done is open")
							return
						}
						if !errors.Is(err, context.DeadlineExceeded) {
							errCh <- errors.New("DeadlineAfter returned wrong error: " + err.Error())
							return
						}
						if ctrl.TriggeredCount() == 0 {
							errCh <- errors.New("poller observed Err()!=nil before RecordTriggered completed")
							return
						}
						raw, rerr := os.ReadFile(eventsFile)
						if rerr != nil || !strings.Contains(string(raw), `"kind":"ctx_deadline"`) {
							errCh <- errors.New("events file missing ctx_deadline when Err()!=nil")
							return
						}
						return
					}
					select {
					case <-ctx.Done():
						if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
							errCh <- errors.New("Done closed without context.DeadlineExceeded")
							return
						}
						if ctrl.TriggeredCount() == 0 {
							errCh <- errors.New("waiter woke on Done before RecordTriggered completed")
							return
						}
						raw, rerr := os.ReadFile(eventsFile)
						if rerr != nil || !strings.Contains(string(raw), `"kind":"ctx_deadline"`) {
							errCh <- errors.New("events file missing ctx_deadline when Done closed")
							return
						}
						return
					default:
					}
				}
			}()
			wg.Wait()
			cancel()
			close(errCh)
			for err := range errCh {
				t.Fatalf("iter %d: %v", iter, err)
			}
		}
	})

	t.Run("wrap_transport_body_prefix_and_concurrent_close", func(t *testing.T) {
		wantPrefix := `{"custom_prefix":"longer_than_sixteen_bytes"}`
		ctrl := NewController(ArmedSpec{Kind: KindHTTPBodyDrop, At: "/stream"})
		tr := WrapTransport(http.DefaultTransport, ctrl, WithBodyDropPrefix([]byte(wantPrefix)))
		req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/stream", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip failed: %v", err)
		}
		buf, readErr := io.ReadAll(resp.Body)
		if !errors.Is(readErr, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF, got %v", readErr)
		}
		if string(buf) != wantPrefix {
			t.Fatalf("expected full custom body prefix %q, got %q", wantPrefix, string(buf))
		}
		// Concurrent Read and Close on bodyDropReadCloser must be data-race free.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			var b [8]byte
			_, _ = resp.Body.Read(b[:])
		}()
		go func() {
			defer wg.Done()
			_ = resp.Body.Close()
		}()
		wg.Wait()
	})
}

func TestHTTPServerMethodMatching(t *testing.T) {
	t.Run("http_redirect_method_filter_preserves_budget_and_matches_case_insensitively", func(t *testing.T) {
		ctrl := NewController(ArmedSpec{
			Kind:  KindHTTPRedirect,
			At:    "/grants/123",
			Count: 1,
			Args:  map[string]string{"method": "  delete  "},
		})
		var fallbackMethods []string
		srv := NewHTTPServer(ctrl, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fallbackMethods = append(fallbackMethods, r.Method)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"handled":true}`+"\n")
		}))
		defer srv.Close()

		client := &http.Client{
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		// Non-matching PUT and GET must pass through to fallback without consuming Count=1.
		for _, m := range []string{http.MethodPut, http.MethodGet} {
			req, _ := http.NewRequest(m, srv.URL()+"/grants/123", nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s request failed: %v", m, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s expected 200 fallback, got %d", m, resp.StatusCode)
			}
		}
		if ctrl.TriggeredCount() != 0 {
			t.Fatalf("non-matching methods should not trigger fault, got %d", ctrl.TriggeredCount())
		}

		// Matching DELETE triggers 302 redirect and consumes Count=1.
		delReq, _ := http.NewRequest(http.MethodDelete, srv.URL()+"/grants/123", nil)
		resp, err := client.Do(delReq)
		if err != nil {
			t.Fatalf("DELETE request failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("DELETE expected 302 redirect, got %d", resp.StatusCode)
		}
		if ctrl.TriggeredCount() != 1 {
			t.Fatalf("expected 1 triggered redirect fault, got %d", ctrl.TriggeredCount())
		}

		// Second DELETE passes through because Count=1 was consumed.
		delReq2, _ := http.NewRequest(http.MethodDelete, srv.URL()+"/grants/123", nil)
		resp2, err := client.Do(delReq2)
		if err != nil {
			t.Fatalf("second DELETE failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK {
			t.Fatalf("second DELETE expected 200 after Count exhausted, got %d", resp2.StatusCode)
		}
		if len(fallbackMethods) != 3 {
			t.Fatalf("expected 3 fallback calls (PUT, GET, 2nd DELETE), got %v", fallbackMethods)
		}
	})

	t.Run("http_body_drop_and_http_timeout_method_filter", func(t *testing.T) {
		ctrl := NewController(
			ArmedSpec{Kind: KindHTTPBodyDrop, At: "/items", Bytes: 12, Args: map[string]string{"method": "pAtCh"}},
			ArmedSpec{Kind: KindHTTPTimeout, At: "/items", TimeoutMS: 2000, Args: map[string]string{"method": "DELETE"}},
		)
		srv := NewHTTPServer(ctrl, nil)
		defer srv.Close()

		// GET /items hits neither PATCH nor DELETE -> 200 OK.
		resp, err := http.Get(srv.URL() + "/items")
		if err != nil {
			t.Fatalf("GET /items failed: %v", err)
		}
		body, rErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rErr != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
			t.Fatalf("GET /items expected clean 200 ok, got status=%d err=%v body=%q", resp.StatusCode, rErr, string(body))
		}

		// PATCH /items hits http_body_drop.
		patchReq, _ := http.NewRequest(http.MethodPatch, srv.URL()+"/items", nil)
		patchResp, err := http.DefaultClient.Do(patchReq)
		if err != nil {
			t.Fatalf("PATCH headers failed: %v", err)
		}
		_, patchReadErr := io.ReadAll(patchResp.Body)
		_ = patchResp.Body.Close()
		if patchReadErr == nil {
			t.Fatal("expected mid-body read error on PATCH /items")
		}

		// DELETE /items hits http_timeout.
		timeoutClient := &http.Client{Timeout: 75 * time.Millisecond}
		delReq, _ := http.NewRequest(http.MethodDelete, srv.URL()+"/items", nil)
		if _, err := timeoutClient.Do(delReq); err == nil {
			t.Fatal("expected timeout error on DELETE /items")
		}
		if ctrl.TriggeredCount() != 2 {
			t.Fatalf("expected 2 triggered faults (body_drop + timeout), got %d", ctrl.TriggeredCount())
		}
	})

	t.Run("omitted_method_matches_all_methods_and_wrap_transport", func(t *testing.T) {
		ctrl := NewController(ArmedSpec{Kind: KindHTTPBodyDrop, At: "/any", Bytes: 8})
		srv := NewHTTPServer(ctrl, nil)
		defer srv.Close()

		for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			req, _ := http.NewRequest(m, srv.URL()+"/any", nil)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s headers failed: %v", m, err)
			}
			_, rErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if rErr == nil {
				t.Fatalf("%s expected body drop with omitted method", m)
			}
		}

		// WrapTransport respects args.method too.
		trCtrl := NewController(ArmedSpec{Kind: KindHTTPBodyDrop, At: "/res", Bytes: 6, Args: map[string]string{"method": "delete"}})
		trClient := &http.Client{Transport: WrapTransport(http.DefaultTransport, trCtrl)}
		delReq, _ := http.NewRequest(http.MethodDelete, "http://127.0.0.1:1/res", nil)
		resp, err := trClient.Do(delReq)
		if err != nil {
			t.Fatalf("WrapTransport DELETE failed: %v", err)
		}
		_, rErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !errors.Is(rErr, io.ErrUnexpectedEOF) {
			t.Fatalf("WrapTransport DELETE expected io.ErrUnexpectedEOF, got %v", rErr)
		}
	})
}

func TestNewTLSHTTPServerDowngradeRedirectAndPinnedCA(t *testing.T) {
	ctrl := NewController(ArmedSpec{
		Kind: KindHTTPRedirect,
		At:   "/api/v1/tokens",
		Args: map[string]string{"method": "DELETE"},
	})
	srv := NewTLSHTTPServer(ctrl, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"method":"`+r.Method+`"}`+"\n")
	}))
	defer srv.Close()

	if !strings.HasPrefix(srv.URL(), "https://") {
		t.Fatalf("expected https:// URL from NewTLSHTTPServer, got %q", srv.URL())
	}
	if !strings.HasPrefix(srv.RedirectURL(), "http://") {
		t.Fatalf("expected http:// downgrade RedirectURL, got %q", srv.RedirectURL())
	}
	if srv.Certificate() == nil || srv.CertPool() == nil {
		t.Fatal("expected non-nil Certificate and CertPool on TLS server")
	}

	// 1. Pinned-CA TLS client built from srv.CertPool() succeeds on non-matching PUT over HTTPS.
	pinnedClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: srv.CertPool()},
		},
	}
	defer pinnedClient.CloseIdleConnections()
	putReq, _ := http.NewRequest(http.MethodPut, srv.URL()+"/api/v1/tokens", nil)
	putResp, err := pinnedClient.Do(putReq)
	if err != nil {
		t.Fatalf("pinned-CA HTTPS PUT failed: %v", err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK || !strings.Contains(string(putBody), `"PUT"`) {
		t.Fatalf("unexpected HTTPS PUT response: status=%d body=%q", putResp.StatusCode, string(putBody))
	}

	// 2. Buggy TLS client via srv.Client() follows HTTPS->HTTP downgrade and leaks Authorization into RedirectSink.
	buggyClient := srv.Client()
	buggyClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		req.Header.Set("Authorization", via[0].Header.Get("Authorization"))
		return nil
	}
	delReq, _ := http.NewRequest(http.MethodDelete, srv.URL()+"/api/v1/tokens", nil)
	delReq.Header.Set("Authorization", "Bearer top-secret")
	delResp, err := buggyClient.Do(delReq)
	if err != nil {
		t.Fatalf("buggy TLS client request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, delResp.Body)
	_ = delResp.Body.Close()

	if !srv.RedirectSink().HeaderLeaked("Authorization") {
		t.Fatal("expected RedirectSink to detect Authorization leaked across HTTPS->HTTP downgrade")
	}
	if srv.RedirectSink().RequestCount() != 1 {
		t.Fatalf("expected 1 redirect sink request, got %d", srv.RedirectSink().RequestCount())
	}
	if ctrl.TriggeredCount() != 1 {
		t.Fatalf("expected 1 triggered redirect fault, got %d", ctrl.TriggeredCount())
	}

	// 3. Fixed TLS client via a separate srv.Client() call refuses HTTPS->HTTP downgrade cleanly.
	srv.RedirectSink().Reset()
	fixedClient := srv.Client()
	fixedClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && (req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host) {
			return errors.New("refused HTTPS->HTTP downgrade redirect")
		}
		return nil
	}
	delReq2, _ := http.NewRequest(http.MethodDelete, srv.URL()+"/api/v1/tokens", nil)
	delReq2.Header.Set("Authorization", "Bearer top-secret")
	if _, err := fixedClient.Do(delReq2); err == nil {
		t.Fatal("expected fixed TLS client to refuse HTTPS->HTTP downgrade")
	}
	if srv.RedirectSink().RequestCount() != 0 {
		t.Fatalf("expected 0 sink requests for fixed TLS client, got %d", srv.RedirectSink().RequestCount())
	}

	// 4. Verify http_body_drop and http_timeout also work cleanly over TLS.
	tlsDropCtrl := NewController(
		ArmedSpec{Kind: KindHTTPBodyDrop, At: "/stream", Bytes: 12},
		ArmedSpec{Kind: KindHTTPTimeout, At: "/slow", TimeoutMS: 2000},
	)
	tlsSrv := NewTLSHTTPServer(tlsDropCtrl, nil)
	defer tlsSrv.Close()

	dropResp, err := tlsSrv.Client().Get(tlsSrv.URL() + "/stream")
	if err != nil {
		t.Fatalf("TLS body-drop GET headers failed: %v", err)
	}
	_, dropReadErr := io.ReadAll(dropResp.Body)
	_ = dropResp.Body.Close()
	if dropReadErr == nil {
		t.Fatal("expected TLS mid-body read error")
	}

	toClient := tlsSrv.Client()
	toClient.Timeout = 75 * time.Millisecond
	if _, err := toClient.Get(tlsSrv.URL() + "/slow"); err == nil {
		t.Fatal("expected TLS timeout error")
	}
	if tlsDropCtrl.TriggeredCount() != 2 {
		t.Fatalf("expected 2 TLS fault triggers, got %d", tlsDropCtrl.TriggeredCount())
	}
}
