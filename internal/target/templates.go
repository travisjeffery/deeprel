package target

import "fmt"

// renderGoServiceFaultsTemplate renders a ready-to-adapt, zero-external-dependency Go test template
// wired to github.com/travisjeffery/deeprel/faulttest and the go-test TargetManifest adapter.
func renderGoServiceFaultsTemplate(pkgName string) []byte {
	if pkgName == "" {
		pkgName = "service_test"
	}
	src := fmt.Sprintf(`package %s

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/travisjeffery/deeprel/faulttest"
)

// Adapt these tests to exercise your real HTTP clients, database/sql stores,
// and context-aware handlers under deeprel's go-test adapter:
//
//   deeprel verify --target .deeprel/deeprel-target.json --cassette .deeprel/cassettes/http-redirect.json --json
//   deeprel shrink --target .deeprel/deeprel-target.json --cassette .deeprel/cassettes/http-redirect.json --out .deeprel/shrunk.json --json
//
// Shrinker precondition guard pattern:
// Always ensure assertions only fail when the setup precondition actually holds
// (and keep require_fault_triggered: true in the cassette oracle). When deeprel
// shrink drops the fault step, faulttest.FromEnv() arms no fault so the healthy
// baseline passes and delta shrinking converges to a genuine 1-minimal reproducer.

func TestServiceHTTPFaults(t *testing.T) {
	ctrl := faulttest.FromEnv()
	srv := faulttest.NewHTTPServer(ctrl, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "{\"status\":\"ok\"}\n")
	}))
	defer srv.Close()

	// Replace with your production HTTP client constructor.
	client := &http.Client{
		Timeout: 250 * time.Millisecond,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Refuse cross-host redirects so credentials are never forwarded.
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				return errors.New("cross-host redirect blocked")
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL()+"/upstream", nil)
	if err != nil {
		t.Fatalf("build request: %%v", err)
	}
	req.Header.Set("Authorization", "Bearer test-token")

	resp, err := client.Do(req)
	if err != nil {
		// Verify timeout / blocked cross-host redirect did not leak sensitive headers.
		if srv.RedirectSink().HeaderLeaked("Authorization") {
			t.Fatalf("cross-host redirect leaked Authorization header")
		}
		return
	}
	defer resp.Body.Close()

	if srv.RedirectSink().HeaderLeaked("Authorization") {
		t.Fatalf("cross-host redirect leaked Authorization header to %%s", srv.RedirectURL())
	}
	if _, readErr := io.ReadAll(resp.Body); readErr != nil && ctrl.TriggeredCount() == 0 {
		t.Fatalf("unexpected body read error without injected fault: %%v", readErr)
	}
}

func TestServiceSQLAndLockFaults(t *testing.T) {
	ctrl := faulttest.FromEnv()

	// For real drivers, wrap your existing driver.Connector via:
	//   inj := faulttest.NewSQLInjector(ctrl)
	//   db := inj.OpenDB(existingConnector)
	db, mem := faulttest.OpenMemoryDB(ctrl)
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		if errors.Is(err, faulttest.ErrLockTimeout) || errors.Is(err, faulttest.ErrStaleTransaction) {
			return
		}
		t.Fatalf("unexpected BeginTx error: %%v", err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE leases SET owner = 'node1'"); err != nil {
		_ = tx.Rollback()
		return
	}
	if err := tx.Commit(); err != nil && !errors.Is(err, faulttest.ErrStaleTransaction) && !errors.Is(err, faulttest.ErrLockTimeout) {
		t.Fatalf("unexpected Commit error: %%v", err)
	}
	if leaked := mem.LeakedLocks(); len(leaked) > 0 {
		t.Fatalf("leaked session locks in sql.DB pool: %%v", leaked)
	}
}

func TestServiceContextFaults(t *testing.T) {
	ctrl := faulttest.FromEnv()
	ctx, cancel := faulttest.ContextFromController(context.Background(), ctrl, "request")
	defer cancel()

	// Replace with your context-aware service operation and verify it honors
	// cancellation/deadlines without bypassing locks or leaking cleanup work.
	if err := ctx.Err(); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected context error: %%v", err)
	}
}
`, pkgName)
	return []byte(src)
}
