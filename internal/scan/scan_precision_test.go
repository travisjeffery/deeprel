package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/travisjeffery/deeprel/internal/scan"
	"github.com/travisjeffery/deeprel/internal/schema"
)

func scanTempFiles(t *testing.T, files map[string]string) *schema.ScanReport {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	rep, err := scan.Run(context.Background(), scan.Options{TargetDir: dir})
	if err != nil {
		t.Fatalf("scan.Run: %v", err)
	}
	return rep
}

func findCandidate(rep *schema.ScanReport, class schema.FailureClass, sym string) (schema.Candidate, bool) {
	for _, c := range rep.Candidates {
		if c.Class != class {
			continue
		}
		for _, loc := range c.Locations {
			if loc.Symbol == sym {
				return c, true
			}
		}
	}
	return schema.Candidate{}, false
}

func hasEvidenceContaining(c schema.Candidate, substr string) bool {
	sub := strings.ToLower(substr)
	for _, ev := range c.Evidence {
		if strings.Contains(strings.ToLower(ev), sub) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(c.Summary), sub) || strings.Contains(strings.ToLower(c.Title), sub)
}

func TestGoRuleHTTPClientCheckRedirect(t *testing.T) {
	rep := scanTempFiles(t, map[string]string{
		"clients.go": `package sample

import (
	"context"
	"net/http"
	"time"
)

var pkgVarMissing = &http.Client{Timeout: 5 * time.Second}

var pkgVarSafe = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func plainMissingPointer() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

func plainMissingValue() http.Client {
	return http.Client{Timeout: 10 * time.Second}
}

func explicitNilCheckRedirect() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: nil,
	}
}

func authHeaderMissing(ctx context.Context, url, token string) error {
	c := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func basicAuthMissing(ctx context.Context, url, user, pass string) error {
	c := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(user, pass)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func identityHeaderMissing(ctx context.Context, url, email string) error {
	c := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Requester-Email", email)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func nonGetPatchMissing(ctx context.Context, url string) error {
	c := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func cleanLiteralCheckRedirect() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func cleanAssignedCheckRedirect() *http.Client {
	c := &http.Client{Timeout: 10 * time.Second}
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return c
}
`,
		"aliased_http.go": `package sample

import (
	nethttp "net/http"
	"time"
)

func aliasedMissingCheckRedirect() *nethttp.Client {
	return &nethttp.Client{Timeout: 10 * time.Second}
}

func aliasedSafeCheckRedirect() *nethttp.Client {
	return &nethttp.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*nethttp.Request, []*nethttp.Request) error {
			return nethttp.ErrUseLastResponse
		},
	}
}
`,
		"api_client.go": `package sample

import (
	"net/http"
	"time"
)

type APIClient struct {
	hc    *http.Client
	token string
}

func NewAPIClient(token string) *APIClient {
	return &APIClient{
		hc:    &http.Client{Timeout: 10 * time.Second},
		token: token,
	}
}
`,
		"api_ops.go": `package sample

import (
	"context"
	"net/http"
)

func (a *APIClient) DeleteItem(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`,
	})

	plain, ok := findCandidate(rep, schema.ClassPartialWriteIOTimeout, "plainMissingPointer")
	if !ok || !hasEvidenceContaining(plain, "CheckRedirect") {
		t.Fatalf("expected CheckRedirect finding on plainMissingPointer, got %+v", rep.Candidates)
	}
	if plain.Severity != "medium" {
		t.Errorf("expected medium severity for plain client without auth/non-GET, got %q", plain.Severity)
	}

	for _, sym := range []string{"plainMissingValue", "explicitNilCheckRedirect", "pkgVarMissing", "aliasedMissingCheckRedirect"} {
		c, ok := findCandidate(rep, schema.ClassPartialWriteIOTimeout, sym)
		if !ok || !hasEvidenceContaining(c, "CheckRedirect") {
			t.Errorf("expected CheckRedirect finding on %s, got %+v", sym, rep.Candidates)
		}
	}

	for _, sym := range []string{"authHeaderMissing", "basicAuthMissing", "identityHeaderMissing", "nonGetPatchMissing", "NewAPIClient"} {
		c, ok := findCandidate(rep, schema.ClassPartialWriteIOTimeout, sym)
		if !ok || !hasEvidenceContaining(c, "CheckRedirect") {
			t.Errorf("expected CheckRedirect finding on %s, got %+v", sym, rep.Candidates)
			continue
		}
		if c.Severity != "high" {
			t.Errorf("expected elevated high severity on %s, got %q (%+v)", sym, c.Severity, c)
		}
		if c.Confidence <= plain.Confidence {
			t.Errorf("expected higher confidence on %s (%v) than plain client (%v)", sym, c.Confidence, plain.Confidence)
		}
	}

	for _, cleanSym := range []string{"cleanLiteralCheckRedirect", "cleanAssignedCheckRedirect", "pkgVarSafe", "aliasedSafeCheckRedirect"} {
		if c, ok := findCandidate(rep, schema.ClassPartialWriteIOTimeout, cleanSym); ok {
			t.Errorf("unexpected false positive on %s: %+v", cleanSym, c)
		}
	}
}

func TestGoRuleHTTPClientZeroOrOmittedTimeout(t *testing.T) {
	t.Run("positive_same_file_and_cross_file_unbounded_callers", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"client.go": `package netpkg

import (
	"context"
	"net/http"
)

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func inlineZeroTimeoutDo(ctx context.Context, url string) error {
	c := &http.Client{
		Timeout:       0,
		CheckRedirect: noRedirect,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func inlineOmittedTimeoutGet(url string) error {
	c := &http.Client{CheckRedirect: noRedirect}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func mutatedZeroTimeoutHead(url string) error {
	c := &http.Client{CheckRedirect: noRedirect}
	c.Timeout = 0
	resp, err := c.Head(url)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

type DirectoryClient struct {
	hc *http.Client
}

func NewDirectoryClient() *DirectoryClient {
	return &DirectoryClient{
		hc: &http.Client{
			Timeout:       0,
			CheckRedirect: noRedirect,
		},
	}
}
`,
			"syncer.go": `package netpkg

import (
	"context"
	"net/http"
)

func (d *DirectoryClient) ListEntries(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := d.hc.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`,
		})

		for _, sym := range []string{"inlineZeroTimeoutDo", "inlineOmittedTimeoutGet", "mutatedZeroTimeoutHead", "NewDirectoryClient"} {
			c, ok := findCandidate(rep, schema.ClassPartialWriteIOTimeout, sym)
			if !ok || !hasEvidenceContaining(c, "Timeout") {
				t.Errorf("expected Timeout finding on %s, got %+v", sym, rep.Candidates)
			}
		}
	})

	t.Run("negative_nonzero_timeout_and_bounded_caller_contexts", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"client.go": `package safepkg

import (
	"context"
	"net/http"
	"sync"
	"time"
)

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func nonZeroLiteral(ctx context.Context, url string) error {
	c := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: noRedirect,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func nonZeroAssignedAfter(ctx context.Context, url string) error {
	c := &http.Client{CheckRedirect: noRedirect}
	c.Timeout = 15 * time.Second
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func zeroTimeoutWithCallerWithTimeout(ctx context.Context, url string) error {
	c := &http.Client{
		Timeout:       0,
		CheckRedirect: noRedirect,
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

type BoundedService struct {
	hc   *http.Client
	once sync.Once
}

func NewBoundedService() *BoundedService {
	return &BoundedService{
		hc: &http.Client{
			Timeout:       0,
			CheckRedirect: noRedirect,
		},
	}
}
`,
			"caller.go": `package safepkg

import (
	"context"
	"net/http"
	"time"
)

func (b *BoundedService) Fetch(ctx context.Context, url string) error {
	b.once.Do(func() {})
	dctx, cancel := context.WithDeadline(ctx, time.Now().Add(5*time.Second))
	defer cancel()
	req, err := http.NewRequestWithContext(dctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	_ = req.Header.Get("Accept")
	resp, err := b.hc.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`,
		})

		if len(rep.Candidates) != 0 {
			t.Fatalf("expected 0 false positives on bounded/non-zero timeout HTTP clients, got %+v", rep.Candidates)
		}
	})
}

func TestGoRuleRawCallerCtxInCleanupAndPostSideEffect(t *testing.T) {
	rep := scanTempFiles(t, map[string]string{
		"cleanup.go": `package sample

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

type Store interface {
	Rollback(ctx context.Context, id string) error
	Cleanup(ctx context.Context, id string) error
	Compensate(ctx context.Context, id string) error
	UpdateStatus(ctx context.Context, id, status string) error
	RecordAudit(ctx context.Context, id string) error
	SaveRecord(ctx context.Context, id string) error
}

type Locker interface {
	Unlock(ctx context.Context, key string) error
}

type ExternalAPI interface {
	RemoveMember(ctx context.Context, id string) error
	CreateResource(ctx context.Context, id string) error
}

func badDeferRollback(ctx context.Context, store Store, id string) error {
	defer store.Rollback(ctx, id)
	return nil
}

func badDeferExec(ctx context.Context, db *sql.DB, id string) error {
	defer func() {
		_, _ = db.ExecContext(ctx, "DELETE FROM pending WHERE id = $1", id)
	}()
	return nil
}

func badErrBranchCleanup(ctx context.Context, api ExternalAPI, store Store, id string) error {
	if err := api.CreateResource(ctx, id); err != nil {
		_ = store.Cleanup(ctx, id)
		return err
	}
	return nil
}

func badErrBranchChildTimeoutStillCancels(ctx context.Context, api ExternalAPI, store Store, id string) error {
	if err := api.CreateResource(ctx, id); err != nil {
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_ = store.Compensate(tctx, id)
		return err
	}
	return nil
}

func badDeferUnlock(ctx context.Context, locker Locker, key string) error {
	defer locker.Unlock(ctx, key)
	return nil
}

func badPostSideEffectDBWrite(ctx context.Context, api ExternalAPI, store Store, id string) error {
	if err := api.RemoveMember(ctx, id); err != nil {
		return err
	}
	return store.UpdateStatus(ctx, id, "revoked")
}

func badHandlerPostSideEffectAudit(w http.ResponseWriter, r *http.Request, api ExternalAPI, store Store, id string) {
	if err := api.RemoveMember(r.Context(), id); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	_ = store.RecordAudit(r.Context(), id)
}

func cleanWithoutCancelDefer(ctx context.Context, store Store, id string) error {
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = store.Rollback(dctx, id)
	}()
	return nil
}

func cleanBackgroundTimeoutErrBranch(ctx context.Context, api ExternalAPI, db *sql.DB, id string) error {
	if err := api.CreateResource(ctx, id); err != nil {
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = db.ExecContext(dctx, "DELETE FROM pending WHERE id = $1", id)
		return err
	}
	return nil
}

func cleanPostSideEffectWithoutCancel(ctx context.Context, api ExternalAPI, store Store, id string) error {
	if err := api.RemoveMember(ctx, id); err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return store.UpdateStatus(dctx, id, "revoked")
}

func cleanShadowedWithoutCancel(ctx context.Context, api ExternalAPI, store Store, id string) error {
	if err := api.CreateResource(ctx, id); err != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = store.Cleanup(ctx, id)
		return err
	}
	return nil
}

func cleanTODOTimeout(ctx context.Context, store Store, id string) error {
	defer func() {
		dctx, cancel := context.WithTimeout(context.TODO(), 3*time.Second)
		defer cancel()
		_ = store.SaveRecord(dctx, id)
	}()
	return nil
}

func cleanNormalDBOnlyAndLogging(ctx context.Context, db *sql.DB, id string) error {
	if _, err := db.ExecContext(ctx, "INSERT INTO items (id) VALUES ($1)", id); err != nil {
		slog.ErrorContext(ctx, "insert failed", "err", err)
		return err
	}
	return nil
}

type ReadAPI interface {
	GetUser(ctx context.Context, id string) (string, error)
}

func cleanReadOnlyThenDBWrite(ctx context.Context, api ReadAPI, db *sql.DB, id string) error {
	name, err := api.GetUser(ctx, id)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, "INSERT INTO user_cache (id, name) VALUES ($1, $2)", id, name)
	return err
}

func cleanWaitGroupAddThenDBWrite(ctx context.Context, wg *sync.WaitGroup, db *sql.DB, id string) error {
	wg.Add(1)
	defer wg.Done()
	_, err := db.ExecContext(ctx, "INSERT INTO jobs (id) VALUES ($1)", id)
	return err
}
`,
	})

	for _, sym := range []string{
		"badDeferRollback",
		"badDeferExec",
		"badErrBranchCleanup",
		"badErrBranchChildTimeoutStillCancels",
		"badDeferUnlock",
		"badPostSideEffectDBWrite",
		"badHandlerPostSideEffectAudit",
	} {
		c, ok := findCandidate(rep, schema.ClassCrashAfterSideEffect, sym)
		if !ok || !hasEvidenceContaining(c, "raw caller ctx") {
			t.Errorf("expected raw-caller-ctx finding on %s, got %+v", sym, rep.Candidates)
		}
	}

	for _, cleanSym := range []string{
		"cleanWithoutCancelDefer",
		"cleanBackgroundTimeoutErrBranch",
		"cleanPostSideEffectWithoutCancel",
		"cleanShadowedWithoutCancel",
		"cleanTODOTimeout",
		"cleanNormalDBOnlyAndLogging",
		"cleanReadOnlyThenDBWrite",
		"cleanWaitGroupAddThenDBWrite",
	} {
		if c, ok := findCandidate(rep, schema.ClassCrashAfterSideEffect, cleanSym); ok && hasEvidenceContaining(c, "raw caller ctx") {
			t.Errorf("unexpected false positive on %s: %+v", cleanSym, c)
		}
	}
}

func TestGoRulePGAdvisoryUnlock(t *testing.T) {
	rep := scanTempFiles(t, map[string]string{
		"locks.go": `package locks

import (
	"context"
	"database/sql"
	"database/sql/driver"
)

const unlockQuery = "SELECT pg_advisory_unlock($1)"

func badBlankAssign(ctx context.Context, conn *sql.Conn, key int64) error {
	_, _ = conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", key)
	return conn.Close()
}

func badUnassignedExpr(ctx context.Context, conn *sql.Conn, key int64) error {
	conn.ExecContext(ctx, unlockQuery, key)
	return conn.Close()
}

func badSecondBlankErr(ctx context.Context, conn *sql.Conn, key int64) error {
	res, _ := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", key)
	_ = res
	return conn.Close()
}

func badIgnoredScanErr(ctx context.Context, conn *sql.Conn, key int64) error {
	var ok bool
	_ = conn.QueryRowContext(ctx, "SELECT pg_advisory_unlock($1)", key).Scan(&ok)
	return conn.Close()
}

func badPinnedConnNoErrBadConn(ctx context.Context, db *sql.DB, key int64) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", key); err != nil {
		_ = conn.Close()
		return err
	}
	_, unlockErr := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", key)
	if unlockErr != nil {
		_ = conn.Close()
		return unlockErr
	}
	return conn.Close()
}

func badReturnedClosureUnpoisoned(ctx context.Context, db *sql.DB, key int64) (func() error, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", key); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return func() error {
		_, err := conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", key)
		_ = conn.Close()
		return err
	}, nil
}

func cleanPinnedConnWithErrBadConn(ctx context.Context, db *sql.DB, key int64) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", key); err != nil {
		_ = conn.Close()
		return err
	}
	_, unlockErr := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", key)
	if unlockErr != nil {
		_ = conn.Raw(func(_ any) error { return driver.ErrBadConn })
		_ = conn.Close()
		return unlockErr
	}
	return conn.Close()
}

func poisonConn(conn *sql.Conn) {
	_ = conn.Raw(func(_ any) error { return driver.ErrBadConn })
}

func cleanPinnedConnViaHelper(ctx context.Context, conn *sql.Conn, key int64) error {
	var ok bool
	err := conn.QueryRowContext(ctx, "SELECT pg_advisory_unlock($1)", key).Scan(&ok)
	if err != nil || !ok {
		poisonConn(conn)
		_ = conn.Close()
		return err
	}
	return conn.Close()
}
`,
	})

	for _, sym := range []string{
		"badBlankAssign",
		"badUnassignedExpr",
		"badSecondBlankErr",
		"badIgnoredScanErr",
		"badPinnedConnNoErrBadConn",
		"badReturnedClosureUnpoisoned",
	} {
		c, ok := findCandidate(rep, schema.ClassLeaseFenceRegression, sym)
		if !ok || !hasEvidenceContaining(c, "pg_advisory_unlock") {
			t.Errorf("expected pg_advisory_unlock finding on %s, got %+v", sym, rep.Candidates)
		}
	}

	for _, cleanSym := range []string{"cleanPinnedConnWithErrBadConn", "cleanPinnedConnViaHelper", "poisonConn"} {
		if c, ok := findCandidate(rep, schema.ClassLeaseFenceRegression, cleanSym); ok {
			t.Errorf("unexpected false positive on %s: %+v", cleanSym, c)
		}
	}
}

func TestGoRuleListDeleteWithoutEmptyGuard(t *testing.T) {
	rep := scanTempFiles(t, map[string]string{
		"sync.go": `package syncer

import (
	"context"
	"errors"
	"net"
)

type User struct {
	ID    string
	Email string
}

type ListResponse struct {
	Items []User
}

type Directory interface {
	ListUsers(ctx context.Context) ([]User, error)
	ListMembers(ctx context.Context, group string) ([]User, error)
	ListGrants(ctx context.Context) (*ListResponse, error)
	DeleteUser(ctx context.Context, id string) error
	RemoveMember(ctx context.Context, group, email string) error
	RevokeGrant(ctx context.Context, id string) error
	PurgeEntry(ctx context.Context, id string) error
}

func badDirectListDelete(ctx context.Context, dir Directory) error {
	users, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	for _, u := range users {
		if err := dir.DeleteUser(ctx, u.ID); err != nil {
			return err
		}
	}
	return nil
}

func badListRespRevoke(ctx context.Context, dir Directory) error {
	resp, err := dir.ListGrants(ctx)
	if err != nil {
		return err
	}
	for _, g := range resp.Items {
		if err := dir.RevokeGrant(ctx, g.ID); err != nil {
			return err
		}
	}
	return nil
}

func badDiffWithoutDesiredGuard(ctx context.Context, dir Directory, group string) error {
	activeUsers, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	desired := make(map[string]bool, len(activeUsers))
	for _, u := range activeUsers {
		desired[u.Email] = true
	}
	members, err := dir.ListMembers(ctx, group)
	if err != nil {
		return err
	}
	for _, m := range members {
		if !desired[m.Email] {
			if err := dir.RemoveMember(ctx, group, m.Email); err != nil {
				return err
			}
		}
	}
	return nil
}

func badDiffOnlyGuardsMembersNotDesired(ctx context.Context, dir Directory, group string) error {
	users, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	desired := map[string]bool{}
	for _, u := range users {
		desired[u.Email] = true
	}
	members, err := dir.ListMembers(ctx, group)
	if err != nil {
		return err
	}
	if len(members) == 0 {
		return nil
	}
	for _, m := range members {
		if !desired[m.Email] {
			if err := dir.RemoveMember(ctx, group, m.Email); err != nil {
				return err
			}
		}
	}
	return nil
}

func badNonTerminatingEmptyCheck(ctx context.Context, dir Directory) error {
	users, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		_ = "logged without returning"
	}
	for _, u := range users {
		if err := dir.DeleteUser(ctx, u.ID); err != nil {
			return err
		}
	}
	return nil
}

func badUpperBoundNotEmptyGuard(ctx context.Context, dir Directory) error {
	users, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) > 1000 {
		return errors.New("too many")
	}
	for _, u := range users {
		if err := dir.DeleteUser(ctx, u.ID); err != nil {
			return err
		}
	}
	return nil
}

func cleanDirectListGuardedEqZero(ctx context.Context, dir Directory) error {
	activeUsers, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(activeUsers) == 0 {
		return nil
	}
	for _, u := range activeUsers {
		if err := dir.PurgeEntry(ctx, u.ID); err != nil {
			return err
		}
	}
	return nil
}

func cleanDirectListGuardedMinCount(ctx context.Context, dir Directory, minUsers int) error {
	users, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) < minUsers {
		return errors.New("too few users")
	}
	for _, u := range users {
		if err := dir.DeleteUser(ctx, u.ID); err != nil {
			return err
		}
	}
	return nil
}

func cleanDirectListWrappedGtZero(ctx context.Context, dir Directory) error {
	users, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) > 0 {
		for _, u := range users {
			if err := dir.DeleteUser(ctx, u.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func cleanDiffWithDesiredGuard(ctx context.Context, dir Directory, group string) error {
	activeUsers, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(activeUsers) == 0 {
		return errors.New("empty directory")
	}
	desired := make(map[string]bool, len(activeUsers))
	for _, u := range activeUsers {
		desired[u.Email] = true
	}
	members, err := dir.ListMembers(ctx, group)
	if err != nil {
		return err
	}
	for _, m := range members {
		if !desired[m.Email] {
			if err := dir.RemoveMember(ctx, group, m.Email); err != nil {
				return err
			}
		}
	}
	return nil
}

func cleanBuiltinMapDelete(ctx context.Context, dir Directory, cache map[string]User) error {
	users, err := dir.ListUsers(ctx)
	if err != nil {
		return err
	}
	for _, u := range users {
		delete(cache, u.ID)
	}
	return nil
}

func cleanNonListParamDelete(ctx context.Context, dir Directory, ids []string) error {
	for _, id := range ids {
		if err := dir.DeleteUser(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func cleanListRespGuarded(ctx context.Context, dir Directory) error {
	resp, err := dir.ListGrants(ctx)
	if err != nil {
		return err
	}
	if len(resp.Items) == 0 {
		return nil
	}
	for _, g := range resp.Items {
		if err := dir.RevokeGrant(ctx, g.ID); err != nil {
			return err
		}
	}
	return nil
}

func cleanListenNotList(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}
`,
	})

	for _, sym := range []string{
		"badDirectListDelete",
		"badListRespRevoke",
		"badDiffWithoutDesiredGuard",
		"badDiffOnlyGuardsMembersNotDesired",
		"badNonTerminatingEmptyCheck",
		"badUpperBoundNotEmptyGuard",
	} {
		c, ok := findCandidate(rep, schema.ClassStaleRestoreReopen, sym)
		if !ok || !hasEvidenceContaining(c, "empty-list guard") {
			t.Errorf("expected empty-list guard finding on %s, got %+v", sym, rep.Candidates)
		}
	}

	for _, cleanSym := range []string{
		"cleanDirectListGuardedEqZero",
		"cleanDirectListGuardedMinCount",
		"cleanDirectListWrappedGtZero",
		"cleanDiffWithDesiredGuard",
		"cleanBuiltinMapDelete",
		"cleanNonListParamDelete",
		"cleanListRespGuarded",
		"cleanListenNotList",
	} {
		if c, ok := findCandidate(rep, schema.ClassStaleRestoreReopen, cleanSym); ok {
			t.Errorf("unexpected false positive on %s: %+v", cleanSym, c)
		}
	}
}

func TestGoRuleSchemaMigrationsInsert(t *testing.T) {
	rep := scanTempFiles(t, map[string]string{
		"migrations.go": `package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
)

const insertMigSQL = "INSERT INTO schema_migrations (version) VALUES ($1)"

func unrelatedAdvisoryLock(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", 99); err != nil {
		_ = conn.Close()
		return err
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", 99); err != nil {
		_ = conn.Raw(func(_ any) error { return driver.ErrBadConn })
		_ = conn.Close()
		return err
	}
	return conn.Close()
}

func badOutsideTxNoLockNoConflict(ctx context.Context, db *sql.DB, v int) error {
	_, err := db.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", v)
	return err
}

func badOutsideTxEvenWithOnConflict(ctx context.Context, db *sql.DB, v int) error {
	_, err := db.ExecContext(ctx, "INSERT INTO public.schema_migrations (version) VALUES ($1) ON CONFLICT DO NOTHING", v)
	return err
}

func badInsideTxNoConflictNoLock(ctx context.Context, db *sql.DB, v int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, insertMigSQL, v); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func cleanTxWithOnConflict(ctx context.Context, db *sql.DB, v int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING", v); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func cleanTxWithXactLock(ctx context.Context, db *sql.DB, v int) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", 42); err != nil {
		_ = tx.Rollback()
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", v); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func cleanTxHelperCalledUnderAdvisoryLock(ctx context.Context, tx *sql.Tx, v int) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", v)
	return err
}

func cleanMigrateCaller(ctx context.Context, db *sql.DB, v int) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", 7); err != nil {
		_ = conn.Close()
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		_ = conn.Close()
		return err
	}
	if err := cleanTxHelperCalledUnderAdvisoryLock(ctx, tx, v); err != nil {
		_ = tx.Rollback()
		_ = conn.Close()
		return err
	}
	if err := tx.Commit(); err != nil {
		_ = conn.Close()
		return err
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", 7); err != nil {
		_ = conn.Raw(func(_ any) error { return driver.ErrBadConn })
		_ = conn.Close()
		return err
	}
	return conn.Close()
}

func cleanSelectOnly(ctx context.Context, db *sql.DB) (*sql.Rows, error) {
	return db.QueryContext(ctx, "SELECT version FROM schema_migrations ORDER BY version")
}
`,
	})

	for _, sym := range []string{
		"badOutsideTxNoLockNoConflict",
		"badOutsideTxEvenWithOnConflict",
		"badInsideTxNoConflictNoLock",
	} {
		c, ok := findCandidate(rep, schema.ClassStateMachineRace, sym)
		if !ok || !hasEvidenceContaining(c, "schema_migrations") {
			t.Errorf("expected schema_migrations finding on %s, got %+v", sym, rep.Candidates)
		}
	}

	for _, cleanSym := range []string{
		"cleanTxWithOnConflict",
		"cleanTxWithXactLock",
		"cleanTxHelperCalledUnderAdvisoryLock",
		"cleanMigrateCaller",
		"cleanSelectOnly",
		"unrelatedAdvisoryLock",
	} {
		if c, ok := findCandidate(rep, schema.ClassStateMachineRace, cleanSym); ok {
			t.Errorf("unexpected false positive on %s: %+v", cleanSym, c)
		}
	}
}

func TestRustScanPrecisionFiltersAndRecall(t *testing.T) {
	rep := scanTempFiles(t, map[string]string{
		"Cargo.toml": `[package]
name = "sample-crate"
version = "0.1.0"
edition = "2021"
`,
		"src/safe_patterns.rs": `use std::sync::Mutex;

const HEADER_LEN: usize = 8;

pub fn parse_fixed_slices(buf: &[u8], pos: usize, end: usize, mu: &Mutex<u32>) -> Result<u64, &'static str> {
    if buf.len() < 32 || pos + 12 > buf.len() || end < 4 || end > buf.len() {
        return Err("short");
    }
    let a = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let b = i64::from_be_bytes(buf[pos..pos + 8].try_into().expect("8 bytes"));
    let c: [u8; 16] = buf[..16].try_into().unwrap();
    let d: [u8; 16] = buf[..=15].try_into().unwrap();
    let e: [u8; 8] = (&buf[pos + 4..pos + 12]).try_into().unwrap();
    let f: [u8; 4] = buf[end - 4..end].try_into().unwrap();
    let g: [u8; 8] = buf[0..HEADER_LEN].try_into().unwrap();
    let h: [u8; 8] = buf[0..8]
        .try_into()
        .unwrap();
    let _guard = mu.lock().unwrap();
    Ok((a as u64) ^ (b as u64) ^ (c[0] as u64) ^ (d[0] as u64) ^ (e[0] as u64) ^ (f[0] as u64) ^ (g[0] as u64) ^ (h[0] as u64))
}

pub fn decode_hmac_helpers(key: &[u8]) {
    let _m1 = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    let _m2 = HmacSha256::new_from_slice(key).expect("any key size");
    let _m3 = new_from_slice(key).expect("any key");
    let _m4 = new_from_slice(key).unwrap();
    let _m5 = Hmac::<Sha512>::new_from_slice(key)
        .expect("HMAC accepts any key length");
}

pub fn compute_hmac_non_recovery(key: &[u8]) {
    let _m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size");
}
`,
		"src/fallible_patterns.rs": `use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

pub fn parse_dynamic_range(buf: &[u8], n: usize) -> u32 {
    u32::from_be_bytes(buf[0..n].try_into().unwrap())
}

pub fn parse_dynamic_offset_len(buf: &[u8], pos: usize, len: usize) -> u64 {
    u64::from_be_bytes(buf[pos..pos + len].try_into().unwrap())
}

pub fn parse_open_ended_slice(buf: &[u8]) -> [u8; 4] {
    buf[4..].try_into().unwrap()
}

pub fn decode_unindexed_slice(raw: &[u8]) -> [u8; 4] {
    raw.try_into().unwrap()
}

pub fn parse_json_payload(raw: &[u8]) -> String {
    serde_json::from_slice(raw).expect("valid json")
}

pub fn load_mixed_safe_then_unsafe(path: &Path, hdr: &[u8]) -> u32 {
    let prefix = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    let mut f = File::open(path).unwrap();
    let mut out = [0u8; 4];
    let _ = f.read(&mut out);
    prefix ^ u32::from_be_bytes(out)
}

pub fn load_same_line_unsafe_and_safe(path: &Path) -> u32 {
    u32::from_be_bytes(fs::read(path).unwrap()[0..4].try_into().unwrap())
}

pub fn init_fixed_key_cipher(key: &[u8]) {
    let _cipher = Aes256Gcm::new_from_slice(key).unwrap();
}
`,
	})

	for _, c := range rep.Candidates {
		for _, loc := range c.Locations {
			if strings.HasSuffix(loc.File, "safe_patterns.rs") {
				t.Errorf("unexpected false positive in safe_patterns.rs: %+v", c)
			}
		}
	}

	wantFallible := []string{
		"parse_dynamic_range",
		"parse_dynamic_offset_len",
		"parse_open_ended_slice",
		"decode_unindexed_slice",
		"parse_json_payload",
		"load_mixed_safe_then_unsafe",
		"load_same_line_unsafe_and_safe",
		"init_fixed_key_cipher",
	}
	for _, sym := range wantFallible {
		if _, ok := findCandidate(rep, schema.ClassPartialWriteIOTimeout, sym); !ok {
			t.Errorf("expected fallible Rust unwrap finding on %s, got %+v", sym, rep.Candidates)
		}
	}
}

func TestScanPrecisionReviewRegressions(t *testing.T) {
	// 1. Logging mentioning pg_advisory_unlock in a properly poisoned unlock handler must not false-positive.
	t.Run("pg_advisory_unlock_logging_not_sql_call", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"locks.go": `package locks

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"log"
	"log/slog"
)

func unlockLoggedAndPoisoned(ctx context.Context, db *sql.DB, key int64) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", key); err != nil {
		_ = conn.Close()
		return err
	}
	_, unlockErr := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", key)
	if unlockErr != nil {
		slog.Error("pg_advisory_unlock failed", "err", unlockErr)
		log.Printf("pg_advisory_unlock error: %v", unlockErr)
		_ = conn.Raw(func(_ any) error { return driver.ErrBadConn })
		_ = conn.Close()
		return unlockErr
	}
	return conn.Close()
}
`,
		})
		if len(rep.Candidates) != 0 {
			t.Fatalf("expected 0 false positives on poisoned unlock with logging, got %+v", rep.Candidates)
		}
	})

	// 2. Transactional schema_migrations INSERT built via fmt.Sprintf (inline or local var) or logged must not false-positive,
	// while non-transactional fmt.Sprintf inserts still fire.
	t.Run("schema_migrations_fmt_sprintf_and_logging", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"migrations.go": `package mig

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
)

func cleanInlineSprintfTx(ctx context.Context, db *sql.DB, v int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	slog.Info("running INSERT INTO schema_migrations", "version", v)
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("INSERT INTO schema_migrations (version) VALUES (%d) ON CONFLICT DO NOTHING", v)); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func cleanLocalVarSprintfTx(ctx context.Context, db *sql.DB, v int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	q := fmt.Sprintf("INSERT INTO schema_migrations (version) VALUES (%d) ON CONFLICT DO NOTHING", v)
	if _, err := tx.ExecContext(ctx, q); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func badLocalVarSprintfOutsideTx(ctx context.Context, db *sql.DB, v int) error {
	q := fmt.Sprintf("INSERT INTO schema_migrations (version) VALUES (%d)", v)
	_, err := db.ExecContext(ctx, q)
	return err
}
`,
		})
		for _, cleanSym := range []string{"cleanInlineSprintfTx", "cleanLocalVarSprintfTx"} {
			if c, ok := findCandidate(rep, schema.ClassStateMachineRace, cleanSym); ok {
				t.Errorf("unexpected false positive on %s: %+v", cleanSym, c)
			}
		}
		if c, ok := findCandidate(rep, schema.ClassStateMachineRace, "badLocalVarSprintfOutsideTx"); !ok || !hasEvidenceContaining(c, "schema_migrations") {
			t.Errorf("expected schema_migrations finding on badLocalVarSprintfOutsideTx, got %+v", rep.Candidates)
		}
	})

	// 3. Non-HTTP cacheClient.Get(key) in files not importing net/http (or importing net/http for status codes)
	// must not trigger Rule 2 on a bounded Timeout: 0 http.Client; cross-file unbounded http.Client.Get still fires.
	t.Run("non_http_cache_client_not_misclassified_as_http_get", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"client.go": `package mixed

import (
	"context"
	"net/http"
	"time"
)

type CacheClient interface {
	Get(key string) (string, bool)
}

type BoundedSvc struct {
	hc          *http.Client
	cacheClient CacheClient
}

func NewBoundedSvc(cache CacheClient) *BoundedSvc {
	return &BoundedSvc{
		hc: &http.Client{
			Timeout: 0,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		cacheClient: cache,
	}
}

func (s *BoundedSvc) Fetch(ctx context.Context, url string) error {
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`,
			"cache_no_http_import.go": `package mixed

import "strings"

func (s *BoundedSvc) LookupCached(key string) (string, bool) {
	return s.cacheClient.Get(strings.TrimSpace(key))
}
`,
			"cache_with_http_import.go": `package mixed

import "net/http"

func (s *BoundedSvc) StatusCached(key string) int {
	if _, ok := s.cacheClient.Get(key); ok {
		return http.StatusOK
	}
	return http.StatusNotFound
}
`,
		})
		if len(rep.Candidates) != 0 {
			t.Fatalf("expected 0 false positives on bounded http.Client with sibling cacheClient.Get, got %+v", rep.Candidates)
		}

		// Positive control: cross-file call on actual *http.Client field without importing net/http still flags.
		repBad := scanTempFiles(t, map[string]string{
			"client.go": `package mixedbad

import "net/http"

type UnboundedSvc struct {
	hc *http.Client
}

func NewUnboundedSvc() *UnboundedSvc {
	return &UnboundedSvc{
		hc: &http.Client{
			Timeout: 0,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}
`,
			"caller_no_http_import.go": `package mixedbad

import "strings"

func (s *UnboundedSvc) FetchNoImport(url string) error {
	resp, err := s.hc.Get(strings.TrimSpace(url))
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`,
		})
		if c, ok := findCandidate(repBad, schema.ClassPartialWriteIOTimeout, "NewUnboundedSvc"); !ok || !hasEvidenceContaining(c, "Timeout") {
			t.Fatalf("expected Timeout finding on NewUnboundedSvc for cross-file hc.Get, got %+v", repBad.Candidates)
		}
	})

	// 4. Cache-miss !ok queries, sql.ErrNoRows upserts, and read-only HTTP GET -> DB cache writes must not trigger Rule 3,
	// while mutating HTTP POST -> DB writes with raw ctx still fire.
	t.Run("rule3_cache_miss_errnorows_and_readonly_http_get", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"cache_and_http.go": `package cachehttp

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"
)

func cleanCacheMissQuery(ctx context.Context, cache map[string]string, db *sql.DB, id string) (string, error) {
	if v, ok := cache[id]; !ok {
		var val string
		if err := db.QueryRowContext(ctx, "SELECT val FROM items WHERE id = $1", id).Scan(&val); err != nil {
			return "", err
		}
		return val, nil
	} else {
		return v, nil
	}
}

func cleanErrNoRowsUpsert(ctx context.Context, db *sql.DB, id string) error {
	var existing string
	err := db.QueryRowContext(ctx, "SELECT id FROM items WHERE id = $1", id).Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = db.ExecContext(ctx, "INSERT INTO items (id) VALUES ($1)", id)
		return err
	}
	return err
}

func cleanNestedErrNoRowsUpsert(ctx context.Context, db *sql.DB, id string) error {
	var existing string
	if err := db.QueryRowContext(ctx, "SELECT id FROM items WHERE id = $1", id).Scan(&existing); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			_, insErr := db.ExecContext(ctx, "INSERT INTO items (id) VALUES ($1)", id)
			return insErr
		}
		return err
	}
	return nil
}

func cleanReadOnlyHTTPGetThenDBCache(ctx context.Context, db *sql.DB, url, id string) error {
	c := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	_, err = db.ExecContext(ctx, "INSERT INTO cache_entries (id) VALUES ($1)", id)
	return err
}

func badMutatingHTTPPostThenDBWrite(ctx context.Context, db *sql.DB, url, id string) error {
	c := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	_, err = db.ExecContext(ctx, "INSERT INTO audit_entries (id) VALUES ($1)", id)
	return err
}
`,
		})
		for _, cleanSym := range []string{
			"cleanCacheMissQuery",
			"cleanErrNoRowsUpsert",
			"cleanNestedErrNoRowsUpsert",
			"cleanReadOnlyHTTPGetThenDBCache",
		} {
			if c, ok := findCandidate(rep, schema.ClassCrashAfterSideEffect, cleanSym); ok {
				t.Errorf("unexpected false positive on %s: %+v", cleanSym, c)
			}
		}
		if c, ok := findCandidate(rep, schema.ClassCrashAfterSideEffect, "badMutatingHTTPPostThenDBWrite"); !ok || !hasEvidenceContaining(c, "raw caller ctx") {
			t.Errorf("expected raw-caller-ctx finding on badMutatingHTTPPostThenDBWrite, got %+v", rep.Candidates)
		}
	})

	// 5. Rule 5 boolean logic (&&/||) and selector-field collision (g.Users) / multi-diff guard checks.
	t.Run("rule5_boolean_guards_and_selector_field_collision", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"guards.go": `package guards

import "context"

type Group struct {
	ID    string
	Users []string
}

type API interface {
	ListUsers(ctx context.Context) ([]string, error)
	ListGroups(ctx context.Context) ([]Group, error)
	ListAllow(ctx context.Context) ([]string, error)
	ListMembers(ctx context.Context) ([]string, error)
	DeleteUser(ctx context.Context, id string) error
	DeleteGroup(ctx context.Context, id string, members []string) error
	RemoveMember(ctx context.Context, id string) error
}

func badEmptyAndDryRun(ctx context.Context, api API, dryRun bool) error {
	users, err := api.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) == 0 && dryRun {
		return nil
	}
	for _, u := range users {
		if err := api.DeleteUser(ctx, u); err != nil {
			return err
		}
	}
	return nil
}

func badNonEmptyOrForce(ctx context.Context, api API, force bool) error {
	users, err := api.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) > 0 || force {
		for _, u := range users {
			if err := api.DeleteUser(ctx, u); err != nil {
				return err
			}
		}
	}
	return nil
}

func badSelectorFieldCollision(ctx context.Context, api API) error {
	users, err := api.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		return nil
	}
	groups, err := api.ListGroups(ctx)
	if err != nil {
		return err
	}
	for _, g := range groups {
		if err := api.DeleteGroup(ctx, g.ID, g.Users); err != nil {
			return err
		}
	}
	return nil
}

func badMultiDiffSecondUnguarded(ctx context.Context, api API) error {
	users, err := api.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		return nil
	}
	userSet := map[string]bool{}
	for _, u := range users {
		userSet[u] = true
	}
	allow, err := api.ListAllow(ctx)
	if err != nil {
		return err
	}
	allowSet := map[string]bool{}
	for _, a := range allow {
		allowSet[a] = true
	}
	members, err := api.ListMembers(ctx)
	if err != nil {
		return err
	}
	for _, m := range members {
		if !userSet[m] && !allowSet[m] {
			if err := api.RemoveMember(ctx, m); err != nil {
				return err
			}
		}
	}
	return nil
}

func cleanNonEmptyAndEnabled(ctx context.Context, api API, enabled bool) error {
	users, err := api.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) > 0 && enabled {
		for _, u := range users {
			if err := api.DeleteUser(ctx, u); err != nil {
				return err
			}
		}
	}
	return nil
}

func cleanErrOrEmptyExit(ctx context.Context, api API) error {
	users, err := api.ListUsers(ctx)
	if err != nil || len(users) == 0 {
		return err
	}
	for _, u := range users {
		if err := api.DeleteUser(ctx, u); err != nil {
			return err
		}
	}
	return nil
}
`,
		})
		for _, sym := range []string{
			"badEmptyAndDryRun",
			"badNonEmptyOrForce",
			"badSelectorFieldCollision",
			"badMultiDiffSecondUnguarded",
		} {
			if c, ok := findCandidate(rep, schema.ClassStaleRestoreReopen, sym); !ok || !hasEvidenceContaining(c, "empty-list guard") {
				t.Errorf("expected empty-list guard finding on %s, got %+v", sym, rep.Candidates)
			}
		}
		for _, cleanSym := range []string{"cleanNonEmptyAndEnabled", "cleanErrOrEmptyExit"} {
			if c, ok := findCandidate(rep, schema.ClassStaleRestoreReopen, cleanSym); ok {
				t.Errorf("unexpected false positive on %s: %+v", cleanSym, c)
			}
		}
	})

	// 6 & 8. Rust nested safe fixed-slice unwrap inside fallible disk IO call must still flag the outer IO call,
	// while 3+ line formatted Hmac::new_from_slice chains and same-line safe+lock pairs stay clean.
	t.Run("rust_nested_safe_inside_fallible_io_and_multiline_hmac", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"Cargo.toml": `[package]
name = "nested-sample"
version = "0.1.0"
edition = "2021"
`,
			"src/nested_bad.rs": `use std::fs;

pub fn load_nested_io(buf: &[u8]) -> String {
    fs::read_to_string(format!("{}.dat", u32::from_be_bytes(buf[0..4].try_into().unwrap()))).unwrap()
}

pub fn load_multiline_nested_io(buf: &[u8]) -> String {
    fs::read_to_string(
        format!("{}.dat", u32::from_be_bytes(buf[0..4].try_into().unwrap()))
    ).unwrap()
}
`,
			"src/nested_safe.rs": `use std::sync::Mutex;

pub fn decode_multiline_hmac(key: &[u8], buf: &[u8], mu: &Mutex<u32>) -> u32 {
    let _mac = Hmac::<Sha256>::new_from_slice(
        key,
    )
        .expect("HMAC accepts any key length");
    let a = u32::from_be_bytes(buf[0..4].try_into().unwrap()); let _g = mu.lock().unwrap();
    let pair = (u32::from_be_bytes(buf[0..4].try_into().unwrap()), mu.lock().unwrap());
    a ^ *pair.1
}
`,
		})
		for _, sym := range []string{"load_nested_io", "load_multiline_nested_io"} {
			if _, ok := findCandidate(rep, schema.ClassPartialWriteIOTimeout, sym); !ok {
				t.Errorf("expected fallible outer IO finding on %s, got %+v", sym, rep.Candidates)
			}
		}
		for _, c := range rep.Candidates {
			for _, loc := range c.Locations {
				if strings.HasSuffix(loc.File, "nested_safe.rs") {
					t.Errorf("unexpected false positive in nested_safe.rs: %+v", c)
				}
			}
		}
	})

	// 7. Rust multi-line struct/tuple/call literals must not leak prior ?-propagated IO or safe conversions
	// into sibling fields/arguments, and call-chain slices like hdr.as_slice()[0..4] must mask cleanly.
	t.Run("rust_multiline_struct_isolation_and_call_chain_slice_masking", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"Cargo.toml": `[package]
name = "multiline-isolation"
version = "0.1.0"
edition = "2021"
`,
			"src/clean.rs": `use std::fs;
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct State {
    pub data: Vec<u8>,
    pub id: u32,
    pub version: u32,
    pub flags: u32,
    pub seq: u32,
    pub ts: u64,
}

pub fn load_state_with_question_mark_io(path: &Path, buf: &[u8], key: &[u8], mu: &Mutex<u32>) -> io::Result<State> {
    let _mac = Hmac::<Sha256>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    Ok(State {
        data: fs::read(path)?,
        id: u32::from_be_bytes(buf[0..4].try_into().unwrap()),
        version: 1,
        flags: 0,
        seq: *mu.lock().unwrap(),
        ts: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
    })
}

pub fn recover_multiline_exempt_and_sibling_safe(path: &Path, hdr: &Vec<u8>, key: &[u8], mu: &Mutex<u32>) -> io::Result<(u32, u32)> {
    let _tuple_hmac = (
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length"),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let _same_line_head = State { data: fs::read(path)?, id: 0, version: 1, flags: 0, ts: 0, seq: *mu
        .lock()
        .unwrap() };
    let pair = (u32::from_be_bytes(hdr.as_slice()[0..4].try_into().unwrap()), mu.lock().unwrap());
    Ok((pair.0, *pair.1))
}
`,
			"src/bad.rs": `use std::fs::{self, File};
use std::io;
use std::path::Path;

pub fn recover_multiline_file_metadata(path: &Path) -> io::Result<u64> {
    let len = File::open(path)?
        .metadata()
        .unwrap()
        .len();
    Ok(len)
}

pub fn recover_multiline_same_line_head_io(path: &Path) -> io::Result<(Vec<u8>, String)> {
    Ok((fs::read(path)?, fs::read_to_string(
        path,
    )
    .unwrap()))
}
`,
		})
		for _, c := range rep.Candidates {
			for _, loc := range c.Locations {
				if strings.HasSuffix(loc.File, "clean.rs") {
					t.Errorf("unexpected false positive in clean.rs: %+v", c)
				}
			}
		}
		for _, sym := range []string{"recover_multiline_file_metadata", "recover_multiline_same_line_head_io"} {
			if _, ok := findCandidate(rep, schema.ClassPartialWriteIOTimeout, sym); !ok {
				t.Errorf("expected fallible IO finding on %s, got %+v", sym, rep.Candidates)
			}
		}
	})

	// 8. Go Rule 2 must not treat zero-import sibling files or local aliases of non-HTTP struct fields as HTTP clients.
	t.Run("rule2_zero_import_sibling_and_non_http_local_alias", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"http_client.go": `package svc

import (
	"context"
	"net/http"
	"time"
)

type Cache interface {
	Get(key string) (string, bool)
}

type Service struct {
	httpClient *http.Client
	cache      Cache
}

func NewService(cache Cache) *Service {
	return &Service{
		httpClient: &http.Client{
			Timeout: 0,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		cache: cache,
	}
}

func (s *Service) Fetch(ctx context.Context, url string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return s.httpClient.Do(req)
}

func (s *Service) LookupInHTTPFile(k string) (string, bool) {
	_ = http.StatusOK
	client := s.cache
	return client.Get(k)
}
`,
			"cache_zero_imports.go": `package svc

func (s *Service) LookupNoImports(k string) (string, bool) {
	client := s.cache
	return client.Get(k)
}
`,
		})
		if c, ok := findCandidate(rep, schema.ClassPartialWriteIOTimeout, "NewService"); ok {
			t.Errorf("unexpected Rule 2 false positive on bounded NewService with zero-import cache sibling: %+v", c)
		}

		// Positive control: a zero-import sibling file that actually calls .Get via the *http.Client field still flags.
		repBad := scanTempFiles(t, map[string]string{
			"http_client.go": `package svc

import "net/http"

type Service struct {
	httpClient *http.Client
}

func NewBadService() *Service {
	return &Service{
		httpClient: &http.Client{
			Timeout: 0,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}
`,
			"caller_zero_imports.go": `package svc

func (s *Service) UnboundedGet(url string) error {
	client := s.httpClient
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`,
		})
		if c, ok := findCandidate(repBad, schema.ClassPartialWriteIOTimeout, "NewBadService"); !ok || !hasEvidenceContaining(c, "without caller context deadline") {
			t.Errorf("expected Rule 2 finding on NewBadService via zero-import sibling *http.Client alias, got %+v", repBad.Candidates)
		}
	})

	// 9. Go Rule 5 must not let a guarded list passed as an argument inside `if err := Delete*(...); err != nil`
	// mask an unguarded range loop.
	t.Run("rule5_if_init_destructive_call_arg_does_not_mask_unguarded_range", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"reconcile.go": `package reconcile

import "context"

type API interface {
	ListUsers(ctx context.Context) ([]string, error)
	ListGroups(ctx context.Context) ([]string, error)
	DeleteGroup(ctx context.Context, group string, users []string) error
}

func badDeleteGroupWithGuardedUsersArg(ctx context.Context, api API) error {
	users, err := api.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		return nil
	}
	groups, err := api.ListGroups(ctx)
	if err != nil {
		return err
	}
	for _, g := range groups {
		if err := api.DeleteGroup(ctx, g, users); err != nil {
			return err
		}
	}
	return nil
}
`,
		})
		if c, ok := findCandidate(rep, schema.ClassStaleRestoreReopen, "badDeleteGroupWithGuardedUsersArg"); !ok || !hasEvidenceContaining(c, "empty-list guard") {
			t.Errorf("expected Rule 5 finding on badDeleteGroupWithGuardedUsersArg, got %+v", rep.Candidates)
		}
	})

	// 10. Go Rule 6 must recognize struct fields typed *sql.Tx/*sqlx.Tx/*pgx.Tx (directly and via local alias)
	// while still flagging non-Tx struct fields like r.db.
	t.Run("rule6_struct_tx_field_recognized", func(t *testing.T) {
		rep := scanTempFiles(t, map[string]string{
			"migrator.go": `package migrator

import (
	"context"
	"database/sql"
)

type TxRunner struct {
	tx *sql.Tx
	db *sql.DB
}

func (r *TxRunner) CleanDirectStructTx(ctx context.Context, version int64) error {
	_, err := r.tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT DO NOTHING", version)
	return err
}

func (r *TxRunner) CleanAliasedStructTx(ctx context.Context, version int64) error {
	tx := r.tx
	_, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT DO NOTHING", version)
	return err
}

func (r *TxRunner) BadStructDBWithoutTx(ctx context.Context, version int64) error {
	_, err := r.db.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT DO NOTHING", version)
	return err
}
`,
		})
		for _, cleanSym := range []string{"TxRunner.CleanDirectStructTx", "TxRunner.CleanAliasedStructTx"} {
			if c, ok := findCandidate(rep, schema.ClassStateMachineRace, cleanSym); ok {
				t.Errorf("unexpected Rule 6 false positive on %s: %+v", cleanSym, c)
			}
		}
		if c, ok := findCandidate(rep, schema.ClassStateMachineRace, "TxRunner.BadStructDBWithoutTx"); !ok || !hasEvidenceContaining(c, "outside a transaction") {
			t.Errorf("expected Rule 6 finding on TxRunner.BadStructDBWithoutTx, got %+v", rep.Candidates)
		}
	})
}
