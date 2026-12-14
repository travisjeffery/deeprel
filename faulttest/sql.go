package faulttest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Sentinel SQL and lock fault errors injected by SQLInjector.
var (
	ErrLockTimeout      = errors.New("faulttest: sql lock wait timeout exceeded")
	ErrStaleTransaction = errors.New("faulttest: stale or aborted sql transaction")
	ErrDeadlock         = errors.New("faulttest: sql deadlock detected")
	ErrInjectedSQL      = errors.New("faulttest: injected sql error")
)

// SQLRule declaratively matches database/sql/driver operations and injects a deterministic fault.
type SQLRule struct {
	// Op matches a driver operation: connect, begin, exec, query, prepare, commit, rollback, or ""/"*" for any.
	Op string
	// QueryContains matches SQL statements containing this substring (case-insensitive).
	QueryContains string
	// Kind selects the fault category (KindSQLError, KindSQLLockTimeout, or KindSQLStaleTx).
	Kind string
	// Err overrides the returned error; when nil, a canonical sentinel for Kind is returned.
	Err error
	// Delay optionally blocks before returning the error (respecting ctx.Done()).
	Delay time.Duration
	// OnCall triggers only on the 1-indexed Nth matching call (0 triggers on every match).
	OnCall int
	// MaxTriggers caps total firings for this rule (0 means unlimited).
	MaxTriggers int
}

type sqlRuleState struct {
	rule      SQLRule
	seenCalls int
	triggers  int
}

// SQLInjector wraps any database/sql/driver Driver or Connector to inject deterministic
// SQL errors, lock timeouts, and stale transaction failures with automatic fault accounting.
type SQLInjector struct {
	ctrl  *Controller
	mu    sync.Mutex
	rules []*sqlRuleState
}

// NewSQLInjector builds a SQLInjector initialized with explicit rules plus any SQL fault
// currently armed on ctrl (sql_error, sql_lock_timeout, sql_stale_tx).
func NewSQLInjector(ctrl *Controller, rules ...SQLRule) *SQLInjector {
	if ctrl == nil {
		ctrl = NewController()
	}
	inj := &SQLInjector{ctrl: ctrl}
	for _, r := range rules {
		inj.AddRule(r)
	}
	for _, sp := range ctrl.ArmedSpecs() {
		if r, ok := sqlRuleFromArmedSpec(sp); ok {
			inj.AddRule(r)
		}
	}
	return inj
}

// AddRule appends a fault-injection rule to the injector.
func (inj *SQLInjector) AddRule(r SQLRule) {
	if r.Kind == "" {
		r.Kind = KindSQLError
	}
	r.Op = strings.ToLower(strings.TrimSpace(r.Op))
	if r.Op == "*" {
		r.Op = ""
	}
	inj.mu.Lock()
	defer inj.mu.Unlock()
	inj.rules = append(inj.rules, &sqlRuleState{rule: r})
}

func sqlRuleFromArmedSpec(sp ArmedSpec) (SQLRule, bool) {
	switch sp.Kind {
	case KindSQLError, KindSQLLockTimeout, KindSQLStaleTx:
	default:
		return SQLRule{}, false
	}
	r := SQLRule{
		Kind:        sp.Kind,
		Delay:       time.Duration(sp.TimeoutMS) * time.Millisecond,
		MaxTriggers: sp.Count,
	}
	at := strings.TrimSpace(sp.At)
	switch strings.ToLower(at) {
	case "connect", "begin", "exec", "query", "prepare", "commit", "rollback":
		r.Op = strings.ToLower(at)
	default:
		r.QueryContains = at
	}
	if opOverride := strings.ToLower(strings.TrimSpace(sp.Args["op"])); opOverride != "" {
		r.Op = opOverride
	}
	if qOverride := strings.TrimSpace(sp.Args["query"]); qOverride != "" {
		r.QueryContains = qOverride
	}
	switch strings.ToLower(strings.TrimSpace(sp.Value)) {
	case "lock_timeout":
		r.Err = ErrLockTimeout
	case "stale_tx":
		r.Err = ErrStaleTransaction
	case "deadlock":
		r.Err = ErrDeadlock
	case "bad_conn", "conn_reset":
		r.Err = driver.ErrBadConn
	case "":
		// Default sentinel chosen by Kind.
	default:
		r.Err = fmt.Errorf("%w: %s", ErrInjectedSQL, sp.Value)
	}
	return r, true
}

func (inj *SQLInjector) matchAndInject(ctx context.Context, op, query string) (string, error) {
	inj.mu.Lock()
	var matched *SQLRule
	for _, st := range inj.rules {
		if st.rule.Op != "" && st.rule.Op != op {
			continue
		}
		if st.rule.QueryContains != "" {
			if query == "" || !strings.Contains(strings.ToLower(query), strings.ToLower(st.rule.QueryContains)) {
				continue
			}
		}
		st.seenCalls++
		if st.rule.OnCall > 0 && st.seenCalls != st.rule.OnCall {
			continue
		}
		if st.rule.MaxTriggers > 0 && st.triggers >= st.rule.MaxTriggers {
			continue
		}
		st.triggers++
		cp := st.rule
		matched = &cp
		break
	}
	inj.mu.Unlock()

	if matched == nil {
		return "", nil
	}

	if matched.Delay > 0 {
		timer := time.NewTimer(matched.Delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			inj.ctrl.RecordTriggered(matched.Kind, op, fmt.Sprintf("sql %s canceled during injected delay (%v)", op, ctx.Err()))
			return matched.Kind, ctx.Err()
		}
	}

	err := matched.Err
	if err == nil {
		switch matched.Kind {
		case KindSQLLockTimeout:
			err = ErrLockTimeout
		case KindSQLStaleTx:
			err = ErrStaleTransaction
		default:
			err = ErrInjectedSQL
		}
	}
	target := op
	if query != "" {
		target = op + ":" + truncateSQL(query)
	}
	inj.ctrl.RecordTriggered(matched.Kind, target, fmt.Sprintf("injected %s on sql %s (%v)", matched.Kind, op, err))
	return matched.Kind, err
}

func truncateSQL(q string) string {
	q = strings.TrimSpace(strings.ReplaceAll(q, "\n", " "))
	if len(q) > 80 {
		return q[:80] + "..."
	}
	return q
}

// WrapDriver wraps a standard database/sql/driver.Driver with this SQLInjector.
func (inj *SQLInjector) WrapDriver(inner driver.Driver) driver.Driver {
	return &wrappedDriver{inner: inner, inj: inj}
}

// WrapConnector wraps a database/sql/driver.Connector with this SQLInjector.
func (inj *SQLInjector) WrapConnector(inner driver.Connector) driver.Connector {
	return &wrappedConnector{inner: inner, inj: inj}
}

// OpenDB returns a *sql.DB backed by WrapConnector(inner) without touching global sql.Register state.
func (inj *SQLInjector) OpenDB(inner driver.Connector) *sql.DB {
	return sql.OpenDB(inj.WrapConnector(inner))
}

// ConnectorFromDriver adapts a standard database/sql/driver.Driver and DSN into a driver.Connector
// so callers can wrap existing drivers with SQLInjector.OpenDB without global sql.Register calls.
func ConnectorFromDriver(d driver.Driver, dsn string) driver.Connector {
	return &dsnConnector{drv: d, dsn: dsn}
}

type dsnConnector struct {
	drv driver.Driver
	dsn string
}

func (c *dsnConnector) Connect(_ context.Context) (driver.Conn, error) {
	return c.drv.Open(c.dsn)
}

func (c *dsnConnector) Driver() driver.Driver {
	return c.drv
}

type wrappedDriver struct {
	inner driver.Driver
	inj   *SQLInjector
}

func (d *wrappedDriver) Open(name string) (driver.Conn, error) {
	if _, err := d.inj.matchAndInject(context.Background(), "connect", name); err != nil {
		return nil, err
	}
	conn, err := d.inner.Open(name)
	if err != nil {
		return nil, err
	}
	return &wrappedConn{inner: conn, inj: d.inj}, nil
}

type wrappedConnector struct {
	inner driver.Connector
	inj   *SQLInjector
}

func (c *wrappedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if _, err := c.inj.matchAndInject(ctx, "connect", ""); err != nil {
		return nil, err
	}
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &wrappedConn{inner: conn, inj: c.inj}, nil
}

func (c *wrappedConnector) Driver() driver.Driver {
	return &wrappedDriver{inner: c.inner.Driver(), inj: c.inj}
}

type wrappedConn struct {
	inner   driver.Conn
	inj     *SQLInjector
	mu      sync.Mutex
	txStale bool
}

func (c *wrappedConn) isTxStale() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.txStale
}

func (c *wrappedConn) setTxStale(v bool) {
	c.mu.Lock()
	c.txStale = v
	c.mu.Unlock()
}

func (c *wrappedConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *wrappedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if c.isTxStale() {
		return nil, ErrStaleTransaction
	}
	if kind, err := c.inj.matchAndInject(ctx, "prepare", query); err != nil {
		if kind == KindSQLStaleTx {
			c.setTxStale(true)
		}
		return nil, err
	}
	var (
		stmt driver.Stmt
		err  error
	)
	if pc, ok := c.inner.(driver.ConnPrepareContext); ok {
		stmt, err = pc.PrepareContext(ctx, query)
	} else {
		stmt, err = c.inner.Prepare(query)
	}
	if err != nil {
		return nil, err
	}
	return &wrappedStmt{inner: stmt, conn: c, query: query}, nil
}

func (c *wrappedConn) Close() error {
	c.setTxStale(false)
	return c.inner.Close()
}

func (c *wrappedConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *wrappedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.setTxStale(false)
	if _, err := c.inj.matchAndInject(ctx, "begin", "BEGIN"); err != nil {
		return nil, err
	}
	var (
		tx  driver.Tx
		err error
	)
	if bt, ok := c.inner.(driver.ConnBeginTx); ok {
		tx, err = bt.BeginTx(ctx, opts)
	} else {
		tx, err = c.inner.Begin()
	}
	if err != nil {
		return nil, err
	}
	return &wrappedTx{inner: tx, conn: c}, nil
}

func (c *wrappedConn) prepareInner(ctx context.Context, query string) (driver.Stmt, error) {
	if pc, ok := c.inner.(driver.ConnPrepareContext); ok {
		return pc.PrepareContext(ctx, query)
	}
	return c.inner.Prepare(query)
}

func (c *wrappedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.isTxStale() {
		return nil, ErrStaleTransaction
	}
	if kind, err := c.inj.matchAndInject(ctx, "exec", query); err != nil {
		if kind == KindSQLStaleTx {
			c.setTxStale(true)
		}
		return nil, err
	}
	if ec, ok := c.inner.(driver.ExecerContext); ok {
		res, err := ec.ExecContext(ctx, query, args)
		if !errors.Is(err, driver.ErrSkip) {
			return res, err
		}
	}
	stmt, err := c.prepareInner(ctx, query)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	if sc, ok := stmt.(driver.StmtExecContext); ok {
		return sc.ExecContext(ctx, args)
	}
	vals, err := namedValuesToValues(args)
	if err != nil {
		return nil, err
	}
	return stmt.Exec(vals)
}

func (c *wrappedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.isTxStale() {
		return nil, ErrStaleTransaction
	}
	if kind, err := c.inj.matchAndInject(ctx, "query", query); err != nil {
		if kind == KindSQLStaleTx {
			c.setTxStale(true)
		}
		return nil, err
	}
	if qc, ok := c.inner.(driver.QueryerContext); ok {
		rows, err := qc.QueryContext(ctx, query, args)
		if !errors.Is(err, driver.ErrSkip) {
			return rows, err
		}
	}
	stmt, err := c.prepareInner(ctx, query)
	if err != nil {
		return nil, err
	}
	var rows driver.Rows
	if sc, ok := stmt.(driver.StmtQueryContext); ok {
		rows, err = sc.QueryContext(ctx, args)
	} else {
		var vals []driver.Value
		vals, err = namedValuesToValues(args)
		if err == nil {
			rows, err = stmt.Query(vals)
		}
	}
	if err != nil {
		_ = stmt.Close()
		return nil, err
	}
	return &stmtClosingRows{Rows: rows, stmt: stmt}, nil
}

type stmtClosingRows struct {
	driver.Rows
	stmt      driver.Stmt
	closeOnce sync.Once
	closeErr  error
}

func (r *stmtClosingRows) Close() error {
	r.closeOnce.Do(func() {
		rowErr := r.Rows.Close()
		stmtErr := r.stmt.Close()
		if rowErr != nil {
			r.closeErr = rowErr
		} else {
			r.closeErr = stmtErr
		}
	})
	return r.closeErr
}

func (r *stmtClosingRows) HasNextResultSet() bool {
	if nr, ok := r.Rows.(driver.RowsNextResultSet); ok {
		return nr.HasNextResultSet()
	}
	return false
}

func (r *stmtClosingRows) NextResultSet() error {
	if nr, ok := r.Rows.(driver.RowsNextResultSet); ok {
		return nr.NextResultSet()
	}
	return io.EOF
}

func (c *wrappedConn) Ping(ctx context.Context) error {
	if p, ok := c.inner.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *wrappedConn) ResetSession(ctx context.Context) error {
	c.setTxStale(false)
	if sr, ok := c.inner.(driver.SessionResetter); ok {
		return sr.ResetSession(ctx)
	}
	return nil
}

type wrappedTx struct {
	inner driver.Tx
	conn  *wrappedConn
}

func (t *wrappedTx) Commit() error {
	defer t.conn.setTxStale(false)
	if t.conn.isTxStale() {
		_ = t.inner.Rollback()
		return ErrStaleTransaction
	}
	if _, err := t.conn.inj.matchAndInject(context.Background(), "commit", "COMMIT"); err != nil {
		_ = t.inner.Rollback()
		return err
	}
	return t.inner.Commit()
}

func (t *wrappedTx) Rollback() error {
	defer t.conn.setTxStale(false)
	if _, err := t.conn.inj.matchAndInject(context.Background(), "rollback", "ROLLBACK"); err != nil {
		_ = t.inner.Rollback()
		return err
	}
	return t.inner.Rollback()
}

type wrappedStmt struct {
	inner driver.Stmt
	conn  *wrappedConn
	query string
}

func (s *wrappedStmt) Close() error  { return s.inner.Close() }
func (s *wrappedStmt) NumInput() int { return s.inner.NumInput() }

func (s *wrappedStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), valuesToNamedValues(args))
}

func (s *wrappedStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if s.conn.isTxStale() {
		return nil, ErrStaleTransaction
	}
	if kind, err := s.conn.inj.matchAndInject(ctx, "exec", s.query); err != nil {
		if kind == KindSQLStaleTx {
			s.conn.setTxStale(true)
		}
		return nil, err
	}
	if sc, ok := s.inner.(driver.StmtExecContext); ok {
		return sc.ExecContext(ctx, args)
	}
	vals, err := namedValuesToValues(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Exec(vals)
}

func (s *wrappedStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), valuesToNamedValues(args))
}

func (s *wrappedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if s.conn.isTxStale() {
		return nil, ErrStaleTransaction
	}
	if kind, err := s.conn.inj.matchAndInject(ctx, "query", s.query); err != nil {
		if kind == KindSQLStaleTx {
			s.conn.setTxStale(true)
		}
		return nil, err
	}
	if sc, ok := s.inner.(driver.StmtQueryContext); ok {
		return sc.QueryContext(ctx, args)
	}
	vals, err := namedValuesToValues(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Query(vals)
}

func namedValuesToValues(args []driver.NamedValue) ([]driver.Value, error) {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		out[i] = a.Value
	}
	return out, nil
}

func valuesToNamedValues(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}

// MemoryDB is a zero-dependency stdlib in-memory database/sql/driver backend that tracks
// per-connection session advisory locks, transactions, pooled connection resets, and SQL history.
type MemoryDB struct {
	mu            sync.Mutex
	nextConnID    int64
	conns         map[int64]*memConn
	queries       []string
	openTx        int
	committedTx   int
	rolledBackTx  int
	closedConns   int
	queryCallback func(ctx context.Context, query string, args []driver.NamedValue) ([]string, [][]driver.Value, bool, error)
}

// NewMemoryDB constructs a new in-memory database/sql/driver connector.
func NewMemoryDB() *MemoryDB {
	return &MemoryDB{
		conns: make(map[int64]*memConn),
	}
}

// OpenMemoryDB opens a *sql.DB backed by a new MemoryDB wrapped with SQLInjector(ctrl, rules...).
func OpenMemoryDB(ctrl *Controller, rules ...SQLRule) (*sql.DB, *MemoryDB) {
	mem := NewMemoryDB()
	inj := NewSQLInjector(ctrl, rules...)
	return inj.OpenDB(mem), mem
}

// SetQueryHandler registers an optional callback to return custom rows for QueryContext calls.
func (m *MemoryDB) SetQueryHandler(fn func(ctx context.Context, query string, args []driver.NamedValue) (cols []string, rows [][]driver.Value, handled bool, err error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queryCallback = fn
}

// Connect implements driver.Connector.
func (m *MemoryDB) Connect(_ context.Context) (driver.Conn, error) {
	id := atomic.AddInt64(&m.nextConnID, 1)
	mc := &memConn{
		db:    m,
		id:    id,
		locks: make(map[string]struct{}),
	}
	m.mu.Lock()
	m.conns[id] = mc
	m.mu.Unlock()
	return mc, nil
}

// Driver implements driver.Connector.
func (m *MemoryDB) Driver() driver.Driver {
	return memDriver{db: m}
}

type memDriver struct{ db *MemoryDB }

func (d memDriver) Open(_ string) (driver.Conn, error) {
	return d.db.Connect(context.Background())
}

// Queries returns a snapshot copy of all SQL statements executed on this MemoryDB.
func (m *MemoryDB) Queries() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.queries))
	copy(out, m.queries)
	return out
}

// ActiveLocks returns all session locks currently held across live connections (lockKey -> connID).
func (m *MemoryDB) ActiveLocks() map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int64)
	for id, mc := range m.conns {
		for lk := range mc.locks {
			out[lk] = id
		}
	}
	return out
}

// LeakedLocks returns a sorted list of session lock keys still held on open connections
// inside the sql.DB pool (for example after an advisory unlock fails without discarding the conn).
func (m *MemoryDB) LeakedLocks() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, mc := range m.conns {
		for lk := range mc.locks {
			out = append(out, lk)
		}
	}
	sort.Strings(out)
	return out
}

// CommittedTxCount returns the number of committed transactions.
func (m *MemoryDB) CommittedTxCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.committedTx
}

// RolledBackTxCount returns the number of rolled-back transactions.
func (m *MemoryDB) RolledBackTxCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rolledBackTx
}

// OpenTxCount returns the number of currently open transactions.
func (m *MemoryDB) OpenTxCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.openTx
}

// ClosedConnCount returns the number of connections closed/discarded from the pool.
func (m *MemoryDB) ClosedConnCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closedConns
}

type memConn struct {
	db    *MemoryDB
	id    int64
	locks map[string]struct{}
	idle  bool
}

func (c *memConn) recordAndTrackLocks(query string, args []driver.NamedValue) error {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	c.idle = false
	c.db.queries = append(c.db.queries, query)

	low := strings.ToLower(strings.TrimSpace(query))
	lockKey := extractLockKey(query, args)
	switch {
	case strings.Contains(low, "advisory_unlock") || strings.Contains(low, "release_lock") || strings.HasPrefix(low, "unlock "):
		delete(c.locks, lockKey)
	case strings.Contains(low, "advisory_lock") || strings.Contains(low, "acquire_lock") || strings.HasPrefix(low, "lock "):
		// Reject if another connection already holds this session lock.
		for otherID, other := range c.db.conns {
			if otherID == c.id {
				continue
			}
			if _, held := other.locks[lockKey]; held {
				return fmt.Errorf("%w: lock %q held by pooled conn %d", ErrLockTimeout, lockKey, otherID)
			}
		}
		c.locks[lockKey] = struct{}{}
	}
	return nil
}

func extractLockKey(query string, args []driver.NamedValue) string {
	if len(args) > 0 && args[0].Value != nil {
		return fmt.Sprintf("%v", args[0].Value)
	}
	if start := strings.IndexByte(query, '('); start >= 0 {
		if end := strings.IndexByte(query[start+1:], ')'); end >= 0 {
			inner := strings.TrimSpace(query[start+1 : start+1+end])
			inner = strings.Trim(inner, `'"`)
			if inner != "" {
				return inner
			}
		}
	}
	fields := strings.Fields(query)
	if len(fields) >= 2 {
		return strings.Trim(fields[1], `'"`)
	}
	return "default"
}

func (c *memConn) Prepare(query string) (driver.Stmt, error) {
	return &memStmt{conn: c, query: query}, nil
}

func (c *memConn) Close() error {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	delete(c.db.conns, c.id)
	c.locks = nil
	c.db.closedConns++
	return nil
}

func (c *memConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *memConn) BeginTx(_ context.Context, _ driver.TxOptions) (driver.Tx, error) {
	c.db.mu.Lock()
	c.idle = false
	c.db.openTx++
	c.db.mu.Unlock()
	return &memTx{conn: c}, nil
}

func (c *memConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.recordAndTrackLocks(query, args); err != nil {
		return nil, err
	}
	return driver.RowsAffected(1), nil
}

func (c *memConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.recordAndTrackLocks(query, args); err != nil {
		return nil, err
	}
	c.db.mu.Lock()
	cb := c.db.queryCallback
	c.db.mu.Unlock()
	if cb != nil {
		cols, rows, handled, err := cb(ctx, query, args)
		if err != nil {
			return nil, err
		}
		if handled {
			return &memRows{cols: cols, rows: rows}, nil
		}
	}
	return &memRows{cols: []string{"ok"}, rows: [][]driver.Value{{int64(1)}}}, nil
}

func (c *memConn) Ping(ctx context.Context) error {
	return ctx.Err()
}

func (c *memConn) ResetSession(_ context.Context) error {
	c.db.mu.Lock()
	c.idle = true
	c.db.mu.Unlock()
	return nil
}

type memTx struct {
	conn *memConn
	done bool
}

func (t *memTx) Commit() error {
	t.conn.db.mu.Lock()
	defer t.conn.db.mu.Unlock()
	if t.done {
		return sql.ErrTxDone
	}
	t.done = true
	t.conn.db.openTx--
	t.conn.db.committedTx++
	return nil
}

func (t *memTx) Rollback() error {
	t.conn.db.mu.Lock()
	defer t.conn.db.mu.Unlock()
	if t.done {
		return sql.ErrTxDone
	}
	t.done = true
	t.conn.db.openTx--
	t.conn.db.rolledBackTx++
	return nil
}

type memStmt struct {
	conn  *memConn
	query string
}

func (s *memStmt) Close() error  { return nil }
func (s *memStmt) NumInput() int { return -1 }

func (s *memStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.conn.ExecContext(context.Background(), s.query, valuesToNamedValues(args))
}

func (s *memStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.conn.ExecContext(ctx, s.query, args)
}

func (s *memStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.conn.QueryContext(context.Background(), s.query, valuesToNamedValues(args))
}

func (s *memStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.conn.QueryContext(ctx, s.query, args)
}

type memRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *memRows) Columns() []string { return r.cols }
func (r *memRows) Close() error      { return nil }
func (r *memRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}
