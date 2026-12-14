package faulttest

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// ContextFromController applies any armed ctx_cancel or ctx_deadline fault matching label
// to parent and returns the derived context and cleanup cancel function.
// When neither fault is armed for label, returns (parent, noopCancel) untouched.
func ContextFromController(parent context.Context, ctrl *Controller, label string) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if ctrl == nil {
		return parent, func() {}
	}
	if spec, ok := ctrl.Consume(KindCtxCancel, label); ok {
		if spec.TimeoutMS > 0 {
			return CancelAfter(parent, ctrl, label, time.Duration(spec.TimeoutMS)*time.Millisecond)
		}
		return CanceledContext(parent, ctrl, label), func() {}
	}
	if spec, ok := ctrl.Consume(KindCtxDeadline, label); ok {
		if spec.TimeoutMS > 0 {
			return DeadlineAfter(parent, ctrl, label, time.Duration(spec.TimeoutMS)*time.Millisecond)
		}
		return ExpiredContext(parent, ctrl, label)
	}
	return parent, func() {}
}

// CanceledContext returns a context that is already canceled (context.Canceled)
// and records a ctx_cancel fault activation on ctrl before canceling.
func CanceledContext(parent context.Context, ctrl *Controller, label string) context.Context {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	if ctrl != nil {
		ctrl.RecordTriggered(KindCtxCancel, label, "injected immediate context cancellation")
	}
	cancel()
	return ctx
}

// ExpiredContext returns a context whose deadline has already passed (context.DeadlineExceeded)
// and records a ctx_deadline fault activation on ctrl before expiring.
func ExpiredContext(parent context.Context, ctrl *Controller, label string) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if ctrl != nil {
		ctrl.RecordTriggered(KindCtxDeadline, label, "injected already-expired context deadline")
	}
	ctx, cancel := context.WithDeadline(parent, time.Now().Add(-time.Second))
	return ctx, cancel
}

// CancelAfter returns a context that cancels after delay, recording a ctx_cancel fault
// activation on ctrl before unblocking ctx.Done() if the timer fires before cleanup.
func CancelAfter(parent context.Context, ctrl *Controller, label string, delay time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if delay <= 0 {
		return CanceledContext(parent, ctrl, label), func() {}
	}
	ctx, cancel := context.WithCancel(parent)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	var stopOnce sync.Once
	var mu sync.Mutex
	state := 0 // 0=active, 1=triggered, 2=cleaned

	go func() {
		defer close(doneCh)
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			mu.Lock()
			if state == 0 && parent.Err() == nil {
				if ctrl != nil {
					ctrl.RecordTriggered(KindCtxCancel, label, fmt.Sprintf("injected context cancellation after %dms", delay.Milliseconds()))
				}
				state = 1
				cancel()
			}
			mu.Unlock()
		case <-stopCh:
		case <-parent.Done():
		}
	}()

	cleanup := func() {
		stopOnce.Do(func() {
			close(stopCh)
			mu.Lock()
			if state == 0 {
				state = 2
				cancel()
			}
			mu.Unlock()
			<-doneCh
		})
	}
	return ctx, cleanup
}

type deadlineContext struct {
	context.Context
	deadline time.Time
	expired  *atomic.Bool
}

func (d *deadlineContext) Deadline() (time.Time, bool) {
	if pDead, ok := d.Context.Deadline(); ok && pDead.Before(d.deadline) {
		return pDead, true
	}
	return d.deadline, true
}

func (d *deadlineContext) Err() error {
	err := d.Context.Err()
	if err == nil {
		return nil
	}
	if d.expired.Load() {
		return context.DeadlineExceeded
	}
	return err
}

// DeadlineAfter returns a context with a bounded deadline of delay, recording a ctx_deadline
// fault activation on ctrl strictly before ctx.Done() unblocks when the deadline expires.
func DeadlineAfter(parent context.Context, ctrl *Controller, label string, delay time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	if delay <= 0 {
		return ExpiredContext(parent, ctrl, label)
	}
	deadline := time.Now().Add(delay)
	baseCtx, cancel := context.WithCancel(parent)
	var expired atomic.Bool
	dctx := &deadlineContext{
		Context:  baseCtx,
		deadline: deadline,
		expired:  &expired,
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	var stopOnce sync.Once
	var mu sync.Mutex
	state := 0 // 0=active, 1=expired, 2=canceled

	go func() {
		defer close(doneCh)
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			mu.Lock()
			if state == 0 && parent.Err() == nil {
				if ctrl != nil {
					ctrl.RecordTriggered(KindCtxDeadline, label, fmt.Sprintf("injected context deadline exceeded after %dms", delay.Milliseconds()))
				}
				expired.Store(true)
				state = 1
				cancel()
			}
			mu.Unlock()
		case <-stopCh:
		case <-parent.Done():
		}
	}()

	cleanup := func() {
		stopOnce.Do(func() {
			close(stopCh)
			mu.Lock()
			if state == 0 {
				state = 2
				cancel()
			}
			mu.Unlock()
			<-doneCh
		})
	}
	return dctx, cleanup
}

// CancelGate cancels a context synchronously on the Nth deterministic Tick() call,
// avoiding time.Sleep races in singleflight, lock-wait, and cleanup cancellation tests.
type CancelGate struct {
	ctx        context.Context
	cancel     context.CancelFunc
	ctrl       *Controller
	label      string
	armed      bool
	target     int64
	calls      atomic.Int64
	canceled   atomic.Bool
	cancelOnce sync.Once
}

// NewCancelGate creates a deterministic call-counted cancellation gate.
// If ctrl is non-nil and has an armed ctx_cancel matching label, the gate activates on
// cancelOnCall (or spec.Count when > 0); if ctrl is nil, the gate always activates on cancelOnCall.
func NewCancelGate(parent context.Context, ctrl *Controller, label string, cancelOnCall int) *CancelGate {
	if parent == nil {
		parent = context.Background()
	}
	if cancelOnCall <= 0 {
		cancelOnCall = 1
	}
	armed := true
	if ctrl != nil {
		if spec, ok := ctrl.Consume(KindCtxCancel, label); ok {
			if spec.Count > 0 {
				cancelOnCall = spec.Count
			}
		} else {
			armed = false
		}
	}
	ctx, cancel := context.WithCancel(parent)
	return &CancelGate{
		ctx:    ctx,
		cancel: cancel,
		ctrl:   ctrl,
		label:  label,
		armed:  armed,
		target: int64(cancelOnCall),
	}
}

// Ctx returns the gate-controlled context.
func (g *CancelGate) Ctx() context.Context {
	return g.ctx
}

// Tick advances the deterministic call counter and synchronously cancels Ctx() once the
// configured call threshold is reached. Returns true if the gate has canceled the context.
func (g *CancelGate) Tick() bool {
	if !g.armed {
		return false
	}
	n := g.calls.Add(1)
	if n >= g.target {
		g.cancelOnce.Do(func() {
			if g.ctrl != nil {
				g.ctrl.RecordTriggered(KindCtxCancel, g.label, fmt.Sprintf("injected synchronous context cancel on call %d", n))
			}
			g.canceled.Store(true)
			g.cancel()
		})
		return true
	}
	return g.canceled.Load()
}

// Canceled reports whether the gate has triggered cancellation.
func (g *CancelGate) Canceled() bool {
	return g.canceled.Load()
}

// Close releases resources associated with the gate's derived context.
func (g *CancelGate) Close() {
	g.cancel()
}
