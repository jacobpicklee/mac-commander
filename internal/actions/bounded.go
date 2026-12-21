package actions

import (
	"context"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// resolveTimeout bounds Op.Resolve and Op.Check. Both do filesystem and process lookups that
// are normally milliseconds, but a syscall on a privacy-protected folder (Downloads, Desktop,
// Documents, removable volumes) can block until a macOS permission prompt is answered, and
// a syscall can't be interrupted. The caller gets a clear refusal instead of a hung request;
// the stuck goroutine ends whenever the syscall returns and its result is dropped.
var resolveTimeout = 15 * time.Second

// resolveBounded runs op.Resolve on a copy of a and copies the result back only if it
// finished in time, so a late finish can't write to an Action the caller already moved on from.
func resolveBounded(ctx context.Context, op Op, a *policy.Action, d time.Duration) (Display, *app.Refusal) {
	type res struct {
		a    policy.Action
		disp Display
		ref  *app.Refusal
	}
	ch := make(chan res, 1)
	cp := *a
	go func() {
		disp, ref := op.Resolve(ctx, &cp)
		ch <- res{cp, disp, ref}
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case r := <-ch:
		*a = r.a
		return r.disp, r.ref
	case <-t.C:
		return Display{}, &app.Refusal{Code: "permission_missing", Reason: "TIMEOUT",
			Message:   "macOS didn't let Commander look at that in time. It may be waiting for a permission prompt, or Commander may need Full Disk Access.",
			Retryable: true, Details: map[string]any{"permission": "full_disk_access", "budget_s": int(d / time.Second)}}
	case <-ctx.Done():
		return Display{}, &app.Refusal{Code: "timeout", Reason: "TIMEOUT", Message: "The request was cancelled.", Retryable: true}
	}
}

// checkBounded is Op.Check with the same bound. A check that can't finish counts as stale:
// nothing runs (PL-23).
func checkBounded(ctx context.Context, op Op, a *policy.Action, d time.Duration) (policy.ReasonCode, string) {
	type res struct {
		code   policy.ReasonCode
		detail string
	}
	ch := make(chan res, 1)
	cp := *a
	go func() {
		code, detail := op.Check(ctx, &cp)
		ch <- res{code, detail}
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.code, r.detail
	case <-t.C:
		return "STALE_FILE", "macOS didn't let Commander re-check it in time (a permission prompt or missing Full Disk Access)"
	case <-ctx.Done():
		return "STALE_FILE", "cancelled"
	}
}
