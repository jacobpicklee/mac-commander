package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// stateOpts adjusts the counters for an execution-time re-check: the item being checked must
// not count against itself.
type stateOpts struct {
	excludeJournal string // this journal row is the item itself
	ownPrivBatch   bool   // the caller is the privileged batch that is in flight
}

// emptyView is the protected view when no protected set is wired (tests, early start).
type emptyView struct{}

func (emptyView) Match([]policy.Target) []policy.ProtectedHit { return nil }

// buildState assembles policy.State from live data (policy.md §1). It reads only; it never
// holds the writer, so it may be called before a transaction begins.
func (s *Service) buildState(ctx context.Context, p policy.Proposer, o stateOpts) (policy.State, error) {
	now := s.d.Now()
	st := policy.State{Now: now, Env: s.env, Limits: s.limits(), Screenshots: s.d.Cfg.Brain.Screenshots,
		LocalOnlyExtra: s.d.Cfg.Policy.LocalOnlyExtra, LocalOnlyLoopback: s.d.Cfg.Policy.LocalOnlyLoopback}

	m := s.d.State.Mode()
	st.Paused = m.Mode == app.ModePaused
	name := m.Mode
	if st.Paused {
		name = m.Previous
	}
	if md, ok := policy.ParseMode(name); ok {
		st.Mode = md
	} else {
		st.Mode = policy.Observe
	}

	st.Protected = emptyView{}
	if s.d.Protected != nil {
		if v := s.d.Protected.View(); v != nil {
			st.Protected = v
		}
	}

	ov, err := s.overrides(ctx, now)
	if err != nil {
		return st, err
	}
	st.Overrides = ov

	rules, err := s.activeRules(ctx, now)
	if err != nil {
		return st, err
	}
	st.Rules = rules

	st.Facts = s.ops.Facts(ctx)
	if s.d.Protected != nil {
		st.Facts.ProtectedRunning = st.Facts.ProtectedRunning || s.d.Protected.Running()
		st.Facts.ProtectedBuildRunning = st.Facts.ProtectedBuildRunning || s.d.Protected.BuildRunning()
	}

	c, err := s.counters(ctx, p, now, o)
	if err != nil {
		return st, err
	}
	st.Counters = c

	ss, err := s.sudoState(ctx)
	if err != nil {
		return st, err
	}
	st.SudoLockedUntil = ss.LockedUntil
	return st, nil
}

// counters derives §2.3 from the journal (and the open approvals of the run).
func (s *Service) counters(ctx context.Context, p policy.Proposer, now time.Time, o stateOpts) (policy.Counters, error) {
	var c policy.Counters
	day, hour := ms(now.Add(-24*time.Hour)), ms(now.Add(-time.Hour))
	ex := o.excludeJournal
	err := s.d.DB.R.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM journal WHERE ?1 <> '' AND run_id = ?1 AND dry_run = 0 AND id <> ?2),
		(SELECT COUNT(*) FROM journal WHERE automatic = 1 AND dry_run = 0 AND COALESCE(finished_at, created_at) > ?3 AND id <> ?2),
		(SELECT COUNT(*) FROM journal WHERE automatic = 1 AND is_kill = 1 AND dry_run = 0 AND COALESCE(finished_at, created_at) > ?4 AND id <> ?2),
		(SELECT COALESCE(SUM(impact_bytes), 0) FROM journal WHERE dry_run = 0 AND state IN ('approved','started','done')
			AND COALESCE(finished_at, started_at, created_at) > ?3 AND id <> ?2),
		(SELECT COUNT(DISTINCT COALESCE(approval_id, id)) FROM journal WHERE state = 'started' AND action GLOB 'privileged_run.*'),
		(SELECT COUNT(*) FROM approvals WHERE ?1 <> '' AND run_id = ?1 AND state = 'pending')`,
		p.RunID, ex, day, hour).Scan(&c.RunActions, &c.DayAuto, &c.HourKills, &c.DayBytes, &c.PrivilegedInFlight, &c.RunPending)
	if err != nil {
		return c, err
	}
	if n := int(s.privRunning.Load()); n > c.PrivilegedInFlight {
		c.PrivilegedInFlight = n
	}
	if o.ownPrivBatch && c.PrivilegedInFlight > 0 {
		c.PrivilegedInFlight--
	}
	rows, err := s.d.DB.R.QueryContext(ctx, `SELECT rule_id, COUNT(*) FROM journal
		WHERE rule_id IS NOT NULL AND dry_run = 0 AND created_at > ? AND id <> ? GROUP BY rule_id`, day, ex)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return c, err
		}
		if c.RuleFiresToday == nil {
			c.RuleFiresToday = map[string]int{}
		}
		c.RuleFiresToday[id] = n
	}
	return c, rows.Err()
}

func (s *Service) overrides(ctx context.Context, now time.Time) ([]policy.Override, error) {
	rows, err := s.d.DB.R.QueryContext(ctx, `SELECT action_hash, expires_at FROM protected_overrides
		WHERE consumed_at IS NULL AND expires_at > ?`, ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.Override
	for rows.Next() {
		var h []byte
		var exp int64
		if err := rows.Scan(&h, &exp); err != nil {
			return nil, err
		}
		var o policy.Override
		copy(o.ActionHash[:], h)
		o.ExpiresAt = fromMs(exp)
		out = append(out, o)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------- sudo state

// sudoSetting is the persisted "priv.sudo" setting (PL-36).
type sudoSetting struct {
	Fails       int   `json:"fails"`
	LockedUntil int64 `json:"locked_until"`
	NotAdmin    bool  `json:"not_admin,omitempty"`
	NotAdminAt  int64 `json:"not_admin_at,omitempty"` // when sudo said the account can't use it
}

// loadSudo reads the setting. A read or decode error is returned; callers fail closed.
func (s *Service) loadSudo(ctx context.Context) (sudoSetting, error) {
	var st sudoSetting
	v, ok, err := s.d.DB.Setting(ctx, "priv.sudo")
	if err != nil {
		return st, fmt.Errorf("actions: read priv.sudo: %w", err)
	}
	if ok {
		if err := json.Unmarshal([]byte(v), &st); err != nil {
			return sudoSetting{}, fmt.Errorf("actions: decode priv.sudo: %w", err)
		}
	}
	return st, nil
}

func (s *Service) storeSudo(ctx context.Context, v sudoSetting) error {
	b, _ := json.Marshal(v)
	if err := s.d.DB.SetSetting(ctx, "priv.sudo", string(b), ms(s.d.Now())); err != nil {
		return fmt.Errorf("actions: save priv.sudo: %w", err)
	}
	return nil
}

// view applies the expiries: a lock that ran out starts a fresh count, and a not-admin
// verdict is trusted for sudoNotAdminFor, after which the next attempt asks sudo again
// (a setting from before not_admin_at existed has expired).
func (v sudoSetting) view(now time.Time) app.SudoStatus {
	out := app.SudoStatus{Failures: v.Fails}
	if v.LockedUntil > 0 {
		out.LockedUntil = fromMs(v.LockedUntil)
	}
	if !out.LockedUntil.IsZero() && !now.Before(out.LockedUntil) && out.Failures >= sudoMaxFails {
		out.Failures = 0 // the lock ran out: a fresh count starts
	}
	out.NotAdmin = v.NotAdmin && v.NotAdminAt > 0 && now.Before(fromMs(v.NotAdminAt).Add(sudoNotAdminFor))
	return out
}

// holdSudo locks admin actions in memory for sudoLockFor, for when a wrong password could
// not be counted durably: the counter never fails open, even for callers that drop the error.
func (s *Service) holdSudo(now time.Time) {
	s.sudoHoldUntil.Store(ms(now.Add(sudoLockFor)))
}

// sudoState is the wrong-password counter, lockout and not-admin flag. If the setting can't
// be read it returns the error together with a status locked for sudoLockFor, so it fails
// closed.
func (s *Service) sudoState(ctx context.Context) (app.SudoStatus, error) {
	now := s.d.Now()
	v, err := s.loadSudo(ctx)
	if err != nil {
		return app.SudoStatus{Failures: sudoMaxFails, LockedUntil: now.Add(sudoLockFor)}, err
	}
	out := v.view(now)
	if h := s.sudoHoldUntil.Load(); h > 0 && fromMs(h).After(out.LockedUntil) && now.Before(fromMs(h)) {
		out.LockedUntil = fromMs(h)
	}
	return out, nil
}

// SudoStatus is the wrong-password counter and lockout (PL-36). A read error reports locked.
func (s *Service) SudoStatus() app.SudoStatus {
	st, err := s.sudoState(context.Background())
	if err != nil {
		s.log.Error("actions.sudo_state", "err", err)
	}
	return st
}
