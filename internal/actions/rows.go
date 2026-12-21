package actions

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"maccommander/internal/policy"
)

// querier is *sql.DB or *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

type approvalRow struct {
	ID, ProposalID, Kind, State, Title, Rationale string
	Proposer, ProposerRef, SessionID, RunID       string
	IncidentID, OriginChannel                     string
	Unattended                                    bool
	CardRev                                       int
	Version                                       int64
	CreatedAt, ExpiresAt                          int64
	AnsweredAt                                    int64 // 0: not answered
	AnsweredVia, AnsweredBy                       string
	DoneAt                                        int64
	Items                                         []*itemRow
}

type itemRow struct {
	Idx          int
	Action       string
	ActionJSON   []byte
	Hash         []byte
	Tier         string
	LocalOnly    bool
	Privileged   bool
	DecisionJSON []byte
	ImpactBytes  int64
	State        string
	AnswerJSON   []byte
	Version      int64
	UpdatedAt    int64
	DisplayJSON  []byte
	Reason       string
	UndoOf       string

	// decoded
	a    policy.Action
	aerr error
	dec  policy.Decision
	disp Display
	j    *journalRow
}

type journalRow struct {
	ID, ApprovalID string
	ItemIdx        int // -1: no approval
	Action         string
	ActionJSON     []byte
	Hash           []byte
	State          string
	Step           int
	Approver       string
	RuleID, RunID  string
	Automatic      bool
	IsKill         bool
	DryRun         bool
	ImpactBytes    int64
	CreatedAt      int64
	StartedAt      int64
	FinishedAt     int64
	ResultJSON     []byte
	UndoJSON       []byte
	UndoState      string
	UndoValidUntil int64
	ProposerJSON   []byte
	Reason, UndoOf string
	DisplayJSON    []byte
}

var errNotFound = errors.New("actions: not found")

const approvalCols = `id, COALESCE(proposal_id,''), kind, state, title, COALESCE(rationale,''), proposer,
	COALESCE(proposer_ref,''), COALESCE(session_id,''), COALESCE(run_id,''), COALESCE(incident_id,''),
	COALESCE(origin_channel,''), unattended, card_rev, version, created_at, expires_at, COALESCE(answered_at,0),
	COALESCE(answered_via,''), COALESCE(answered_by,''), COALESCE(done_at,0)`

func scanApproval(sc interface{ Scan(...any) error }) (*approvalRow, error) {
	var r approvalRow
	var un int
	err := sc.Scan(&r.ID, &r.ProposalID, &r.Kind, &r.State, &r.Title, &r.Rationale, &r.Proposer, &r.ProposerRef,
		&r.SessionID, &r.RunID, &r.IncidentID, &r.OriginChannel, &un, &r.CardRev, &r.Version, &r.CreatedAt,
		&r.ExpiresAt, &r.AnsweredAt, &r.AnsweredVia, &r.AnsweredBy, &r.DoneAt)
	if err != nil {
		return nil, err
	}
	r.Unattended = un == 1
	return &r, nil
}

const itemCols = `idx, action, COALESCE(action_json,''), action_hash, tier, local_only, privileged, decision_json,
	impact_bytes, state, COALESCE(answer_json,''), version, updated_at, COALESCE(display_json,''),
	COALESCE(reason,''), COALESCE(undo_of,'')`

func scanItem(sc interface{ Scan(...any) error }) (*itemRow, error) {
	var it itemRow
	var lo, pr int
	var aj, dj, ans, disp string
	err := sc.Scan(&it.Idx, &it.Action, &aj, &it.Hash, &it.Tier, &lo, &pr, &dj, &it.ImpactBytes, &it.State, &ans,
		&it.Version, &it.UpdatedAt, &disp, &it.Reason, &it.UndoOf)
	if err != nil {
		return nil, err
	}
	it.LocalOnly, it.Privileged = lo == 1, pr == 1
	it.ActionJSON, it.DecisionJSON, it.AnswerJSON, it.DisplayJSON = bytesOrNil(aj), []byte(dj), bytesOrNil(ans), bytesOrNil(disp)
	if it.ActionJSON != nil {
		it.a, it.aerr = decodeAction(it.ActionJSON)
	} else {
		it.aerr = errors.New("actions: action_json was cleared")
		it.a = policy.Action{Name: it.Action}
	}
	it.dec = decodeDecision(it.DecisionJSON)
	it.disp = decodeDisplay(it.DisplayJSON)
	return &it, nil
}

const journalCols = `id, COALESCE(approval_id,''), COALESCE(item_idx,-1), action, COALESCE(action_json,''), action_hash,
	state, step, approver, COALESCE(rule_id,''), COALESCE(run_id,''), automatic, is_kill, dry_run, impact_bytes,
	created_at, COALESCE(started_at,0), COALESCE(finished_at,0), COALESCE(result_json,''), COALESCE(undo_json,''),
	undo_state, COALESCE(undo_valid_until,0), COALESCE(proposer_json,''), COALESCE(reason,''), COALESCE(undo_of,''),
	COALESCE(display_json,'')`

func scanJournal(sc interface{ Scan(...any) error }) (*journalRow, error) {
	var j journalRow
	var auto, kill, dry int
	var aj, res, undo, prop, disp string
	err := sc.Scan(&j.ID, &j.ApprovalID, &j.ItemIdx, &j.Action, &aj, &j.Hash, &j.State, &j.Step, &j.Approver,
		&j.RuleID, &j.RunID, &auto, &kill, &dry, &j.ImpactBytes, &j.CreatedAt, &j.StartedAt, &j.FinishedAt, &res,
		&undo, &j.UndoState, &j.UndoValidUntil, &prop, &j.Reason, &j.UndoOf, &disp)
	if err != nil {
		return nil, err
	}
	j.Automatic, j.IsKill, j.DryRun = auto == 1, kill == 1, dry == 1
	j.ActionJSON, j.ResultJSON, j.UndoJSON = bytesOrNil(aj), bytesOrNil(res), bytesOrNil(undo)
	j.ProposerJSON, j.DisplayJSON = bytesOrNil(prop), bytesOrNil(disp)
	return &j, nil
}

func bytesOrNil(s string) []byte {
	if s == "" {
		return nil
	}
	return []byte(s)
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// loadApproval reads an approval with its items and their journal rows.
func loadApproval(ctx context.Context, q querier, id string) (*approvalRow, error) {
	ap, err := scanApproval(q.QueryRowContext(ctx, "SELECT "+approvalCols+" FROM approvals WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, "SELECT "+itemCols+" FROM approval_items WHERE approval_id = ? ORDER BY idx", id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		ap.Items = append(ap.Items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	jrows, err := q.QueryContext(ctx, "SELECT "+journalCols+" FROM journal WHERE approval_id = ?", id)
	if err != nil {
		return nil, err
	}
	defer jrows.Close()
	for jrows.Next() {
		j, err := scanJournal(jrows)
		if err != nil {
			return nil, err
		}
		for _, it := range ap.Items {
			if it.Idx == j.ItemIdx {
				it.j = j
			}
		}
	}
	return ap, jrows.Err()
}

func loadJournal(ctx context.Context, q querier, id string) (*journalRow, error) {
	j, err := scanJournal(q.QueryRowContext(ctx, "SELECT "+journalCols+" FROM journal WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	return j, err
}

func (ap *approvalRow) item(idx int) *itemRow {
	for _, it := range ap.Items {
		if it.Idx == idx {
			return it
		}
	}
	return nil
}

func (ap *approvalRow) privileged() bool {
	for _, it := range ap.Items {
		if it.Privileged {
			return true
		}
	}
	return false
}

func (ap *approvalRow) pendingIdx() []int {
	var out []int
	for _, it := range ap.Items {
		if it.State == string(policy.ItemPending) {
			out = append(out, it.Idx)
		}
	}
	return out
}

// policyApproval is what CheckAnswer looks at.
func (ap *approvalRow) policyApproval() policy.Approval {
	pa := policy.Approval{ID: ap.ID, State: policy.ApprovalState(ap.State), CardRev: ap.CardRev,
		CreatedAt: fromMs(ap.CreatedAt), ExpiresAt: fromMs(ap.ExpiresAt), Version: ap.Version}
	for _, it := range ap.Items {
		var h [32]byte
		copy(h[:], it.Hash)
		pa.Items = append(pa.Items, policy.ApprovalItem{Index: it.Idx, Action: it.Action, ActionHash: h,
			Tier: it.a.Tier, Flags: it.a.Flags, Decision: it.dec, State: policy.ItemState(it.State), ImpactBytes: it.a.Impact.Bytes})
	}
	return pa
}

// proposer rebuilds the Proposer of an approval.
func (ap *approvalRow) proposer() policy.Proposer {
	p := policy.Proposer{Kind: parseProposerKind(ap.Proposer), SessionID: ap.SessionID, RunID: ap.RunID, Unattended: ap.Unattended}
	switch p.Kind {
	case policy.ByPlaybook:
		p.PlaybookID = ap.ProposerRef
	case policy.ByRule:
		p.RuleID = ap.ProposerRef
	}
	if ch, ok := policy.ParseChannel(ap.OriginChannel); ok {
		p.Channel = ch
	}
	return p
}

func isPrivilegedName(name string) bool { return strings.HasPrefix(name, "privileged_run.") }
