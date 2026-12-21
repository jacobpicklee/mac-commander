package actions

import (
	"context"
	"errors"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/policy"
)

// Undo proposes the inverse of a finished journal row as an owner proposal (policy.md §7).
// It goes through Decide like any other proposal, so a pause or a now-protected target still
// stops it. The row is marked used once the inverse is done.
func (s *Service) Undo(ctx context.Context, journalID string, by app.Actor) (app.ProposeResult, error) {
	jr, err := loadJournal(ctx, s.d.DB.R, journalID)
	if errors.Is(err, errNotFound) {
		return app.ProposeResult{}, errf("not_found", "", "No action %s.", journalID)
	}
	if err != nil {
		return app.ProposeResult{}, err
	}
	switch {
	case jr.UndoState == "used":
		return app.ProposeResult{}, errf("already_undone", "", "That action was already undone.")
	case jr.State != "done" || jr.DryRun || jr.UndoState != "available":
		return app.ProposeResult{}, errf("undo_unavailable", "", "That action can't be undone.")
	case jr.UndoValidUntil > 0 && ms(s.d.Now()) >= jr.UndoValidUntil:
		_, _ = s.d.DB.W.ExecContext(ctx, "UPDATE journal SET undo_state = 'expired' WHERE id = ? AND undo_state = 'available'", jr.ID)
		return app.ProposeResult{}, errf("undo_unavailable", "", "The undo window for that action has passed.")
	}
	u, err := decodeUndo(jr.UndoJSON)
	if err != nil || u == nil || u.Inverse == nil || u.Kind == policy.UndoNone {
		return app.ProposeResult{}, errf("undo_unavailable", "", "That action can't be undone.")
	}
	// One undo at a time: an inverse already waiting or running blocks a second.
	var open int
	if err := s.d.DB.R.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM journal WHERE undo_of = ?1 AND state IN ('approved','started')) +
		(SELECT COUNT(*) FROM approval_items ai JOIN approvals a ON a.id = ai.approval_id
			WHERE ai.undo_of = ?1 AND ai.state = 'pending' AND a.state = 'pending')`, jr.ID).Scan(&open); err != nil {
		return app.ProposeResult{}, err
	}
	if open > 0 {
		return app.ProposeResult{}, errf("invalid_state", "", "An undo of that action is already in progress.")
	}
	inv := u.Inverse
	s.audit(ctx, audit.Record{Kind: "undo", Proposer: "owner", Channel: channelName(by.Channel), Action: inv.Name,
		ActionHash: inv.Hash[:], JournalID: jr.ID, Outcome: "proposed", Params: inv.Params,
		Undo: encodeUndo(u)})
	req := app.ProposeRequest{
		Items:    []app.ProposedItem{{Name: inv.Name, Params: inv.Params}},
		Proposer: policy.Proposer{Kind: policy.ByOwner, Channel: by.Channel, Confirmed: by.Channel == policy.Dashboard},
		Actor:    by,
	}
	return s.propose(ctx, req, proposeOpts{undoOf: jr.ID})
}
