-- 0009_m4: columns the executor (internal/actions) needs on top of data.md §3.5.
-- Forward-only. Every column is nullable, so rows written before M4 stay valid.

-- What each card item shows (actions.Display: label, identity, detail, argv, privileged argv,
-- impact, sanitized untrusted names). Daemon-composed, never parsed for decisions.
ALTER TABLE approval_items ADD COLUMN display_json TEXT CHECK (display_json IS NULL OR json_valid(display_json));
-- Why an item ended without running: EXPIRED, SUPERSEDED, CANCELLED, STALE_*, a refusal code.
ALTER TABLE approval_items ADD COLUMN reason TEXT;
-- The journal row (act_…) this item undoes (policy.md §7), so it is marked used once done.
ALTER TABLE approval_items ADD COLUMN undo_of TEXT;

-- Who answered first: dashboard session id or Discord user id.
ALTER TABLE approvals ADD COLUMN answered_by TEXT;

-- The exact Proposer (kind, session, run, rule, channel), so rows without an approval can be
-- re-checked after a restart (§4.5, §4.6) and their results delivered to the right session.
ALTER TABLE journal ADD COLUMN proposer_json TEXT CHECK (proposer_json IS NULL OR json_valid(proposer_json));
-- The STALE_* / failure / interruption reason code.
ALTER TABLE journal ADD COLUMN reason TEXT;
-- The journal row this action undoes.
ALTER TABLE journal ADD COLUMN undo_of TEXT;
-- The item's display, for rows without an approval card (activity, audit, undo).
ALTER TABLE journal ADD COLUMN display_json TEXT CHECK (display_json IS NULL OR json_valid(display_json));

CREATE INDEX journal_undo_of ON journal (undo_of) WHERE undo_of IS NOT NULL;
CREATE INDEX approval_items_hash ON approval_items (action_hash) WHERE state = 'pending';
