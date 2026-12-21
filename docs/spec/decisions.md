# Decision log

`docs/SPEC.md` is now v0.2 and is authoritative. Where a companion doc in `docs/spec/` disagrees with it or with this list, the companion doc must change. Each decision below settles a conflict found between two or more companion docs.

- **U1: Ids.** Always name it `approval_id` (never `approval`, `request_id` or `approvalId` in JSON). Ids are ULIDs with a prefix: `apr_`, `inc_`, `run_`, `dlg_`, `rule_`. Incidents show as `INC-0042` to people; `inc_<ULID>` is internal. Accessibility element refs are `e<n>`.
- **U2: Messages to Claude.** Facts from the daemon (approval results, timeouts, incident changes) reach Claude as `<commander_event kind="...">…</commander_event>`. The owner's text arrives as `<owner_message channel="dashboard|discord">…</owner_message>`. Both tags are reserved, and any occurrence inside tool output or untrusted text is escaped. Remove every `[commander:` / `[commander:event]` prefix.
- **U3: Tier "T1-read".** `ui_windows`, `ui_tree`, `ui_screenshot` and `dialog_list` are T1-read. They run freely in sessions the owner started (chat, `/diagnose`) and need approval in unattended sessions (triage, digest). Don't call it "T1 (read)" or use a separate `owner_session` flag name in prose; the policy input can still carry whether the session is owner-started.
- **U4: Caches.** The Homebrew cache (`brew cleanup`) is T1, and its card lists any old versions it also removes. Language and build caches (npm, pnpm, yarn, bun, pip, uv, cargo, cargo-xwin, Go) are T2 and are refused while a protected build is running. A new storage category `app_leftovers` (data of uninstalled apps: Sims 4 Packs, Steam library, old JetBrains/Spotify/Firefox caches) is T2 and confirmed item by item.
- **U5: Local-only.** The local-only list is defined in code, and config can only add to it (`policy.local_only_extra`). It contains: `shell_exec`; `power` restart, shutdown and logout; every privileged action; deleting more than 20 GB in a day; disabling startup items Commander didn't create; overriding the protected set. "Local" means any authenticated dashboard session, whether reached on loopback or through Tailscale. An optional setting `policy.local_only_loopback = true` restricts it to loopback.
- **U6: Rules from Discord, Autopilot.** "Always allow…" pressed in Discord creates only an exact-match rule that expires in **7 days** and posts a notice in the dashboard. Rules created in the dashboard default to a 30-day expiry, which the owner can change. Autopilot can be turned on only from the dashboard; Discord `/mode` switches only between Observe and Assist.
- **U7: Discord library.** A small hand-rolled gateway client on `github.com/coder/websocket`, not discordgo. The bot needs Manage Channels to create its own channel `#mac-commander` (there is no category).
- **U8: Power actions.** `power` restart, shutdown and logout are T2 and local-only. The card lists the protected processes that will stop, and approving it counts as the one-time protected override.
- **U9: Privileged allowlist and system_set.** `quarantine_restore` is in the privileged allowlist. `system_set` has no sleep or power settings.
- **U10: Stop.** Stop sends the `interrupt` control request, then SIGINT, then SIGKILL if the turn hasn't ended. An action already running finishes; nothing queued after it runs.
- **U11: Pause and Deny.** Pause blocks every new Claude run, chat included. Deny works from every channel, even while paused.
- **U12: Protected set.** All of `~/.t3/**` and `~/.compainy/**`. Worktrees are at `~/.t3/worktrees/<project>/<worktree>`. Ancestors rule: the app or shell that started a protected process is protected too. Installed builds are linked by plist `ProgramArguments`, or a script the plist runs (for example compAIny's `start.sh`), naming a project path, or by binary hash; a match by name only is confirmed once by the owner. Remove any wow-addons / Battle.net / WoW AddOns example: wow-addons installs on a Windows PC, so nothing on this Mac depends on it. Refresh: poll every 30 s plus kqueue `NOTE_EXIT` on protected PIDs (process-start events would need the Endpoint Security entitlement).
- **U13: Topology.** Two bundles, `Commander.app` (`com.maccommander.helper`) and `commanderd.app` (`com.maccommander.commanderd`), each with its own LaunchAgent; neither starts the other. Signing: a self-signed code-signing certificate (D10 decided). No root daemon; sudo only on demand.
- **U14: Full Disk Access.** FDA is inherited by child processes, so the sensitive-path denylist is enforced in code by every file-reading tool. M0 tests spawning `claude` without inheriting the grant.
- **U15: Discord config.** Keys: `guild_id`, `channel` (name), `digest_time`, `catchup_max_age` (default `30m`), `screenshots`, `max_per_hour`. The channel id is learned at bootstrap and stored in state, not config. `dashboard.public_url` is used in links. There is no `alerts_channel` or `chat_channel`.
- **U16: Passphrase hashing.** Argon2id with m = 12 MiB, t = 3, p = 1.
- **U17: Incident ids.** As in U1.
- **U18: Notebook.** Claude may write notebook entries without approval; they are marked unreviewed until the owner looks at them.
- **U19: Observe mode.** Nothing runs on its own and rules never fire, but the owner can still approve a card.
- **U20: Section references.** Cite SPEC requirement ids (for example DSC-08) rather than SPEC section numbers where possible; SPEC v0.2 added §6.7 entries, §7.4 and §17, and renumbered nothing else.

## Round 2 (from the data.md review)

- **U21: data.md is canonical for stored names.** It owns table and column names and the id-prefix table.
  - `journal` holds what ran and how to undo it. Its ids are `act_`.
  - `audit` holds every call, with the payload columns folded into the row. There is no `audit_fields` table. Audit ids are derived, not stored.
  - Dialog rules and rule proposals are `rules` rows. Proposals have `status = 'proposed'` and a `rule_` id. There is no `rp_` or `und_` prefix.
  - Notebook ids are `mem_`.
  - Quarantine uses `qtn_<ULID>` as its id and `q_<utc>_<hex>` as the folder name, in policy.md's mirrored layout.
  - `approvals.state` uses policy.md's states. `discord_cards.state` is derived from the approval.
  - JSON columns end in `_json`.
  - `discord_seen` is the only catch-up cursor.
- **U22: Limits.** `[brain.limits] open_proposals_per_run = 5` and `batch_items = 25`.
- **U23: Notebook.** Each entry is at most 600 characters, up to 200 entries and 32 KB in total. The JSON field is `reviewed`, not `approved`.
- **U24: Add-only `_extra` keys.** `policy.local_only_extra`, `policy.sensitive_paths_extra` and `helper.screenshot_exclude_extra`. The built-in lists live in code. The old name `local_only_actions` is not accepted.
- **U25: `shell_exec` output in the audit log.** Full output, up to 1 MiB, is kept for 30 days. After that only the first 4 KiB, the last 1 KiB and a sha256 remain.
- **U26: Audit anchors.** They are stored in `~/Library/Application Support/MacCommander/audit-anchors.log`. `make uninstall` keeps the data folder; `make purge` removes it.
- **U27: Screenshots.** The tool's `max_px` defaults to 1280, with a range of 320 to 1280. `max_bytes` defaults to 400,000. The helper's own hard caps are 2560 px and 1 MB.
- **U28: Dashboard storage.** The passphrase hash is kept in the Keychain. For `ui.theme`, the config value wins over localStorage.
- **U29: Database size.** NFR-10 is ≤ 150 MB with default retention. The page cache is 2 MiB for the writer plus 1 MiB for readers. M0 measures the real audit rate.
- **U30: SQLite driver.** `mattn/go-sqlite3`. The daemon uses cgo for libproc anyway.
- **U31: Tiers for sleep and startup items.** `power sleep` is T2: it is not local-only, but no rule may run it while protected processes are running. `startup_enable` is T1 only for re-enabling an item Commander itself disabled; otherwise it is T2.
- **U32: Quarantine size.** Quarantine is never purged automatically. An insight appears when it passes 5 GB.
- **U33: Discord controls.** Local-only cards in Discord keep a Deny button. Rules created from Discord are revoked in the dashboard.
- **U34: Startup mode.** `general.autonomy` sets the mode at start and accepts only `observe` or `assist`. The live mode is kept in `settings`.
- **U35: Run folders.** Folders under `AS/brain/run/` are swept when the daemon starts. `AS/brain/run` and caches are excluded from Time Machine; the database and its backups are not.
- **U36: Cache tiers in tools.md.** The pip cache is T2 (U4). cargo-xwin belongs to `pkg_cargo`. Protected reason codes use policy.md §2.2 names verbatim.
