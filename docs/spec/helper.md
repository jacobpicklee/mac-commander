# Commander.app (the helper): packaging, TCC, protocol and operations

> **Status:** **Shelved** 2026-12-21 (decisions.md U37). Kept for reference. Nothing here is built in v1. App quit, force quit and Trash moves are done by `commanderd` through cgo instead (SPEC §4.1).
> Draft v0.1 · 2026-12-21
> **Companion to:** [`../SPEC.md`](../SPEC.md). Refines §4.1, §6.6, §10.2 and the M0 spikes S2 and S3. SPEC.md wins if the two disagree, except where "Notes for the spec owner" (last section) says otherwise.
> **Requirement IDs:** `HP-` process model · `RPC-` protocol · `DW-` dialog watcher · `SAFE-` acting safely · `SHOT-` screenshots · `MEM-` memory · `PKG-` packaging · `OPS-` install and operations. Master IDs (UI-, SEC-, NFR-, POL-) are cited where refined.

---

## 0. Summary of decisions

| # | Decision | Section |
|---|---|---|
| 1 | Two separate signed bundles with two bundle IDs: `Commander.app` (helper, holds Accessibility and Screen Recording) and `commanderd.app` (the Go daemon wrapped in a bundle, holds Full Disk Access). The grants are never shared between them. | §1.5 |
| 2 | Both are started by **launchd LaunchAgents** that you install with a script, not by `SMAppService` and not by each other. The helper's plist uses `Program` plus `LimitLoadToSessionType = Aqua`, the same pattern AltTab uses on this Mac. | §1.5 |
| 3 | The helper **listens** on a Unix socket in `~/Library/Application Support/MacCommander/`. `commanderd` connects. Both sides check the peer's UID and code signature. | §2 |
| 4 | Newline-delimited JSON-RPC 2.0. Large blobs (screenshots) go through files, not through the socket. | §2.3 |
| 5 | Dialogs are found with one `AXObserver` per app, with sheet and destroy notifications registered **on each window**. Apple system UI agents are notify-only. | §3 |
| 6 | Signing identity for v1: a **self-signed code-signing certificate** (no valid identity exists on this Mac today). Ad-hoc is allowed only for throwaway experiments. | §7.3 |
| 7 | No notarization. Nothing is distributed, and nothing carries a quarantine flag. | §7.6 |
| 8 | **macOS 27.3 changed the permission model** (Accessibility and Screen Recording are now under "System & App Protection Override", and the old prompt call no longer prompts). SPEC §10.2 describes the old model. M0 S2 must be re-scoped around it. | §1.3, §9, §10 |

---

## 1. Process model and launch topology

### 1.1 What is on this Mac (checked 2026-12-21, read-only)

| Item | Value | Consequence |
|---|---|---|
| macOS | 27.3 (26C62), arm64 | The new TCC model of 27.3 applies (§1.3). |
| Toolchain | Command Line Tools only, **no Xcode**. Swift 5.10, SDK `MacOSX14.4.sdk` (older SDKs also present) | Build with `swift build` and `swiftc`. Only APIs up to macOS 14 are visible at compile time (`SCScreenshotManager.captureImage(contentFilter:configuration:)` is 14.0, `SMAppService` is 13.0). Newer ScreenCaptureKit calls would need a newer SDK. |
| Code-signing identities | **0** (`security find-identity -p codesigning` lists none, valid or not) | D10 is decided: a **self-signed code-signing certificate** (SEC-01). An Apple Development certificate would need Xcode and an Apple ID, neither of which is here (§7.3). |
| SIP | enabled | Normal. |
| FileVault | off | Auto-login is set (a value exists for `autoLoginUser`), so LaunchAgents start after a reboot without anyone typing a password. **Turning FileVault on disables auto-login**, and then neither agent starts until you log in. |
| Display | one 4K display, online | `SCShareableContent.displays` is non-empty. A headless Mac mini with no display would have no capture surface (**Verify in M0** only if you ever run it headless). |
| Existing agents | `com.compainy.server`, `com.t3tools.t3code.service`, `local.file-server`, `com.lwouis.alt-tab-macos` | See §8.1 for how they compare. The AltTab plist points at an app that is no longer in `/Applications` (stale). |
| `footprint`, `vmmap`, `leaks`, `sample` | present | Used for §6. |
| `notarytool`, `stapler` | present, but no Developer ID exists | Not used (§7.6). |

### 1.2 How TCC attributes a grant (model, and what is certain)

TCC grants are stored per **client**, and each client is either a bundle ID or an absolute path. For a bundle-ID client, tccd also stores a **code requirement** (`csreq`) and a later request is matched by evaluating that requirement against the requesting code. So a grant follows the **code signature identity**, not the file location, for bundle clients. Path clients (bare binaries) are matched by path.

Two separate questions decide whether a grant applies:

1. **Which code is the client?** For most services TCC walks from the requesting process up to its *responsible* process. A process started directly by launchd is its own responsible process. A child started with `posix_spawn` or `fork`/`exec` by another process normally inherits that parent's responsibility, unless the parent starts it with the "disclaim" spawn attribute. A process started through LaunchServices (`open`, `NSWorkspace`) becomes responsible for itself. Source: Apple DTS posts on "responsible process vs responsible code" (developer.apple.com/forums/thread/731504 and /751802), and the Qt write-up "The curious case of the responsible process". **Not certain for 27.3: Verify in M0.**
2. **Does the stored requirement match?** With a stable signing identity the requirement is `identifier "<bundle id>" and certificate leaf = H"<cert hash>"` (self-signed) or `... and anchor apple generic and certificate leaf[subject.OU] = "<team>"` (Apple Development). Both survive a rebuild. An **ad-hoc** signature has no certificate, so its requirement is the build's `cdhash`. Every rebuild produces a new `cdhash`, the stored requirement no longer matches, and the entry in System Settings can still look switched on while the API says "not trusted". That is the failure SEC-01 warns about.

DTS advice for LaunchAgents: if the agent is installed with `SMAppService`, the app that registered it is the responsible code. Otherwise the plist should carry `AssociatedBundleIdentifiers`. This matters only for a **bare** tool inside an app, which is not our layout, because each of our executables is itself the main executable of a signed bundle.

### 1.3 What changed in macOS 27.3 (SPEC §10.2 predates this)

From Apple's developer news post of 2026-11-16 ("Updates to Device Control and Data Access, and Full Disk Access in macOS") and the 27.3 forum threads (860570, 860768, 859368, 857997). All of it is **Verify in M0**, because the entitlement details were still "available soon" and the threads report bugs.

| Before (27.2 and earlier) | 27.3 |
|---|---|
| One switch, "Device Control and Data Access" (screen recording, keyboard monitoring, controlling other apps) | Split in two: **System & App Protection Override** (apps that automate other apps or act on data they hold) and **Accessibility** (assistive technologies only, gated by an Apple entitlement) |
| Grant by toggling a switch | One flow: pick the app from a list. Full override passes through a series of warning screens. **Per-app scope** ("Choose Apps") and **ask every time** are available. A **menu-bar indicator** shows while an app controls another app through the override. |
| `AXIsProcessTrustedWithOptions(prompt: true)` shows an alert and adds the app to the list | Reported to show **no alert and not add the app** on 27.3 betas and the RC. `CGRequestPostEventAccess()` is reported to add the app under "Recently Requested" in the `+` menu. |
| Full Disk Access: toggle | Warning screen and per-item acknowledgement. Access can be scoped to **folders**. Existing grants carry over. |
| "Known apps" | Apple says popular apps keep the old experience without an entitlement. How an app becomes "known" is not documented. A personal self-signed app is almost certainly not "known". |

What this means for Commander:

- Commander is an **automation** tool, so it falls in System & App Protection Override, not in the assistive-technology Accessibility entitlement. Do not apply for that entitlement.
- It needs the **full override** for the helper. A per-app scope ("Choose Apps") would limit the helper to apps chosen in advance. That defeats the purpose of a general dialog watcher. The reported `CGEventTap` problem with scoped grants is a further reason.
- "Ask every time" must be **off** for Commander, or unattended dialog handling will block on a consent screen. Commander never answers that screen (§4.1).
- The transparency indicator will show in the menu bar whenever the helper controls another app. It is not a defect. Document it for the owner.
- Whether **read-only** AX use (`AXObserver`, reading trees) falls under the override or only actions do is unknown. **Verify in M0** (V-05).
- Whether Screen Recording is still its own pane is unknown (the 9to5Mac write-up lists it under the old combined toggle only). The helper therefore asks the OS for each capability separately and reports each state (`system.permissions`, §2.7).

### 1.4 Which binary needs which grant

| Capability | Needed by | TCC service (27.3 name, to confirm) | How the status is read, without prompting |
|---|---|---|---|
| Read the AX tree, `AXObserver`, `AXPress`, set values | `Commander.app` | Accessibility or System & App Protection Override (**V-05**) | `AXIsProcessTrusted()` plus a real probe: `AXUIElementCopyAttributeValue(systemWide, kAXFocusedApplicationAttribute)` must not return `kAXErrorAPIDisabled` (forum 794253 reports `AXIsProcessTrusted()` true while calls still fail) |
| Synthetic keyboard and mouse events (`CGEventPost`) | `Commander.app` | PostEvent, listed under the override on 27.3 | `CGPreflightPostEventAccess()` |
| Screenshots (ScreenCaptureKit) | `Commander.app` | Screen & System Audio Recording | `CGPreflightScreenCaptureAccess()` (never `SCShareableContent` on a timer, because it can trigger the prompt) |
| Window titles of other apps from `CGWindowListCopyWindowInfo` | `Commander.app` | Screen Recording | Present or absent `kCGWindowName` for a known foreign window |
| Scan Mail, Messages, Safari, TCC-protected folders; some logs | `commanderd` | Full Disk Access | `open(2)` then `close(2)` on `~/Library/Application Support/com.apple.TCC/TCC.db`. `EPERM` means no grant. **The file is never read.** |
| List and remove login items through System Events | `Commander.app` (decision, see below) | Automation (System Events) | `AEDeterminePermissionToAutomateTarget(..., askUserIfNeeded: false)`. `-1743` means denied, `-600` means System Events is not running (report "unknown"). |
| Wi-Fi network name (optional) | `Commander.app` | Location | `CLLocationManager.authorizationStatus` (only if the feature is enabled) |
| Move files to the Trash | `Commander.app` | none (own user's files) | n/a |

**Decision on Automation (refines SPEC §10.2, which says "commanderd or Commander.app").** The helper owns it. Reasons: Apple Events consent is per sending client and needs `NSAppleEventsUsageDescription` in the sender's `Info.plist`; the helper is the one binary that is allowed to touch other apps; and `commanderd` should stay free of "control other apps" grants. The helper runs a fixed `osascript -l JavaScript` script as a short-lived **child**, which inherits the helper's responsibility, so there is no resident AppleScript framework in the helper (this is **V-12**: confirm the prompt names the helper).

**Full Disk Access is inherited by everything `commanderd` spawns** (`du`, `mdls`, `brew`, `shell_exec`, and the `claude` CLI itself) unless the child is started with the disclaim attribute. TCC is therefore not a second line of defense for sensitive paths. As SPEC §10.1 and U14 require, **every file-reading tool in `commanderd` enforces the sensitive-path denylist in code** (`storage_scan`, `files_find`, `shell_readonly`, `shell_exec`, `crash_read`, and any argv path they take); nothing may rely on the grant being absent. For the `claude` child specifically, M0 should test `posix_spawn` with `responsibility_spawnattrs_setdisclaim` (a private libSystem call used by the Qt write-up). Go's `os/exec` cannot set it, so it needs a small cgo shim. **V-09.**

### 1.5 Topologies compared

| | **A. `SMAppService.mainApp` login item** (SPEC §4.1) | **B. LaunchAgent, `Program` = app binary, Aqua** (recommended) | **C. LaunchAgent running `open -a`** | **D. `commanderd` spawns the helper** |
|---|---|---|---|---|
| Started by | launchd via the background-task manager at login | launchd at login | launchd, then LaunchServices | the daemon |
| Responsible process | helper itself | helper itself (it is a launchd job) | helper itself (LaunchServices launches it) | **`commanderd`**, unless disclaimed or launched through LaunchServices |
| Restart after a crash | none (a login item is not kept alive) | `KeepAlive` | none (`open` exits) | the daemon's code |
| Needs a registering app process | yes (`register()` runs inside a signed app) | no, scriptable with `launchctl bootstrap` | no | no |
| Appears in Login Items and Extensions | yes, with an Allow switch | yes, as a background item (**V-11**: confirm that an approval is not needed) | yes | no |
| Extra processes | none | none | a transient `open` | none |
| Where a TCC grant would land | helper | helper | helper | **wrong binary** for any check that follows responsibility |

**Decided (U13, SPEC §4.1): topology B for the helper, and the same kind of plist for `commanderd`.** Two bundles, each with its own LaunchAgent, and neither starts the other. It is scriptable, gets crash restarts, shows the same files the other agents on this Mac use, and keeps each executable its own responsible process. M0 V-02 and V-11 confirm it. Only if they show B has a problem that A does not (for example macOS 27.3 insists on an approval for hand-written plists and the owner finds that unacceptable) would the decision be reopened, with A plus a watchdog: `commanderd` relaunches the helper with `open -g -j <path>` (LaunchServices, so the helper stays responsible for itself) when the socket has been down for 20 s.

- **HP-01 [P0]** `Commander.app` (`com.maccommander.helper`) and `commanderd.app` (`com.maccommander.commanderd`) are separate bundles with separate bundle IDs and separate TCC entries. Neither holds a grant the other needs. This keeps §4.3's claim that "the part that holds TCC grants is small and easy to audit".
- **HP-02 [P0]** Each executable is started by its own launchd job. **No Commander process spawns another Commander process** except the helper's own short-lived `osascript` child (§1.4). Topology D is not allowed, because it attributes the helper's grants to the daemon.
- **HP-03 [P0]** `commanderd` is wrapped in a bundle because a bare Go executable is an unreliable Full Disk Access client on macOS 26 and 27. Forum reports say a plain binary may not appear in the pane, cannot always be added with `+` or by drag and drop, and a command-line helper inside an app was denied even when its path was listed (forum 806156, 756510, 804548). A bundle with its own `CFBundleIdentifier` is an ordinary app to System Settings. **V-08** compares both.
- **HP-04 [P0]** Neither the daemon nor the helper ever requests a grant for the other, and neither tries to grant itself anything. Consent screens are answered only by you.
- **HP-05 [P1]** `launchctl kickstart -k gui/$UID/<label>` is the only supported restart path. A bare `exit(0)` from either process means "stay stopped" because of `KeepAlive.SuccessfulExit = false`. A grant that needs a restart (Full Disk Access, and Screen Recording on some versions) is applied by exiting with code 75, which launchd treats as a crash and restarts.

**What M0 must prove for the topology** (details in §9): V-01 (a stable self-signed identity keeps all three grants across rebuilds, ad-hoc does not), V-02 (the grant lands on the helper under B, on the wrong binary under D), V-03 (it still works after a reboot with auto-login), V-04 (an in-place upgrade keeps grants), V-05 to V-07 (the 27.3 flows), V-08 (bundle versus bare binary for Full Disk Access).

---

## 2. JSON-RPC protocol

### 2.1 Transport

| Item | Value |
|---|---|
| Path | `~/Library/Application Support/MacCommander/helper.sock` (about 70 bytes, under the 104-byte `sun_path` limit) |
| Directory | `~/Library/Application Support/MacCommander/` mode `0700`, owned by you. Created by whichever process starts first. |
| Socket | `AF_UNIX`, `SOCK_STREAM`, mode `0600`, created by the helper with `umask(0077)` around `bind(2)`. The helper `unlink`s a stale file before binding and refuses to start if the path is a symlink or not owned by you. |
| Direction | The helper listens. `commanderd` connects. One client at a time. A second authenticated connection is accepted only after the first has closed (`busy` error otherwise). |
| Side directory for blobs | `~/Library/Application Support/MacCommander/tmp/` mode `0700`. Screenshots are written here (§5). `commanderd` deletes each file after reading it, and the helper sweeps files older than 10 minutes. |

### 2.2 Peer authentication (SEC, §10.1 row 3)

The check runs on `accept`, **before any byte is read**, on both sides. If any step fails the connection is closed and the failure is logged without the peer's data.

1. **Same user.** `getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED)` gives an `xucred`; `cr_uid` must equal `geteuid()`. (`getpeereid(3)` does the same.)
2. **Peer identity.** `getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN)` returns the peer's **audit token** (the constant exists in `<sys/un.h>` in the installed SDK). Use the token, not the PID from `LOCAL_PEERPID`, because a PID can be reused between the check and the use.
3. **Code signature.** Swift: `SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData], [], &code)`, then `SecCodeCheckValidityWithErrors(code, [], requirement, &err)`. Go (cgo, Security.framework): the same calls. The requirement is built at run time:

   ```
   identifier "<peer bundle id>" and certificate leaf = H"<sha1 of MY leaf certificate>"
   ```

   "My leaf certificate" is read from the process's own signature (`SecCodeCopySelf`, then `SecCodeCopySigningInformation` with `kSecCSSigningInformation`). The effect is "the peer was signed by the same key as I was, with the expected identifier". No hash has to be baked into the build, and rotating the key only needs both bundles rebuilt together. With an Apple Development identity use `anchor apple generic and certificate leaf[subject.OU] = "<own team id>"` instead, derived the same way.
4. **Ad-hoc builds** have no leaf certificate. They are accepted only when the environment variable `COMMANDER_ALLOW_ADHOC=1` is set in the launchd plist (dev only), and both sides then log a warning every minute. Release builds ignore the variable.
5. **Hardened runtime and library validation** make injecting code into either process hard for a same-user attacker. Neither process sets `disable-library-validation` or `allow-dyld-environment-variables`.

- **RPC-01 [P0]** The helper accepts a connection only from a peer that passes steps 1 to 3. `commanderd` accepts the helper's socket only after the same checks on the listener. The helper's `hello` response carries its own code-signing identifier so a mismatch is visible in the dashboard.
- **RPC-02 [P0]** The socket is the only way in. The helper opens no TCP port, registers no XPC service and no Apple Event handler, and reads no input from the environment or command line except `--version` and `--selftest`.

### 2.3 Framing and envelope

**Newline-delimited JSON** (one UTF-8 JSON object per line, `\n` terminator, no embedded raw newlines because JSON escapes them). Maximum line length **1 MiB**. A longer line closes the connection. JSON-RPC 2.0 shapes, with `"jsonrpc":"2.0"` omitted on the wire to save bytes (both sides accept it if present). Reasons for NDJSON over length-prefixing: trivial to read with `nc` and `jq` while debugging, and a Go `bufio.Scanner` and Swift `FileHandle` both handle it. Large payloads never use the socket (§5), so the length cap is not a limit in practice.

```jsonc
// request (client -> helper), id is an integer chosen by the client
{"id":7,"method":"apps.quit","params":{"target":{"bundle_id":"com.apple.TextEdit"},"wait_ms":5000},"deadline_ms":8000,"idem":"q_01j9..."}

// success
{"id":7,"result":{"status":"blocked_by_dialog","dialog":{"id":"dlg_01J9ZK3M8Q4V7T2XW5R6N0B1CD", "...":"..."}}}

// error
{"id":7,"error":{"code":-32009,"message":"unsaved changes","data":{"reason":"ax_edited","windows":[{"title":"Untitled","ref":"e12"}]}}}

// notification (helper -> client), no id, carries a sequence number
{"method":"dialog.appeared","params":{"seq":412,"epoch":1766300000123456,"dialog":{"id":"dlg_01J9ZK3M8Q4V7T2XW5R6N0B1CD","...":"..."}}}
```

- `deadline_ms` (optional) tells the helper how long the *client* will wait. The helper aborts long AX walks at that point and returns whatever it has, flagged `"truncated":true`, or `timeout` if it has nothing.
- `idem` (optional, string up to 64 chars) is an idempotency key. The helper keeps the last 64 keys and their results for 60 seconds. A repeated key returns the stored result without acting again. Mutating calls that the client might retry after a dropped connection **must** send one.
- `epoch` is the helper's process start time in microseconds. `seq` increases by one per notification within an epoch. A change of epoch, or a gap in `seq`, tells `commanderd` to resynchronize (§2.5).
- Times are integer milliseconds since the Unix epoch, named `*_ms`. Process start times are microseconds from `proc_bsdinfo` (`pbi_start_tvsec` and `pbi_start_tvusec`), named `start_us`. These are the same values `commanderd` reads from libproc for PRO-01 and §7.3 preconditions, so they compare directly.
- Rectangles are `[x, y, w, h]` in points, in the global top-left-origin display space.
- **Process identity**: `{"pid":731,"start_us":1766299000123456}`. Any method that acts on a process accepts `target` as either `{"bundle_id":"..."}` or a process identity (a bundle ID alone is rejected by acting methods if more than one process matches). If a `start_us` is given and does not match the live process, the call fails with `target_not_found`, so a reused PID is never hit.
- Everything that came from another app (window titles, dialog text, field values, file names) is **untrusted data**. The helper sets `"untrusted":true` on result objects that contain it, and `commanderd` moves those fields under `untrusted` before they reach Claude (SPEC §5.6).

### 2.4 Error codes

Standard JSON-RPC codes (`-32700` parse error, `-32600` invalid request, `-32601` method not found, `-32602` invalid params, `-32603` internal error) plus the following. `data.reason` carries a stable machine-readable string, and `message` is for logs.

| Code | Name | Meaning |
|---|---|---|
| -32001 | `not_trusted` | The Accessibility or override grant is missing, or the AX call failed with `kAXErrorAPIDisabled`. |
| -32002 | `screen_recording_denied` | Screen Recording is missing or has lapsed. The helper tracks whether it ever worked, so the daemon can say "needs re-confirmation" instead of "never granted". |
| -32003 | `secure_input` | Secure event input is on, or the target element is a secure text field. |
| -32004 | `screen_locked` | The screen is locked or the session is not active. |
| -32005 | `stale_ref` | The element ref expired (30 s), was never issued, or the element at that ref no longer matches what was read. |
| -32006 | `fingerprint_mismatch` | `dialogs.respond` found a different dialog than the one that was approved. |
| -32007 | `target_not_found` | The app, window, dialog or element does not exist, or the `start_us` check failed. |
| -32008 | `protected_target` | The helper's built-in last-line refusal (§4.2). Cannot be overridden by a `confirm`. |
| -32009 | `unsaved_changes` | `apps.quit` found unsaved documents and did not quit. |
| -32010 | `needs_confirmation` | The action would press a destructive button and the call carried no matching `confirm`. |
| -32011 | `ax_timeout` | The target app did not answer AX calls in time (it may be hung). Counts toward `app.unresponsive`. |
| -32012 | `unsupported` | The element or app does not support that action. `data.fallback` may suggest `ui.click`. |
| -32013 | `paused` | The kill switch is on (§4.4). Read-only methods still work. |
| -32014 | `too_large` | The result would exceed a size limit. `data.limit` says which. |
| -32015 | `timeout` | The helper's own deadline passed. |
| -32016 | `action_failed` | The OS call returned an error. `data.os_error` has the code. |
| -32017 | `busy` | Another client is connected, or another inspection of the same app is running. |
| -32018 | `version_mismatch` | `proto` in `hello` is not supported. |
| -32019 | `rate_limited` | More than 20 mutating calls in 10 s. A runaway-loop guard. |

### 2.5 Timeouts, reconnect, resynchronization

- **Client timeouts (`commanderd`)**: `ping` 2 s · `system.*` 2 s · `apps.running` 3 s · `apps.quit` `wait_ms` + 3 s · `apps.launch` 10 s · `ui.windows` 3 s · `ui.tree` 5 s · `ui.press`, `ui.set_value`, `ui.key`, `ui.click`, `ui.type` 4 s · `ui.screenshot` 8 s · `dialogs.*` 4 s · `files.trash` 30 s.
- **Heartbeat**: `commanderd` sends `ping` every 30 s when idle. Two missed pings (60 s) mark the helper "down", close and reconnect. Nothing is sent more often, to stay inside NFR-03.
- **Reconnect (`commanderd`)**: backoff 250 ms, doubling to 5 s, with jitter. A request that was in flight when the connection dropped fails locally with `helper_unavailable`. Calls that carried an `idem` key may be retried once after the next `hello`. Read-only calls may be retried freely. **Mutating calls without a key are never retried.**
- **Handshake**: the first message from the client is `hello`. Nothing else is served before it.
- **Resync**: after every (re)connect, and after any epoch change or gap in `seq`, `commanderd` calls `dialogs.list` and `apps.running` and diffs them against its state. The helper keeps the last 20 dialog records and the last 200 notifications in a small ring so a short outage loses nothing.
- **Back-pressure**: outbound queue limit 256 messages. When full, the helper coalesces `thermal.changed` and `app.*` (latest wins) and never drops `dialog.*` or `killswitch.pressed`.
- **Helper shutdown**: `helper.restart` (below) makes it flush, close the socket and exit with code 75 so launchd restarts it.

### 2.6 Common types

```jsonc
// Ids (U1): dialog ids are "dlg_<ULID>"; approval ids in `confirm` are "apr_<ULID>", always under the JSON key `approval_id`.
// Element ref: "e<N>", helper-wide counter, not reused within a process lifetime. Valid for 30 s from the read that issued it.
// The helper keeps {AXUIElement, pid, role, title_hash, path_hash, issued_ms} per ref, at most 2000 refs, pruned by a 5 s timer
// that exists only while the table is non-empty.
// Before every action it re-reads role, title/description and parent path and compares with the stored values, else -32005.

// App entry
{"bundle_id":"com.apple.TextEdit","name":"TextEdit","pid":731,"start_us":1766299000123456,
 "policy":"regular|accessory|prohibited","frontmost":false,"hidden":false,"active":false,
 "path":"/System/Applications/TextEdit.app"}

// Window entry
{"window_id":2204,"pid":731,"bundle_id":"com.apple.TextEdit","title":"Untitled","frame":[100,80,720,540],
 "layer":0,"on_screen":true,"minimized":false,"main":true,"modal":false,"ref":"e12","untrusted":true}
```

### 2.7 Methods

"Mut" means the method changes something and is therefore refused while paused (`paused`). "Lock" means it is refused while the screen is locked. Tiers are for orientation only. **The daemon's policy engine decides tiers, and the helper never decides policy.** Per SPEC §7.1 and U3, `ui.windows`, `ui.tree`, `ui.screenshot` and `dialogs.list` back the T1-read tools: free in sessions you start, approval in unattended ones. The helper serves them the same way in both cases.

| Method | Params | Result | Mut | Lock | Notes |
|---|---|---|---|---|---|
| `hello` | `{proto:1, client:"commanderd", version, boot_id}` | `{proto, helper:{version, build, pid, start_us, identifier}, os, grants:{...}, paused, locked, thermal, features:[...]}` | | | First call. `features` lists optional methods such as `system.login_items`. |
| `ping` | `{}` | `{now_ms, uptime_s, footprint_kb, ax_obs:n, refs:n, dialogs:n}` | | | `footprint_kb` is `ri_phys_footprint` from `proc_pid_rusage(getpid())`. Feeds the §6.4 "Self" detector. |
| `helper.restart` | `{reason}` | `{ok:true}` | ✓ | | Replies, then exits with code 75. |
| `system.permissions` | `{}` | `{accessibility:S, post_event:S, screen_recording:S, automation_system_events:S, location:S}` | | | `S` = `{state:"granted"\|"denied"\|"not_determined"\|"unknown", detail?, since_ms?}`. Never prompts. |
| `permissions.request` | `{kind:"accessibility"\|"post_event"\|"screen_recording"\|"automation_system_events"}` | `{prompted:bool, listed:bool, restart_required:bool}` | | | Calls the one API that registers the app in System Settings for that kind. One kind per call, never batched. Only you answer the screen that appears. Which API works on 27.3 is **V-06**. |
| `apps.running` | `{include_background:false}` | `{apps:[App]}` | | ✓ | From `NSWorkspace.runningApplications`. Does not touch AX. |
| `apps.quit` | `{target, wait_ms:5000, confirm?}` | `{status:"quit"\|"blocked_by_dialog"\|"timeout", dialog?, reports_unsaved, waited_ms}` | ✓ | ✓ | Graceful only (§4.3). Errors `unsaved_changes`, `protected_target`. |
| `apps.force_quit` | `{target, reason}` | `{status:"terminated", waited_ms}` | ✓ | | `NSRunningApplication.forceTerminate()`. `target` must carry `start_us`. |
| `apps.launch` | `{bundle_id \| path, hidden:true, activate:false}` | `{app:App}` | ✓ | | `NSWorkspace.openApplication(at:configuration:)`. `addsToRecentItems = false`. |
| `ui.windows` | `{target?, on_screen_only:true}` | `{windows:[Window]}` | | ✓ | AX plus `CGWindowListCopyWindowInfo`. Titles of other apps' windows need Screen Recording. |
| `ui.tree` | `{target, window?:ref\|window_id, depth:6, max_nodes:400, max_text:200, roles?:[...], visible_only:true, deadline_ms:3000}` | `{tree:Node, node_count, truncated, issued_ms, expires_ms}` | | ✓ | Limits: `depth` ≤ 12, `max_nodes` ≤ 2000, `max_text` ≤ 1000. Breadth-first, so truncation drops the deepest nodes. Secure text fields return `"secure":true` and no `value`. |
| `ui.press` | `{ref, action:"AXPress", confirm?}` | `{ok, pressed:{role,title}}` | ✓ | ✓ | `action` may be any name the element lists. `ref` must have been issued ≤ 30 s ago. |
| `ui.set_value` | `{ref, value}` | `{ok, previous_len, new_len}` | ✓ | ✓ | Sets `AXValue` after `AXUIElementIsAttributeSettable`. Refuses secure fields. `value` ≤ 10,000 characters. |
| `ui.type` | `{text, ref?, mode:"auto"\|"ax"\|"events"}` | `{ok, mode_used, chars}` | ✓ | ✓ | `text` ≤ 2000 characters. `auto` tries `AXSelectedText` insertion at the focused (or given) element, then Unicode key events. Refuses on secure input. |
| `ui.key` | `{combo:"cmd+s", target?, activate:false}` | `{ok}` | ✓ | ✓ | Parsed from a fixed grammar (modifiers `cmd ctrl alt shift fn`, then a key name). Posted with `CGEvent.postToPid` when `target` is given. Refuses on secure input. |
| `ui.click` | `{x, y, button:"left", count:1, expect?:{role,title}}` | `{ok, hit:{pid,bundle_id,role,title}}` | ✓ | ✓ | Coordinate fallback. The helper first resolves the element at the point (`AXUIElementCopyElementAtPosition`). It refuses if the hit is a secure field or in a hard-denied process, or if `expect` does not match. |
| `ui.screenshot` | `{target:{display:"main"\|id}\|{window_id}\|{bundle_id}, max_px:1280, format:"jpeg", quality:0.75, max_bytes:400000, cursor:false, exclude?:[bundle_id]}` | `{path, bytes, width, height, scale, format, source:{...}, captured_ms, expires_ms}` | | ✓ | §5. |
| `dialogs.list` | `{include_low:false}` | `{dialogs:[Dialog], epoch, seq}` | | | Currently visible dialogs the watcher knows about. |
| `dialogs.respond` | `{dialog_id, button:"Later"\|index, fingerprint, confirm?}` | `{ok, closed:bool, next_dialog?}` | ✓ | ✓ | §3.5. |
| `files.trash` | `{items:[{path, expect?:{size, mtime_ns}}]}` | `{results:[{path, trashed_path?, error?}]}` | ✓ | | ≤ 200 items. §4.5. |
| `system.thermal_state` | `{}` | `{state:"nominal"\|"fair"\|"serious"\|"critical"}` | | | `ProcessInfo.thermalState`. |
| `system.secure_input` | `{}` | `{enabled, holder?:{pid, bundle_id}}` | | | `IsSecureEventInputEnabled()`. `holder` comes from `kCGSSessionSecureInputPID` under `IOConsoleUsers` in the I/O Registry (**V-17**). |
| `system.screen_locked` | `{}` | `{locked, since_ms?, display_asleep}` | | | `CGSessionCopyCurrentDictionary()["CGSSessionScreenIsLocked"]`, backed by notifications (§2.8). |
| `system.frontmost` | `{}` | `{app?:App, window_title?}` | | | `NSWorkspace.frontmostApplication`. The title needs AX and is `untrusted`. |
| `system.login_items` | `{op:"list"\|"remove", name?}` | `{items:[{name,path,hidden}]}` | `remove` ✓ | ✓ | **P1.** Runs a fixed `osascript -l JavaScript` against System Events as a child process. `remove` takes the exact name from a prior `list`. |
| `status.set` | `{state:"idle"\|"thinking"\|"acting"\|"awaiting"\|"paused"\|"degraded", detail?:string≤80, pending?:int, paused?:bool}` | `{ok}` | | | Menu-bar pill (§4.4). `paused:true` also sets the helper's own pause flag. |

`ui.tree` node and `Dialog` shapes:

```jsonc
// Node
{"ref":"e31","role":"AXButton","subrole":null,"title":"Save","desc":null,"id":"_NS:42","value":null,
 "enabled":true,"focused":false,"frame":[420,300,80,24],"actions":["AXPress"],"secure":false,"children":[ /* ... */ ]}

// Dialog (also the payload of dialog.appeared and dialogs.list)
{"id":"dlg_01J9ZK3M8Q4V7T2XW5R6N0B1CD","kind":"sheet","confidence":"high",
 "app":{"bundle_id":"com.apple.TextEdit","name":"TextEdit","pid":731,"start_us":1766299000123456},
 "window":{"window_id":2204,"title":"","frame":[220,120,420,160],"parent_title":"Untitled"},
 "role":"AXSheet","subrole":null,
 "title":"Do you want to save the changes made to the document “Untitled”?",
 "text":["Your changes will be lost if you don’t save them."],
 "buttons":[
   {"index":0,"title":"Save","ref":"e91","default":true,"cancel":false,"enabled":true,"risk":"safe"},
   {"index":1,"title":"Cancel","ref":"e92","default":false,"cancel":true,"enabled":true,"risk":"safe"},
   {"index":2,"title":"Don’t Save","ref":"e93","default":false,"cancel":false,"enabled":true,"risk":"destructive"}],
 "fields":[],"checkboxes":[],"has_secure_field":false,"unsaved_prompt":true,
 "protected":null,"frontmost":true,"first_seen_ms":1766300001000,
 "fingerprint":"sha256:3c1f...","family":"sha256:9a07...","untrusted":true}
```

`kind` is one of `sheet`, `alert`, `modal`, `panel`, `save_panel`, `system`. `protected` is `null` or `{"reason":"hard_deny"\|"system_ui"\|"secure_field","detail":"com.apple.SecurityAgent"}`. A protected dialog is still reported (so you can be told about it) but `dialogs.respond` on it always fails with `protected_target`.

### 2.8 Notifications (helper to client)

| Method | Params | Sent when |
|---|---|---|
| `dialog.appeared` | `{seq, epoch, dialog}` | A new dialog is recognized and its record is stable (§3.3). |
| `dialog.closed` | `{seq, epoch, dialog_id, reason:"destroyed"\|"responded"\|"app_exited"}` | The window is destroyed or its app exits. |
| `app.launched` | `{seq, epoch, app}` | `NSWorkspace.didLaunchApplicationNotification`, for `regular` and `accessory` apps only. |
| `app.terminated` | `{seq, epoch, app}` | `NSWorkspace.didTerminateApplicationNotification`. |
| `app.unresponsive` / `app.responsive` | `{seq, epoch, app, since_ms}` | Three AX timeouts in a row on one app within 30 s, and its recovery. Feeds the "App not responding" detector (§6.4). |
| `thermal.changed` | `{seq, epoch, state}` | `ProcessInfo.thermalStateDidChangeNotification`. |
| `screen.locked` / `screen.unlocked` | `{seq, epoch, at_ms}` | Distributed notifications `com.apple.screenIsLocked` and `com.apple.screenIsUnlocked` (**V-16**: undocumented names), plus `NSWorkspace.sessionDidResignActiveNotification` and `sessionDidBecomeActiveNotification`. |
| `permissions.changed` | `{seq, epoch, grants}` | The helper re-reads the grants after the distributed notification `com.apple.accessibility.api` (**V-18**) and on a 60 s timer **only while a "request" flow is open**. |
| `killswitch.pressed` | `{seq, epoch, at_ms, via:"menu"\|"file"}` | You chose Pause in the pill menu, or the helper saw the `PAUSE` file appear. |

---

## 3. Dialog watcher

### 3.1 What is observed

- **DW-01 [P0]** One `AXObserver` per running app whose activation policy is `regular` or `accessory`, created on `app.launched` and removed on `app.terminated`. The run-loop source is added to the **main** run loop in `.commonModes`. Callbacks only record a pid and a window and schedule work (§3.3). They never walk the tree on the main thread.
- **DW-02 [P0]** Policy `prohibited` processes are observed only if their bundle ID is in the **system UI watch list** (§3.4). Observing all of them would mean hundreds of XPC helpers.
- **DW-03 [P0]** Registrations:

  | Registered on | Notifications | Why |
  |---|---|---|
  | App element | `AXWindowCreated`, `AXFocusedWindowChanged` | New windows, including many alerts and Electron dialogs |
  | **Each window element** (existing at attach time and each new one) | `AXSheetCreated`, `AXUIElementDestroyed` | `AXSheetCreated` is posted on the window that hosts the sheet, so registering it on the app element misses it. Destroy tells us a dialog closed. |

  At most 32 windows are tracked per app. Further windows are tracked only when they raise `AXFocusedWindowChanged`. Registration failures with `kAXErrorNotificationUnsupported` or `kAXErrorCannotComplete` are retried once after 2 s and then logged once per app.
- **DW-04 [P1]** A **safety sweep** covers missed notifications, which AX is known to drop for some apps: every 10 s read `AXFocusedWindow`, `AXModal` and the sheet children of the **frontmost** app only, and every 5 minutes a full pass over all tracked apps. Sweeps are skipped while the screen is locked, the display is asleep, or the helper is paused.
- **DW-05 [P1]** Electron and Chromium apps expose a rich AX tree only after an AX client sets `AXManualAccessibility` (or `AXEnhancedUserInterface`) on the app element. This makes the app build its accessibility tree, which costs it CPU and memory. The helper **does not** set it by default. It is switched on per bundle ID from `helper.ax_enhance = ["com.docker.docker", ...]` in config, after you decide a given app's dialogs are worth it. Without it, such an app may show up only as a generic window.

### 3.2 What counts as a dialog

Classification runs on a window or sheet element in this order. The first match wins.

| # | Test | `kind` | `confidence` |
|---|---|---|---|
| 1 | Role `AXSheet`, or an `AXWindow` whose parent attribute is another window | `sheet` | high |
| 2 | Subrole `AXSystemDialog` | `system` | high |
| 3 | Subrole `AXDialog` and the window contains `AXBrowser`, `AXSplitGroup` and a text field, with buttons named like Save or Open | `save_panel` | high |
| 4 | Subrole `AXDialog` | `alert` | high |
| 5 | `AXModal = true` | `modal` | high |
| 6 | Subrole `AXFloatingWindow` or `AXSystemFloatingWindow`, 1 to 8 buttons, no table, outline or tab group, size under 700 × 500 | `panel` | medium |
| 7 | Standard window under 560 × 360 with no toolbar, 1 to 4 buttons, and at least one `AXStaticText` | `panel` | low (heuristic, for apps that draw their own dialogs) |

Excluded outright: menus, popovers and tooltips (`AXMenu`, `AXPopover`, help tags), Notification Center banners, and windows of `Commander.app` itself. Low-confidence candidates are reported only by `dialogs.list` with `include_low:true`, and by `dialog.appeared` for bundle IDs that already have a dialog rule (UI-03).

A **save panel** (`save_panel`) is never answered with anything except Cancel. Choosing a file name or location is not something Commander does.

### 3.3 Extracting the record

1. An observer callback calls `schedule(pid, windowRef)`. Calls for the same window within 150 ms are merged.
2. After 150 ms the helper reads the window on the serial **AX queue** (`QoS .utility`, at most 2 inspections running at once, at most 1 per pid). Contents often arrive after the window exists, so it re-reads at 400 ms and again at 1000 ms.
3. The record is **stable** when two consecutive reads give the same fingerprint, or after the third read. Only then is `dialog.appeared` sent. A dialog that is destroyed before it is stable produces nothing.
4. Reads use `AXUIElementCopyMultipleAttributeValues` to batch attributes per element and `AXUIElementSetMessagingTimeout(el, 0.5)` so a hung app costs half a second, not the system default. The walk is limited to depth 4 and 120 nodes from the window.
5. Fields:
   - `title`: `AXTitle` of the window, or the first `AXStaticText` if the window has no title (alerts usually put the question in a static text).
   - `text`: remaining `AXStaticText` values, joined in reading order, capped at 1000 characters in total.
   - `buttons`: every `AXButton` in the window, with `AXDefaultButton` and `AXCancelButton` mapped to `default` and `cancel` flags by element identity.
   - `fields`: text fields and combo boxes with their label and `has_value` only. **Values are never read for fields.** Secure fields set `has_secure_field`.
   - `risk` per button (§4.2).
   - `unsaved_prompt`: true if the buttons include one matching a "Save" word and one matching a "Don't Save" word, in English or the system language, or if the dialog is a sheet attached to a window that reports `AXEdited = true`.
6. **Fingerprint** (strict, used for approval re-checks, §3.5):

   ```
   fingerprint = sha256( bundle_id \n kind \n role \n subrole \n normalize(title) \n
                         normalize(text joined) \n sorted(button titles joined with \x1f) )
   normalize = Unicode NFC, collapse whitespace, trim
   ```

   This refines SPEC §6.6 ("a hash of app, role and text") by also covering the button set, so a dialog that keeps its text but changes its buttons does not match an old approval. A countdown ("Restarting in 55 seconds") changes the fingerprint on purpose: a stale approval then fails closed.
7. **Family** (loose, used by dialog rules and de-duplication): the same hash with digits replaced by `#`, text lowercased, and without the button order. UI-03 rules match on bundle ID, a regex over title and text, and the button set. The family hash is what a rule "Always press Later on Docker update dialogs" is keyed on.

### 3.4 System UI processes

The goal is to see everything and answer very little. The classification below is by **what the process is**, not only by name, because names move between releases.

| Class | Rule | Behavior |
|---|---|---|
| **Hard deny** (built in, not configurable) | Bundle ID in the list below | Reported as `protected: hard_deny`. Never pressed, typed into or clicked. `ui.tree` on it returns the window titles and button titles only. |
| **System UI** | An Apple-signed process (`anchor apple`) that is not a `regular` app: agents, daemons with UI, `prohibited` or `accessory` policy | Reported as `protected: system_ui`. Notify-only. |
| **Apple regular apps** | Finder, Safari, Mail, TextEdit, and so on | Handled like any other app. |
| **Everything else** | | Normal. |

Initial hard-deny and watch list. **These names come from memory and Apple documentation of older releases and are not confirmed for 27.3. V-13 is a discovery run that replaces this table with observed owners.**

| Process (bundle ID) | Shows | Notes |
|---|---|---|
| `com.apple.SecurityAgent` | Password and Touch ID sheets for authorization and sudo-like prompts | Off limits (SPEC §2 non-goals, §6.6). |
| `com.apple.LocalAuthentication.UIAgent` | Biometric prompts | Off limits. |
| `com.apple.UserNotificationCenter` | Legacy system alerts. Possibly TCC consent prompts: tccd registers a user-notification delegate, so the owner of the visible TCC window is **unconfirmed** | Treated as the consent-prompt host until V-13 says otherwise. Off limits. |
| `com.apple.coreservices.uiagent` | Gatekeeper "downloaded from the Internet" prompts | Off limits (Gatekeeper is a non-goal). |
| `com.apple.loginwindow` | Restart, shut down and log out confirmations | Off limits. |
| `com.apple.systempreferences` (System Settings) | Panes | The Privacy & Security, Login Items & Extensions, and the new override panes are off limits to `ui.press`, `ui.click`, `ui.type`, `ui.set_value` and `dialogs.respond`. Read-only `ui.tree` is allowed. The pane is recognized by the window title and, if present, an `AXIdentifier` such as `com.apple.settings.PrivacySecurity.extension` (**V-13**). Other panes stay usable. |
| Whatever shows the Screen Recording re-confirmation and the 27.3 override screens | Consent screens | Unknown owner. **V-13** finds it. Added to hard deny. |
| `com.apple.notificationcenterui`, `com.apple.systemuiserver`, `com.apple.dock` | Banners, menu extras | Watched for events only. Not dialogs. Nothing is pressed. |
| `com.apple.installer`, `com.apple.PackageKit` | Installers | System UI class: notify-only. |

**V-13 discovery method** (run by you during S3, because it needs consent screens that Claude must not answer): keep a loop that logs, for each new on-screen window, `kCGWindowOwnerName`, `kCGWindowOwnerPID`, `kCGWindowLayer` (via `CGWindowListCopyWindowInfo`) and `proc_pidpath` of the owner. Trigger one by one: a sudo-style prompt (`osascript -e 'do shell script "true" with administrator privileges'`, then Cancel it); a TCC consent prompt from a throwaway test app asking for Contacts; a Gatekeeper prompt for a quarantined unsigned test app (`xattr -w com.apple.quarantine`); the Screen Recording re-confirmation if it can be provoked; the override warning screens; a System Settings Privacy pane; and the shut-down confirmation (cancel it). Compare with `log stream --predicate 'subsystem == "com.apple.TCC"' --info`, whose `AUTHREQ_ATTRIBUTION` lines name the requester.

### 3.5 Responding to a dialog

`dialogs.respond` runs these steps in order and stops at the first failure.

1. Look up `dialog_id`. Not found: `target_not_found`.
2. Not paused, not locked, secure input not enabled: otherwise `paused`, `screen_locked` or `secure_input`.
3. `protected` is non-null: `protected_target`.
4. **Re-read** the live window and recompute the fingerprint. Not equal to the `fingerprint` in the call: `fingerprint_mismatch`.
5. Find the button by exact title (case-insensitive, Unicode-normalized), or by index if the title is unique. Not found: `target_not_found`.
6. If the button's `risk` is `destructive`, require `confirm` (§4.2). Missing or not naming this exact button: `needs_confirmation`.
7. `AXUIElementPerformAction(button, kAXPressAction)`. If the element does not support it, return `unsupported` with `data.fallback = "ui.click"`. **The helper never falls back to coordinates by itself.** A coordinate click is a separate T2 request.
8. Wait up to 1500 ms for the window to be destroyed. Return `closed:true`, or `closed:false` with any `next_dialog` that appeared on the same app (a confirmation sheet).

### 3.6 Cost with many apps

These are design estimates, **to be measured in M0 (V-14)**, not measurements. On this Mac there are about 60 to 80 GUI processes at a time.

- Per observer: one Mach port and one run-loop source in the helper (a few KB). Per tracked window: two registrations. Estimated total under 1.5 MB at 80 apps and 150 windows.
- Idle CPU: zero between events, plus the 10 s frontmost sweep (one to three AX calls) and the 5-minute full sweep (about 150 calls, in batches, off the main thread). Target: under 0.1% of a core averaged over 10 minutes with 80 apps.
- A burst (switching windows quickly) costs one debounced inspection per window, not per event.
- The cost on the **observed** app is the risk. AppKit apps do not notice an observer. Electron and Chromium apps are the exception (DW-05), and that is why the helper does not enable their AX mode on its own.
- A hung app blocks only its own queue slot and for at most 0.5 s per call. After three timeouts in 30 s it is marked unresponsive and skipped by sweeps until it answers.

---

## 4. Acting safely

### 4.1 Order of preference and hard stops

- **SAFE-01 [P0]** Prefer, in this order: `AXPress` or another named AX action; setting `AXValue` or `AXSelectedText`; then synthetic `CGEvent` keyboard input posted to a pid; then a coordinate click. Each step down needs its own request. The helper never retries a failed AX action as a lower-level one.
- **SAFE-02 [P0]** (refines UI-02) Before anything that types or sends key events, check `IsSecureEventInputEnabled()`. If true, return `secure_input`. The check is global: a focused password field anywhere, or **Secure Keyboard Entry left on in Terminal or iTerm**, will block typing until it is switched off. Failing closed here is intended. `system.secure_input` names the holder when it can.
- **SAFE-03 [P0]** The helper refuses any read of the value of, or write to, an element with subrole `AXSecureTextField`, whatever the caller says.
- **SAFE-04 [P0]** (refines §6.6) When the screen is locked, or the session is not active, every `ui.*` method, `dialogs.respond`, `ui.screenshot` and `apps.quit` returns `screen_locked`. The daemon queues the work. `apps.running`, `apps.launch`, `apps.force_quit`, `files.trash` and `system.*` still work.
- **SAFE-05 [P0]** Before every element action, re-check the ref: age ≤ 30 s, same pid and `start_us`, same role and title as when issued. Otherwise `stale_ref`.
- **SAFE-06 [P0]** `ui.click` resolves the element under the point first and applies the same hard-deny and secure-field rules as a ref-based action. A coordinate cannot be used to reach what a ref could not.
- **SAFE-07 [P0]** Rate guard: more than 20 mutating calls in 10 s returns `rate_limited`. This stops a loop, not a person.
- **SAFE-15 [P0] Hard stop (UI-04).** The helper never acts in the **Privacy & Security**, **Login Items & Extensions** or **protection-override** panes of System Settings, so it can never grant itself or anything else access. "Acts" means `ui.press`, `ui.click`, `ui.type`, `ui.key`, `ui.set_value` and `dialogs.respond` whose target is a window of `com.apple.systempreferences` showing one of those panes, or any sheet or dialog that pane raises. The result is `protected_target` with `data.reason = "settings_pane"`, and **no `confirm` or approval overrides it**. Reading (`ui.windows`, `ui.tree`, `ui.screenshot`) stays allowed, as T1-read decided by the daemon (U3). Other panes remain usable for UI-04 tasks. The pane is identified by window title and `AXIdentifier` (**V-13** records the real values); if the pane cannot be identified, the helper treats **every** System Settings window as protected. A press that navigates *into* a protected pane from an allowed one is refused when the target element's title matches a protected pane name.

### 4.2 Destructive buttons and the hard-deny list

A button's `risk` is computed from its title:

| Risk | Titles (case-insensitive; English plus the system language) |
|---|---|
| `destructive` | Don't Save, Do Not Save, Delete, Erase, Remove, Discard, Replace, Overwrite, Reset, Revert, Empty Trash, Quit Anyway, Force Quit, Log Out, Restart, Shut Down, Uninstall, Format, Clear |
| `safe` | Cancel, OK, Later, Not Now, Remind Me Later, Close, Dismiss, Don't Allow, Skip, Continue, Open, Save, Show Details |
| `unknown` | anything else, including titles in a language the helper has no list for |

- **SAFE-08 [P0]** The helper presses a `destructive` button only when the call carries `confirm: {"approval_id":"apr_<ULID>","button":"<exact title>"}` and `button` equals the title being pressed. A `confirm` for a different button does not count. The helper cannot verify the approval, so this is a **second lock**, not a replacement for POL-02 and §7.3: the daemon must still have a recorded owner approval that names the button. This is the "never press Don't Save, Delete or Erase without an approval naming that button" rule. `ui.press` and `ui.click` apply the same check to the button under the target.
- **SAFE-09 [P0]** `unknown` buttons are allowed through the helper (the daemon's policy is the gate), but each one is logged with its title.
- **SAFE-10 [P0]** SPEC §6.6: "Don't Save" is never pressed by a rule. Only an approval that names that exact button can press it. The daemon enforces this; the helper adds that a `confirm` must carry an `approval_id` with the `apr_` prefix (a person's approval). An id with the `rule_` prefix (a rule firing) or any other prefix is rejected for destructive buttons with `needs_confirmation`. The same two-lock rule applies to Delete, Erase and every other `destructive` title.
- **SAFE-11 [P0]** Built-in last-line refusals (`protected_target`, cannot be overridden by any `confirm`): hard-deny processes (§3.4), secure text fields, Commander's own windows, the System Settings panes named in SAFE-15, and the helper's own menu. Process-level protection (T3 projects, §6.7) belongs to the daemon.

### 4.3 Graceful quit with an unsaved-work guard

`apps.quit` is the only way the helper ends an app politely. It never calls `forceTerminate`, never sends a signal, and never presses a button.

1. Resolve the target. Refuse `protected_target` for Finder, Dock, loginwindow, WindowServer, SystemUIServer, Commander and `commanderd`.
2. **Unsaved check** (needs Accessibility; skipped with `data.reason = "ax_unavailable"` if the grant is missing, and then the call fails closed unless `confirm_unknown:true` is given):
   - For every window, read `AXEdited` (**V-15**: confirm which role reports it) and `AXDocument`. A window with `AXEdited = true` blocks the quit.
   - A title ending in "— Edited" (English only) is treated as a hint and also blocks.
   - If any window blocks, return `unsaved_changes` with the window titles in `data.windows` and **do nothing else**.
3. Send the request: `NSRunningApplication.terminate()`. This asks the app to quit with the standard quit event. Apps with dirty documents show a Save sheet. Apps that implement `applicationShouldTerminate` may delay.
4. Wait up to `wait_ms` (default 5000, maximum 30000) for one of:
   - the process exits: `status:"quit"`;
   - a dialog appears for that pid: `status:"blocked_by_dialog"` with the dialog record. **The helper does not answer it.** The app is left running with the sheet open, and the daemon tells you;
   - nothing happens: `status:"timeout"`. The app may be hung or showing a window the watcher did not classify.
5. A Save sheet is also recognized by `unsaved_prompt` (§3.3) so the daemon can say so in words.

**What this cannot catch**: apps that keep unsaved state in memory without the document model, and quit without asking. This includes Electron apps with draft text, terminals with running jobs that don't prompt, browsers with half-filled forms, and apps with an Auto Save that has not yet flushed. No AX check detects these. SPEC §6.6 therefore guarantees "never discards unsaved work" **only in apps that report it**. For every other app:

- **SAFE-16 [P0]** The first quit of an app whose windows do not report `AXEdited` or `AXDocument` needs an owner approval, and is never issued by a rule. The daemon decides which apps are "other" and remembers the approval per app; the helper supplies the fact: `apps.quit` results carry `reports_unsaved: true|false` (true if at least one window exposed `AXEdited` or `AXDocument` during the check, false otherwise), so the daemon never has to guess. A `false` result on a quit the daemon sent without a person's approval is logged as a policy fault.
- The helper never presses anything on a Save sheet itself (step 4), so "Don't Save" can be pressed only through `dialogs.respond` with a `confirm` naming that button (SAFE-08, SAFE-10).

### 4.4 Kill switch and the menu-bar pill

- **SAFE-12 [P0]** (refines POL-06, U11) The helper holds a `paused` flag. It is set by `status.set{paused:true}`, by the Pause item in its menu, and whenever `~/Library/Application Support/MacCommander/PAUSE` exists (checked with `stat` before each mutating call, which is cheap). While it is set, every method marked "Mut" returns `paused`, whoever approved the action. Read-only methods and notifications keep working, so the dashboard still sees dialogs. The helper does not need the daemon to be alive for this to work. What Pause means beyond the helper is the daemon's job: it blocks every new Claude run, chat included (BRN-03, D12), and **Deny** still works from every channel while paused. **Observe** mode is not a pause: the helper is not paused there, and an action you approve by hand still runs.
- **SAFE-13 [P0]** The pill menu has **Pause** (creates `PAUSE` with `O_EXCL`, sends `killswitch.pressed`), **Open dashboard** (`NSWorkspace.open` of the loopback URL), **Permissions…** (opens the dashboard's Settings → Permissions) and a read-only status line. There is no Resume item and no Quit item: resuming needs the dashboard or Discord (POL-06). The daemon removes the `PAUSE` file on resume. To stop the helper, use the dashboard, `launchctl bootout`, or `make uninstall`.
- **SAFE-14 [P1]** The pill is optional (`helper.menubar = true`). It is an `NSStatusItem` whose button shows a one-character attributed title (a dot) with no image, so no image or symbol frameworks are loaded. State is colored only for status, as in §8.2. With `menubar = false` the helper has no menu-bar presence at all, and the kill switch is the `PAUSE` file, the dashboard and Discord.
- **Note:** on 27.3 the system's own "controlling another app" indicator is a separate thing and will appear while the helper acts (§1.3).

### 4.5 Moving files to the Trash

`files.trash` uses `FileManager.trashItem(at:resultingItemURL:)`, returning the new path for each item so the daemon can record an undo (move back). Whether the item keeps its **Put Back** location depends on the API used (`trashItem`, `NSWorkspace.recycle`, or Finder through Apple Events). That decides whether POL-05's "Put Back" works, so **V-19** tests all three and the daemon's undo should rely on the returned path, not on Put Back.

Last-line refusals in the helper (the daemon's policy is the real gate): the path must resolve (after following symlinks) to a location under your home folder, at depth 2 or more below it, outside `~/Library` roots shallower than depth 3, and not inside `~/.t3`. If `expect` is given, size and mtime must match, otherwise the item is skipped with `error:"changed"`.

---

## 5. Screenshots

- **SHOT-01 [P0]** (refines UI-01) ScreenCaptureKit only: `SCScreenshotManager.captureImage(contentFilter:configuration:)` (macOS 14.0, available in the installed SDK). `CGWindowListCreateImage` is not used, because it is unavailable to new code in recent SDKs and may be gone from the OS.
- **SHOT-02 [P0]** The content filter is `SCContentFilter(display:excludingWindows:)` for a display or `SCContentFilter(desktopIndependentWindow:)` for one window. The window or display is found with `SCShareableContent.getExcludingDesktopWindows(true, onScreenWindowsOnly: true)`. That call enumerates all windows and is the expensive part, so it runs once per request and the result is released immediately.
- **SHOT-03 [P0]** **Downscale on the GPU**, not in the helper's heap: set `SCStreamConfiguration.width` and `height` to the output size (long edge `max_px`, aspect preserved, never upscaled). Per U27 the **tool-facing** `max_px` defaults to **1280** with a range of **320 to 1280**, which `commanderd` enforces; the helper's own **hard cap** is **2560** and it rejects anything above it, `showsCursor = cursor`, `pixelFormat = kCVPixelFormatType_32BGRA`. A 1280 × 800 BGRA frame is about 4 MB and lives for the length of one request.
- **SHOT-04 [P0]** Encode with ImageIO (`CGImageDestination`), inside an `autoreleasepool`, straight to a file in `tmp/` (§2.1), then return the path. No base64 over the socket.

  | Format | Use | Typical size at 1280 px |
  |---|---|---|
  | `jpeg` at quality 0.75 (**default**) | Whole screens and photos | 100 to 250 KB |
  | `png` | One window of text or a dialog, where crisp edges matter | 150 to 600 KB (can reach 2 MB for a busy desktop) |

  `max_bytes` is a cap: the tool-facing default is **400,000** (U27), and the helper's hard cap is **1,000,000**, so a larger request is clamped. If the first encode is over it, JPEG quality steps down (0.75, 0.6, 0.5, 0.4) and then the long edge shrinks by 20% per step, up to four steps. If it is still over, return `too_large`. A PNG request that exceeds the cap is re-encoded as JPEG and `format` in the result says so.
- **SHOT-05 [P0]** The cost to Claude depends on pixels, not bytes. Anthropic's published rule of thumb is roughly width × height ÷ 750 tokens per image, and it downsizes images whose long edge exceeds about 1568 px anyway. 1280 × 800 is therefore about 1,400 tokens. Do not raise the default without a reason.
- **SHOT-06 [P0]** The helper never captures while locked (`screen_locked`) or paused-with-screenshots-off, and `ui.screenshot` is T1 and can be disabled in config (`brain.screenshots = "never"`, SPEC §12). The file is created `0600`, and its `expires_ms` is 10 minutes.
- **SHOT-08 [P0]** (U24) **Password managers are masked out of display captures.** For a `display` target the helper builds `SCContentFilter(display:excludingWindows:)` with every on-screen window owned by a bundle ID in the exclusion list, so those windows are absent from the image rather than painted over. The list is a **built-in list in code** (1Password, Bitwarden, KeePassXC, Dashlane, LastPass, Keychain Access, and Apple's Passwords app; the exact bundle IDs are **Verify in M0**, V-23) plus the add-only config key `helper.screenshot_exclude_extra` (bundle ID strings). Config cannot remove a built-in entry. The `exclude` parameter of `ui.screenshot` is added to both and cannot subtract from them. An excluded app that is the explicit target of a `window_id` or `bundle_id` capture is refused with `protected_target`. The result lists `excluded:[bundle_id]` for any app actually masked.
- **SHOT-07 [P1]** Screens that hold secure text fields are **not** redacted in v1. A screenshot shows what is on screen, and password dots are already masked by macOS. Anything beyond that is out of scope.

**Screen Recording behavior on recent macOS.** macOS 15 introduced a periodic re-confirmation ("Allow For One Month" or "Open System Settings"), moved from weekly to monthly during the betas and softened again in 15.1. It applies to apps that use ScreenCaptureKit. Apple's own documentation of the final policy was not found, and **nothing could be confirmed for 27.x** (the 27.3 notes do not mention Screen Recording separately). The helper therefore:

- never assumes a grant lasts: every capture can fail with `screen_recording_denied`. The underlying ScreenCaptureKit error is the user-declined case in `SCStreamErrorDomain` (code −3801; **V-10**);
- records `last_ok_ms` for captures. The first failure after a success is reported as "needs re-confirmation" rather than "never granted", and `permissions.changed` is not emitted for it, because the OS does not tell us. `commanderd` shows a banner and sends one Discord notice;
- never clicks the consent prompt itself (§3.4);
- does **not** use `com.apple.developer.persistent-content-capture` (a restricted entitlement for remote-access apps) or any third-party tool that suppresses the prompt.

Also **Verify in M0** (V-10): whether a **screenshot-only** use of SCK triggers the "wants to bypass the system window picker" style alert reported on macOS 15 (forum 765103), and whether a freshly granted Screen Recording works without restarting the helper.

---

## 6. Memory budget (NFR-02: 20 MB target, 35 MB ceiling)

### 6.1 Measured baseline

Measured on this Mac on 2026-12-21 with `swiftc -O` (Swift 5.10, SDK 14.4), an `NSApplication.shared` with `.accessory` policy, no windows, `footprint <pid>` six seconds after launch:

| Build | Footprint |
|---|---|
| Bare AppKit accessory app | **7.4 MB** (3.8 MB of it malloc small) |
| Same, with ScreenCaptureKit, ServiceManagement and ApplicationServices linked, and `SCStreamConfiguration`, `SMAppService.status`, `AXIsProcessTrusted` and `CGPreflightScreenCaptureAccess` called | **7.4 MB** |

Both were ad-hoc signed and not granted anything, so no capture, no AX observers and no sockets were involved. The result says that **linking costs nothing in footprint** (mapped-but-untouched pages do not count) and that the floor is about 7 MB. The 20 MB target leaves about 12 MB for the watcher, the socket, buffers and the screenshot path. **V-14** measures the real ones.

### 6.2 Techniques

- **MEM-01 [P0]** AppKit only: no SwiftUI, no Combine, no `@Observable`, no storyboards or nib files (no `NSMainNibFile`, no `NSMainStoryboardFile`), no `NSPopover`, no web view. The app is an `NSApplication` with a delegate and a main-thread run loop. The menu-bar pill is one `NSStatusItem` with a short `NSMenu`.
- **MEM-02 [P0]** No third-party dependencies. JSON is `JSONSerialization` over `[String: Any]` for request parsing, with hand-built response strings for the hot paths, rather than `Codable` generics for every method.
- **MEM-03 [P0]** Wrap in `autoreleasepool { }`: each RPC handler, each AX inspection, each observer callback, each screenshot. The AX and CoreGraphics APIs return autoreleased Core Foundation and Objective-C objects, and a run loop that is never drained between events will let them pile up.
- **MEM-04 [P0]** Bounded structures only: ref table 2000, dialog ring 20, notification ring 200, idempotency cache 64, tracked windows 32 per app, JSON line 1 MiB. Each has a test that fills it and checks the footprint.
- **MEM-05 [P0]** The screenshot path allocates, encodes, writes and releases within one request, then calls `malloc_zone_pressure_relief(nil, 0)`. M0 compares footprint before the first capture, right after, and 60 seconds later. If the footprint does not fall back to within 3 MB of the pre-capture value, move capture to a short-lived worker (below).
- **MEM-06 [P1]** **Capture worker** (fallback only): the helper re-executes itself as `Commander --capture <request-file>` through `posix_spawn`, which exits after one image. This puts ScreenCaptureKit's working set in a process that lives a second or two. It is only acceptable if Screen Recording is honored for the child (it inherits the helper's responsibility, **V-02** and **V-10** must show this). Do not build it unless MEM-05 fails.
- **MEM-07 [P0]** Threads: one main thread (run loop and observers), one serial AX queue, one serial socket I/O queue, and ScreenCaptureKit's own. No thread pools, no `OperationQueue` with default concurrency.
- **MEM-08 [P0]** No `NSImage`, no `NSBitmapImageRep`, no Metal device held across requests. Use `CGImage` and ImageIO in the request scope only.
- **MEM-09 [P0]** Timers: the ref pruning timer exists only while the ref table is non-empty, with 1 s tolerance. The sweep timers (§3.1) have 20% tolerance. `NSAppSleepDisabled` is **not** set. The helper calls `ProcessInfo.beginActivity(options: [.userInitiatedAllowingIdleSystemSleep], reason:)` (plain `.userInitiated` would also block idle system sleep, which must not happen) only so that App Nap does not delay notifications. **V-14** compares CPU time (`ps -o time`) over an hour with and without it.
- **MEM-10 [P0]** Self-check: `ping` returns `footprint_kb`. If it exceeds 30 MB while no request is running, the helper logs it, flushes, and exits with code 75 so launchd restarts it. `commanderd` also reports it through the "Self" detector (§6.4).

### 6.3 How to measure

| Tool | Command | Use |
|---|---|---|
| `footprint` | `footprint -p $(pgrep -x Commander)` | The number NFR-02 means (physical footprint, the same as Activity Monitor's Memory column). Add `--categories` for a breakdown. |
| `vmmap` | `vmmap --summary $(pgrep -x Commander)` | Where the dirty pages are (malloc, `__DATA`, IOKit, image IO). |
| `leaks` | `leaks $(pgrep -x Commander)` | Run once per milestone on a debug build. Not for production. |
| In-process | `proc_pid_rusage(getpid(), RUSAGE_INFO_V4, ...)`, field `ri_phys_footprint` | `ping` result, plotted by the dashboard. |
| Soak | `make soak-helper`: a script that sends 10,000 mixed requests (tree, windows, screenshot, press on a dummy app) over the socket and samples `footprint` every 30 s | NFR-12 (no growth above 10% after warm-up). |

---

## 7. Packaging and signing

### 7.1 Bundle layout

```
~/Applications/MacCommander/                 # install location, stable path (the launchd plists point here)
├── Commander.app/                           # the helper
│   └── Contents/
│       ├── Info.plist
│       ├── MacOS/Commander                  # Swift executable
│       ├── Resources/                       # AppIcon.icns only (menu-bar pill uses text, no images)
│       └── _CodeSignature/
└── commanderd.app/                          # the daemon, wrapped so it is an ordinary TCC client
    └── Contents/
        ├── Info.plist
        ├── MacOS/commanderd                 # Go executable (arm64, cgo)
        └── _CodeSignature/
```

`commanderd` **does not live inside `Commander.app`**. Putting both in one bundle would give both the same bundle ID and identity, so a grant for one would be a grant for the other (and for everything the daemon spawns). It is also not placed in `Contents/Library/LoginItems` as a nested app, because DTS describes TCC treating the *container* as responsible for an embedded app, which would blur the two identities again. Two top-level bundles in one folder keep the identities clean. Upgrades replace both together (§8.5).

Install location is `~/Applications/MacCommander/`, so installing needs no administrator rights. The launchd plists contain absolute paths, and moving the folder means reinstalling.

### 7.2 Info.plist and entitlements

`Commander.app/Contents/Info.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>            <string>com.maccommander.helper</string>
  <key>CFBundleName</key>                  <string>Commander</string>
  <key>CFBundleDisplayName</key>           <string>Commander</string>
  <key>CFBundleExecutable</key>            <string>Commander</string>
  <key>CFBundlePackageType</key>           <string>APPL</string>
  <key>CFBundleVersion</key>               <string>@BUILD@</string>
  <key>CFBundleShortVersionString</key>    <string>@VERSION@</string>
  <key>CFBundleIconFile</key>              <string>AppIcon</string>
  <key>LSMinimumSystemVersion</key>        <string>14.0</string>
  <key>LSUIElement</key>                   <true/>
  <key>LSApplicationCategoryType</key>     <string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key>       <true/>
  <key>NSSupportsAutomaticTermination</key><false/>
  <key>NSSupportsSuddenTermination</key>   <false/>
  <key>NSAppleEventsUsageDescription</key>
  <string>Commander lists and removes login items through System Events, only when you approve it.</string>
  <!-- Only if the Wi-Fi name feature is enabled: -->
  <key>NSLocationUsageDescription</key>
  <string>Commander reads the Wi-Fi network name to explain network problems.</string>
</dict>
</plist>
```

Notes:
- There is no Info.plist key for Accessibility or Screen Recording consent text. The text in those prompts is the system's.
- `LSUIElement` (not `LSBackgroundOnly`) is required for the menu-bar pill. It also keeps the app out of the Dock and the Cmd-Tab switcher.
- `LSMinimumSystemVersion` 14.0 matches the SDK in use. It can be raised once newer APIs are used.

`commanderd.app/Contents/Info.plist`: same keys with `CFBundleIdentifier` `com.maccommander.commanderd`, `CFBundleName` `commanderd`, `CFBundleExecutable` `commanderd`, **`LSBackgroundOnly` = true** instead of `LSUIElement`, and no usage-description keys. The name is what System Settings shows in the Full Disk Access list.

`packaging/helper.entitlements`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <!-- Required under the hardened runtime for Apple Events to System Events (Automation). -->
  <key>com.apple.security.automation.apple-events</key><true/>
</dict>
</plist>
```

`commanderd` has **no entitlements**. Neither bundle is sandboxed: AX access to other apps is impossible from the App Sandbox, and the daemon needs the real filesystem. Neither sets `disable-library-validation`, `allow-jit`, `allow-unsigned-executable-memory` or `allow-dyld-environment-variables`. Go and Swift need none of them.

- **PKG-01 [P0]** Both bundles are signed with `--options runtime` (hardened runtime). It is not required for local use or for TCC, but it makes same-user code injection harder (RPC-02) and keeps the door open for notarization later.
- **PKG-02 [P0]** The signing identifier is set explicitly to the bundle ID (`codesign --identifier`), and `make verify` fails if `codesign -dr -` for either bundle does not show it. The peer check in §2.2 depends on it.

### 7.3 Signing identity (D10)

| Option | Works for TCC | Survives rebuilds | Available now | Notes |
|---|---|---|---|---|
| **Apple Development** | yes | yes | **no**: needs Xcode and an Apple ID. This Mac has Command Line Tools only. | Not used (D10). Listed only for the case where the identity ever has to change: the peer check (§2.2) and the build already have an Apple-team variant. |
| **Developer ID Application** | yes | yes | no ($99 per year) | Only for notarized distribution. Not needed (§7.6). |
| **Self-signed code-signing certificate** | yes | yes, as long as the same key is used | **yes** | **Decided (D10, SEC-01).** The designated requirement is `identifier "<id>" and certificate leaf = H"<sha1>"`. |
| **Ad-hoc** (`codesign -s -`) | partly | **no** | yes | The requirement is the `cdhash`, which changes with every build. Grants stop applying after each rebuild, and the Settings entry may still look enabled. Use only for throwaway experiments, never for the installed copy, and set `COMMANDER_ALLOW_ADHOC=1` so peer checks still work. |

D10 is decided as **self-signed**. Create the certificate once and keep it:

```sh
#!/bin/sh
# packaging/make-signing-cert.sh. Run once by you, interactively. Not run by Claude.
set -eu
CN="Mac Commander Local Signing"
KC="$HOME/Library/Keychains/login.keychain-db"
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
cat > "$D/cert.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions    = ext
prompt             = no
[dn]
CN = $CN
[ext]
basicConstraints = critical,CA:false
keyUsage         = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
EOF
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$D/key.pem" -out "$D/cert.pem" -config "$D/cert.cnf"
PW=$(/usr/bin/openssl rand -hex 16)
/usr/bin/openssl pkcs12 -export -inkey "$D/key.pem" -in "$D/cert.pem" -out "$D/id.p12" -passout "pass:$PW"
security import "$D/id.p12" -k "$KC" -P "$PW" -T /usr/bin/codesign
# Trust it for code signing in the user domain. macOS shows an authorization dialog: you answer it.
security add-trusted-cert -p codeSign -k "$KC" "$D/cert.pem"
echo "Created '$CN'. Back up the identity from Keychain Access (export as .p12) and keep the backup out of the repository."
```

- `/usr/bin/openssl` is LibreSSL on macOS, and its PKCS#12 output imports cleanly. A Homebrew OpenSSL 3 `.p12` may not import (**V-01**).
- The first `codesign` use may show a "codesign wants to use the key" dialog. Choose Always Allow. Avoiding it entirely needs the login password to run `security set-key-partition-list`, which the script does not do.
- **Losing or regenerating this key invalidates every grant.** A new certificate is a new identity. The backup is the recovery.
- The certificate name is generic. Neither the name nor the hash is stored in the repository. `make sign` looks the identity up by name.
- **PKG-03 [P0]** (refines SEC-01) The build refuses to install an ad-hoc signed bundle (`make install` checks `codesign -dv` for `Authority=` and fails without it).
- Whether a self-signed app is treated the same as other apps by the 27.3 consent flow is unknown (§1.3, **V-05**).

### 7.4 Build and Makefile

`make dev` rebuilds **in place**, in the installed location, so path, bundle ID and signing identity stay the same and grants survive. It never creates a second copy of either bundle, because duplicate copies with one bundle ID confuse System Settings and LaunchServices.

```make
# Makefile (repo root). Requires: Go, Swift (Command Line Tools), a signing identity named $(SIGN_NAME).
SIGN_NAME ?= Mac Commander Local Signing
PREFIX    ?= $(HOME)/Applications/MacCommander
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0)
BUILD_NO  ?= $(shell git rev-list --count HEAD 2>/dev/null || echo 0)
OUT       := build
UID       := $(shell id -u)
HELPER    := $(OUT)/Commander.app
DAEMON    := $(OUT)/commanderd.app

.PHONY: build sign verify install uninstall purge dev doctor soak-helper clean

build:
	mkdir -p $(HELPER)/Contents/MacOS $(HELPER)/Contents/Resources $(DAEMON)/Contents/MacOS
	swift build -c release --arch arm64 --package-path helper/CommanderApp
	cp helper/CommanderApp/.build/arm64-apple-macosx/release/Commander $(HELPER)/Contents/MacOS/Commander
	CGO_ENABLED=1 GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" \
	    -o $(DAEMON)/Contents/MacOS/commanderd ./cmd/commanderd
	sed -e 's/@VERSION@/$(VERSION)/' -e 's/@BUILD@/$(BUILD_NO)/' packaging/Info.helper.plist     > $(HELPER)/Contents/Info.plist
	sed -e 's/@VERSION@/$(VERSION)/' -e 's/@BUILD@/$(BUILD_NO)/' packaging/Info.commanderd.plist > $(DAEMON)/Contents/Info.plist
	cp packaging/AppIcon.icns $(HELPER)/Contents/Resources/ 2>/dev/null || true
	plutil -lint $(HELPER)/Contents/Info.plist $(DAEMON)/Contents/Info.plist

sign: build
	codesign --force --options runtime --timestamp=none --sign "$(SIGN_NAME)" \
	    --identifier com.maccommander.helper --entitlements packaging/helper.entitlements $(HELPER)
	codesign --force --options runtime --timestamp=none --sign "$(SIGN_NAME)" \
	    --identifier com.maccommander.commanderd $(DAEMON)

verify: sign
	codesign --verify --strict --deep $(HELPER) $(DAEMON)
	codesign -dr - $(HELPER)  2>&1 | grep -q 'identifier "com.maccommander.helper"'
	codesign -dr - $(DAEMON)  2>&1 | grep -q 'identifier "com.maccommander.commanderd"'
	codesign -dv $(HELPER) 2>&1 | grep -q '^Authority='          # fails for ad-hoc

install: verify
	sh packaging/install.sh "$(PREFIX)" "$(OUT)"

dev: verify                       # fast loop: replace in place, restart, keep grants
	sh packaging/install.sh --dev "$(PREFIX)" "$(OUT)"

uninstall:
	sh packaging/uninstall.sh "$(PREFIX)"             # app, agents, tmp, logs, TCC resets
purge:
	sh packaging/uninstall.sh --purge-data --purge-secrets "$(PREFIX)"

doctor:
	sh packaging/doctor.sh "$(PREFIX)"                # read-only: signatures, launchd state, socket, grants

clean:
	rm -rf $(OUT) helper/CommanderApp/.build
```

### 7.5 What `make dev` does, and how long it takes

1. `swift build` (incremental) and `go build` (cached): a few seconds.
2. `codesign` both bundles: under 2 seconds.
3. Copy the new executables **over the installed ones** with `ditto` (the bundle directory is not removed) and re-sign the installed bundles in place if the copy broke the seal.
4. `launchctl kickstart -k gui/$UID/com.maccommander.helper` and the same for `commanderd`.

Expected: under 15 seconds from edit to running, with no permission dialogs. If a dialog does appear, the identity changed, and that is itself a test failure (V-01).

### 7.6 Notarization

Not needed. Gatekeeper evaluates only files that carry the `com.apple.quarantine` attribute, which a local build never has. TCC does not require notarization. `SMAppService` does not require it for login items or agents (only for LaunchDaemons, which Commander does not use). Notarization would need a paid Developer ID account and has no effect on grants. Revisit only if Commander is ever distributed (a non-goal, SPEC §2). The `--options runtime` flag in §7.4 keeps that option open.

---

## 8. Install, onboarding and operations

### 8.1 The two LaunchAgents

Existing agents on this Mac, for comparison:

| | `com.compainy.server` | `com.t3tools.t3code.service` | `com.lwouis.alt-tab-macos` | **ours** |
|---|---|---|---|---|
| Program | `/bin/sh start.sh` | a launcher binary with an argument | the app binary directly (`Program`) | the executable inside the bundle, directly |
| `KeepAlive` | `true` | `true` | none | `{SuccessfulExit:false}` |
| `ThrottleInterval` | 30 | 5 | none | 5 |
| `ExitTimeOut` | 60 | 90 | none | 20 |
| `ProcessType` | Interactive | Interactive | Interactive | Standard (daemon) and Interactive (helper) |
| Session | default | default | `LimitLoadToSessionType = Aqua` | `Aqua` for the helper, none for the daemon |
| Logs | one file, no rotation | one file, no rotation | none | small `launchd-*.log` capture only (§8.6) |
| Other | `SoftResourceLimits` files | `PATH`, home variables | `AssociatedBundleIdentifiers` | `AssociatedBundleIdentifiers`, `GOMEMLIMIT` |

Lessons taken: no `~` or environment expansion in launchd paths (absolute paths are substituted at install time), `Program` rather than a shell wrapper so the responsible process is the app, `AssociatedBundleIdentifiers` so the background-items list names the app, and Aqua-only for anything that needs the window server. Deliberately different: `KeepAlive` is conditional so that a clean exit means "stay stopped", and `ProcessType Interactive` is not used for the daemon, because it should not claim UI-class scheduling (INV-02 sets background QoS inside the process).

`packaging/com.maccommander.commanderd.plist.in`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>                      <string>com.maccommander.commanderd</string>
  <key>Program</key>                    <string>@PREFIX@/commanderd.app/Contents/MacOS/commanderd</string>
  <key>ProgramArguments</key>
  <array>
    <string>@PREFIX@/commanderd.app/Contents/MacOS/commanderd</string>
    <string>run</string>
  </array>
  <key>AssociatedBundleIdentifiers</key><string>com.maccommander.commanderd</string>
  <key>RunAtLoad</key>                  <true/>
  <!-- Restart after a crash or a non-zero exit (75 = restart me). A clean exit 0 stays stopped. -->
  <key>KeepAlive</key>
  <dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key>           <integer>5</integer>
  <!-- Time to finish the action journal before launchd sends SIGKILL. -->
  <key>ExitTimeOut</key>                <integer>20</integer>
  <key>ProcessType</key>                <string>Standard</string>
  <key>WorkingDirectory</key>           <string>@HOME@/Library/Application Support/MacCommander</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>                     <string>@HOME@</string>
    <key>PATH</key>                     <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <!-- NFR-01: 40 MB ceiling. -->
    <key>GOMEMLIMIT</key>               <string>40MiB</string>
    <key>GOGC</key>                     <string>50</string>
  </dict>
  <key>SoftResourceLimits</key>
  <dict><key>NumberOfFiles</key><integer>4096</integer></dict>
  <!-- Crash and panic output only. The real log is written by the daemon (§8.6). -->
  <key>StandardOutPath</key>            <string>@HOME@/Library/Logs/MacCommander/launchd-commanderd.log</string>
  <key>StandardErrorPath</key>          <string>@HOME@/Library/Logs/MacCommander/launchd-commanderd.log</string>
</dict>
</plist>
```

`packaging/com.maccommander.helper.plist.in`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>                      <string>com.maccommander.helper</string>
  <key>Program</key>                    <string>@PREFIX@/Commander.app/Contents/MacOS/Commander</string>
  <key>AssociatedBundleIdentifiers</key><string>com.maccommander.helper</string>
  <key>RunAtLoad</key>                  <true/>
  <!-- Needs the window server (Accessibility, ScreenCaptureKit, status item). -->
  <key>LimitLoadToSessionType</key>     <string>Aqua</string>
  <key>KeepAlive</key>
  <dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key>           <integer>5</integer>
  <key>ExitTimeOut</key>                <integer>10</integer>
  <key>ProcessType</key>                <string>Interactive</string>
  <key>StandardOutPath</key>            <string>@HOME@/Library/Logs/MacCommander/launchd-helper.log</string>
  <key>StandardErrorPath</key>          <string>@HOME@/Library/Logs/MacCommander/launchd-helper.log</string>
</dict>
</plist>
```

`install.sh` renders `@PREFIX@` and `@HOME@` with `sed`, writes `~/Library/LaunchAgents/<label>.plist` (mode 0644), and runs `plutil -lint` on each.

### 8.2 Install sequence (`make install`)

1. Check prerequisites: macOS 14 or later, the signing identity exists, both bundles pass `make verify`, `~/Library/Application Support/MacCommander/` is `0700` (created if absent), `~/Library/Logs/MacCommander/` exists.
2. Exclude the daemon's disposable folders from Time Machine (U35): create `AS/brain/run/` and any cache folder under `AS/`, then `tmutil addexclusion` on each (a per-path "sticky" exclusion that needs no administrator rights). The database and its backups are **not** excluded. If `tmutil` fails the install prints a warning and carries on (no destination is configured on this Mac today). The daemon re-applies the exclusion when it creates a new run or cache folder.
3. Stop any running agents: `launchctl bootout gui/$UID/com.maccommander.commanderd` and `.../com.maccommander.helper`, ignoring "not loaded".
4. Copy the bundles into `$PREFIX` with `ditto` to a `.new` sibling, then `mv` them into place (§8.5).
5. Write the two plists from the templates. `plutil -lint`.
6. `launchctl bootstrap gui/$UID ~/Library/LaunchAgents/<label>.plist` for each, then `launchctl enable gui/$UID/<label>`. The first time, macOS may show a "Background Items Added" notification (**V-11**).
7. Run `commanderd doctor`, which waits for the socket, calls `hello`, and prints the grant table (§8.3). It exits 0 even if grants are missing: that is the next step, not a failure.

### 8.3 First-run permission onboarding (SEC-02)

The dashboard's Settings → Permissions panel and `commanderd doctor` use the same table. `commanderd` asks the helper for `system.permissions`, probes Full Disk Access itself, and shows each row with an **Open Settings** button. The button runs `open "<url>"` from the daemon (a child of the daemon, which needs no grant).

| Grant | Held by | How the daemon learns the state | Settings URL (older scheme, still accepted) | 
|---|---|---|---|
| Accessibility / override | `Commander.app` | `system.permissions.accessibility` | `x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility` |
| Post events (keyboard and mouse input) | `Commander.app` | `system.permissions.post_event` | `x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent` |
| Screen Recording | `Commander.app` | `system.permissions.screen_recording` | `x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture` |
| Full Disk Access | `commanderd.app` | its own probe: `open` and `close` of the user TCC database (§1.4) | `x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles` |
| Automation (System Events) | `Commander.app` | `system.permissions.automation_system_events` | `x-apple.systempreferences:com.apple.preference.security?Privacy_Automation` |
| Background items | both | No API reports approval for hand-written plists. Use `launchctl print gui/$UID/<label>` and report "running or not" | `x-apple.systempreferences:com.apple.LoginItems-Settings.extension` |
| Location (optional) | `Commander.app` | `system.permissions.location` | `x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices` |

The URL anchors for the **new 27.3 panes** (System & App Protection Override and the narrower Accessibility pane) are not known. The row should fall back to the Privacy & Security root, `x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension`, and **V-06** records which anchors work.

**Order and rules**
1. **One request at a time.** The dashboard calls `permissions.request{kind}` for one row, then waits. The helper uses the API that registers the app in the list for that kind (`AXIsProcessTrustedWithOptions` with the prompt option, `CGRequestPostEventAccess`, `CGRequestScreenCaptureAccess`, or `AEDeterminePermissionToAutomateTarget` with `askUserIfNeeded: true`). On 27.3 the first is reported not to prompt and not to list the app, so **V-06** decides which call to make, and the panel instructions always include the manual route: open the pane, press **+**, choose `~/Applications/MacCommander/Commander.app` (or drag it in).
2. **You answer every consent screen.** Neither process ever presses anything in System Settings or in a TCC prompt (HP-04, §3.4). The panel says so.
3. **Detection**: the daemon polls `system.permissions` every 2 s while the Permissions panel is open and not at all otherwise. The helper also emits `permissions.changed` when it sees the `com.apple.accessibility.api` distributed notification (V-18). While polling, the helper reads state, it does not ask again.
4. **Restart-required grants.** Full Disk Access and (on some versions) Screen Recording apply only to processes started after the grant. When the daemon sees the file-system probe still failing right after you enable the switch, the panel shows "Restart needed". Pressing it makes the daemon `exit(75)` (the helper does the same on `helper.restart`). launchd restarts it within 5 s.
5. **Folder-scoped Full Disk Access (27.3).** If you grant folders instead of everything, `commanderd` reports `partial` and lists which of its scan roots work (INV-03: "unavailable: needs Full Disk Access"). Scans must treat `EPERM` on a root as "not granted", not as an error. **V-07** checks how a partial grant behaves.
6. **Automation** is requested only when you first use a feature that needs it (login items). It is never part of the default onboarding.

### 8.4 Uninstall that leaves nothing behind

`make uninstall` removes the installed program and everything transient. `make purge` also removes data and secrets. Neither touches anything outside Commander's own paths.

| Step | `uninstall` | `purge` adds |
|---|---|---|
| Write the `PAUSE` file (so nothing acts during removal) | ✓ | |
| `launchctl bootout` both labels, `launchctl disable` them | ✓ | |
| Remove `~/Library/LaunchAgents/com.maccommander.*.plist` | ✓ | |
| Remove `~/Applications/MacCommander/` | ✓ | |
| Remove `helper.sock`, `tmp/`, `PAUSE`, `~/Library/Logs/MacCommander/` | ✓ | |
| `tccutil reset All com.maccommander.helper` and `... com.maccommander.commanderd` (prints a warning if it fails or does not cover the 27.3 override list) | ✓ | |
| Tell you which System Settings rows may remain and how to remove them (select the row, press **−**) | ✓ | |
| **Keep** `~/Library/Application Support/MacCommander/audit-anchors.log` (U26: the anchors live in the data folder, so `uninstall` leaves them with the database, and they are what proves the audit log was not edited) | ✓ (kept) | |
| Remove `~/Library/Application Support/MacCommander/` (database, config, quarantine, brain folder, notebook, **`audit-anchors.log`**) | | `--purge-data` |
| Remove `~/.claude/projects/` transcripts created for the brain working folder (BRN-08) | | `--purge-data` |
| Delete Keychain items with service names starting `com.maccommander.` (`security delete-generic-password -s ...`, one per known service) | | `--purge-secrets` |
| Remove the self-signed certificate and key | | `--purge-signing` (separate, because losing it resets every grant) |
| `tailscale serve` entries Commander added (the install only records what it added) | | `--purge-data` |

Restored items the daemon **quarantined** earlier (SPEC §7.3, §12) are listed by `uninstall` and left in place unless `--purge-data`, which first prints what would be deleted and asks. Nothing in the uninstaller needs sudo. Root-owned quarantine under `/Library/Application Support/MacCommander/quarantine/` (SPEC §7.4) is **not** removed by it. The script prints the one `sudo rm -rf` line for you to run if you want it gone.

Verification: `make doctor` after an uninstall reports no matching launchd jobs, no files under the paths above, and `tccutil`-visible entries only where the OS keeps them.

### 8.5 Upgrade without losing grants

A grant survives if **the bundle ID and the signing certificate stay the same**, and the path stays the same for the launchd plist. So:

- **OPS-01 [P0]** An upgrade never changes the bundle ID or the certificate. The certificate's 10-year validity is far beyond any upgrade; the backup (§7.3) is the recovery path.
- **OPS-02 [P0]** The install replaces bundles in place: `ditto src "$PREFIX/Commander.app.new"`, `mv "$PREFIX/Commander.app" "$PREFIX/Commander.app.old"`, `mv "...new" "...Commander.app"`, then deletes `.old` after the new process has said `hello`. If the new helper does not come up within 20 s, the script moves `.old` back.
- **OPS-03 [P0]** Order: stop the daemon, stop the helper, replace both, start the helper, then the daemon. The daemon's `hello` checks `proto`, and the dashboard shows a version mismatch rather than failing silently.
- **OPS-04 [P1]** `commanderd` writes its action journal before any action (NFR-11), so stopping it mid-upgrade never loses an approved action.
- **OPS-05 [P1]** After an upgrade the daemon compares the signing requirement string (`codesign -dr -` for both bundles) with the one stored from the previous run. A change is reported as "grants will need to be given again", before the user sees the symptoms.
- **V-04** (in §9) tests this directly: replace the executable, restart, and confirm every grant still works with no dialog.

### 8.6 Logs (NFR-13)

| Source | Where | Rotation |
|---|---|---|
| `commanderd` | `~/Library/Logs/MacCommander/commanderd.log` (JSON lines) | In process: rotate at 5 MB, keep 5 (NFR-13) |
| Helper | `~/Library/Logs/MacCommander/helper.log` (JSON lines) | In process: rotate at 2 MB, keep 3. Written by a small `O_APPEND` writer with a `stat` check on each 100th line. |
| launchd capture (stdout and stderr, Swift runtime traps, Go panics) | `launchd-commanderd.log`, `launchd-helper.log` | Each daemon **truncates its own file at startup if it is over 1 MB**. These files should normally be empty. |
| Crash reports | `~/Library/Logs/DiagnosticReports/Commander-*.ips` and `commanderd-*.ips` | The existing FSEvents crash watcher (SPEC §6.2) picks them up. |
| Unified log | `os.Logger(subsystem: "com.maccommander.helper", category: ...)`, levels `error` and `fault` always, `info` and `debug` only when `helper.debug = true` | Managed by the system. Use for live debugging: `log stream --predicate 'subsystem == "com.maccommander.helper"'` and `--predicate 'subsystem == "com.apple.TCC"'`. |

**os_log versus files**: the unified log is cheap and rotated by the system, but it is awkward to read after the fact, dynamic strings are redacted as `<private>` unless marked public, and entries age out. A file is predictable and the dashboard can tail it. Both are used: **files for the record, os_log for live debugging.** `newsyslog` is not an option, because user-level rotation rules need root.

- **OPS-06 [P0]** Dialog text, window titles, field values and file names never go to the log or to the unified log at a persistent level. Logs hold ids, bundle IDs, kinds, button *titles* the helper pressed, error codes and timings. The fingerprint is logged, the text is not.
- **OPS-07 [P0]** Every mutating call is logged by the helper (method, target, outcome, `idem`) in addition to the daemon's audit record (POL-04), so the helper's own record survives a daemon bug.
- **OPS-08 [P1]** Operations: `make doctor` (read-only) prints, for each bundle, `codesign -dr -`, the launchd state (`launchctl print gui/$UID/<label>`, trimmed), whether the socket exists with the right mode, the result of `hello`, the grant table, and the footprint of both processes from `footprint`.

---

## 9. Verify in M0

M0 spikes S2 (TCC and launch topology) and S3 (dialog watcher) depend on these. Each item names what to do, what a pass looks like, and what decision it feeds. Items marked **(owner)** need you at the keyboard, because they involve consent screens that Claude must not answer. Mark every item pass, fail or "different from spec" and paste the evidence into the S2/S3 notes.

### S2: identity, grants and launch topology (V-01 to V-12)

| ID | What to do | Pass means | Feeds |
|---|---|---|---|
| **V-01** | Run `make-signing-cert.sh` **(owner)**. Build, sign and install trivial `Commander.app` and `commanderd.app` (each only runs a probe loop for its grant). Grant the three grants. Rebuild and `make dev` three times, changing one byte of code each time. Then deliberately re-sign one bundle ad-hoc as a **control**. | After each rebuild, every probe is still "granted" with no dialog. The ad-hoc control loses at least one grant. `codesign -dr -` shows the expected `identifier ... and certificate leaf = H"..."`. Also: a p12 from `/usr/bin/openssl` imports, and the self-signed identity is accepted by `codesign` once trusted for code signing. | SEC-01, D10, §7.3 |
| **V-02** | Start the helper five ways: (B) as the launchd job in §8.1, (A) with `SMAppService.mainApp.register()`, (C) through `open -a`, (D-direct) as a plain child of a test daemon, (D-LS) from the daemon via `open -g -j`. For each: `launchctl procinfo <pid>` (responsible path), and the `com.apple.TCC` log lines for an AX call and for a screenshot. | B and A and C and D-LS: the grant is looked up under the **helper's** identity and the calls succeed. D-direct: attributed to the daemon, or fails. | §1.5 decision, HP-02 |
| **V-03** | Reboot with auto-login. Do not touch anything. | Both agents are running within 60 s of the desktop appearing. The helper passes an AX probe and a screenshot without a dialog. | §1.1, OPS |
| **V-04** | Replace each executable in place (§8.5), `kickstart -k`, and probe. Also move the helper bundle to another path **without** changing the plist and see what breaks. | In-place upgrade: no dialogs and all probes pass. A moved bundle behaves as predicted (path-based entries break, bundle-ID entries keep working). Documents the real rule for this macOS. | §8.5, OPS-01..03 |
| **V-05** | **(owner)** On 27.3, with the helper installed: which pane shows it, and what does each need? Test, with the full override and with "Choose Apps": (a) `AXObserver` registration and tree reads, (b) `AXPress`, (c) `CGEvent.postToPid`, (d) ScreenCaptureKit capture, (e) `AXIsProcessTrusted`. Record the warning screens and the menu-bar indicator behavior (does it show while the helper only *watches*?). Also try "ask every time". | Commander works with the full override, "ask every time" off. Record exactly which of (a) to (e) need it. If (a) works without any grant, say so. | §1.3, §10 note 1 |
| **V-06** | **(owner)** On 27.3, call each of `AXIsProcessTrustedWithOptions(prompt: true)`, `CGRequestPostEventAccess()`, `CGRequestScreenCaptureAccess()` and `AEDeterminePermissionToAutomateTarget(askUserIfNeeded: true)` once, from a fresh identity, and record: alert shown, app added to the list or to "Recently Requested", anything else. Record which `x-apple.systempreferences:` anchors open which pane (the old `com.apple.preference.security?Privacy_*` ones and `com.apple.settings.PrivacySecurity.extension`). | A procedure that gets the helper into the right list with the fewest manual steps. A working URL per row for §8.3. | `permissions.request`, §8.3 |
| **V-07** | **(owner)** Give `commanderd.app` Full Disk Access for **folders only**, then everything. Probe: the TCC.db `open`, `~/Library/Mail`, `~/Library/Messages`, `~/Library/Safari`. Does a running process see the grant immediately or only after a restart? | Behavior documented for partial and full grants, and for restart. | INV-03, §8.3 |
| **V-08** | Full Disk Access for the same Go code as (a) a bare executable listed by path, (b) `commanderd.app`. Try adding each with **+** and by drag and drop, started by launchd. | (b) works and appears in the list. If (a) also works, record it, but the bundle stays because it is the better-supported path. | HP-03 |
| **V-09** | From `commanderd.app` (with Full Disk Access), spawn `/bin/ls ~/Library/Safari` with plain `os/exec`, then through a cgo `posix_spawn` with `responsibility_spawnattrs_setdisclaim`. | Plain spawn inherits Full Disk Access. Disclaimed spawn does not. This tells you whether the `claude` child can be kept away from it. | §1.4, §10 note 4 |
| **V-10** | Take a screenshot with `SCScreenshotManager` (a) after the grant, (b) in a freshly started helper right after granting, (c) after revoking the grant in Settings. Watch for any "window picker" alert. Record the error domain and code for (c). Note the date. Re-check after 7, 30 and 35 days for the periodic re-confirmation. | (a), (b) work, or (b) needs a restart and the daemon knows it. (c) gives the user-declined error, which the helper maps to `screen_recording_denied`. A date for any re-confirmation seen on 27.3. | §5 |
| **V-11** | Install the hand-written agents (B) and watch what macOS 27.3 shows: notification, entries in Login Items & Extensions, whether an approval is needed for the helper to run, and what a self-signed developer is called. Compare with `SMAppService.agent` and `.mainApp`. | B runs without a manual approval, or the approval is a single switch. If it needs more, topology A with the `open -g -j` watchdog is the fallback. | §1.5 |
| **V-12** | **(owner)** Have the helper run the fixed `osascript` login-item listing. Which name does the Automation prompt show (helper or osascript)? What happens on a repeat? | The grant is attributed to `Commander.app`, and `system.permissions` can report it. If it is attributed to `osascript`, the feature is dropped or moved to a tiny Apple Events call inside the helper. | §1.4, `system.login_items` |

### S3: dialog watcher and safe acting (V-13 to V-23)

| ID | What to do | Pass means | Feeds |
|---|---|---|---|
| **V-13** | **(owner)** Run the owner-logging loop described under §3.4 while triggering the listed system dialogs. | A table of observed owners (bundle ID, path, activation policy, window layer) for: authorization sheet, TCC consent, Gatekeeper, shut-down confirmation, override warning screens, Screen Recording re-confirmation if it appears. Replaces the guessed list in §3.4. Also records the System Settings window titles and `AXIdentifier`s for the Privacy panes. | DW-02, SAFE-11 |
| **V-14** | Run the helper under load: 80 apps, 150 windows (open real apps), the observers attached, 10 minutes idle, then 200 window switches. Record `footprint`, CPU (`ps -o %cpu,time`), and wakeups. Then capture 20 screenshots and watch the footprint 60 s later. Compare with and without `beginActivity`. | Idle footprint ≤ 20 MB, ≤ 0.1% CPU. After screenshots, within 3 MB of pre-capture. If not, MEM-06 (capture worker). | NFR-02, MEM-05, MEM-09 |
| **V-15** | With the AX grant, read `AXEdited` and `AXDocument` on a **dirty** and a **clean** document in TextEdit, Pages (if installed), Preview, Xcode (if installed), VS Code (Electron), Terminal with a running command. Press **Quit** through `apps.quit`. | A table of what is detectable. Confirms the guard in §4.3 against at least TextEdit and Preview, and shows exactly which app types are not covered (for §10 note 6). | §4.3 |
| **V-16** | Lock the screen, unlock it, put the display to sleep, fast-user-switch. Log: the distributed notifications, `CGSSessionScreenIsLocked`, and `NSWorkspace` session notifications. Try a screenshot and an AX read while locked. | Which signals are reliable on 27.3. The helper returns `screen_locked` on the right ones. | SAFE-04 |
| **V-17** | Focus a password field in Safari, then turn on Secure Keyboard Entry in Terminal. Read `IsSecureEventInputEnabled()` and the I/O Registry `kCGSSessionSecureInputPID`. | The helper reports `enabled:true` and names the holder. | SAFE-02, `system.secure_input` |
| **V-18** | Toggle each grant in Settings while the helper runs. Log whether `com.apple.accessibility.api` fires, and the latency to `AXIsProcessTrusted()` changing. | `permissions.changed` can rely on it, or the daemon must poll during onboarding (§8.3 already does). | §2.8 |
| **V-19** | Trash a test file with `FileManager.trashItem`, `NSWorkspace.recycle` and a Finder Apple Event. Check each in Finder for **Put Back**, and check `~/.Trash` naming for collisions. | Decide which API the helper uses. The daemon's undo uses the returned path either way. | §4.5, POL-05 |
| **V-20** | Build a dialog corpus: an `NSAlert` with 3 buttons, a Save sheet in TextEdit, a Save panel, a custom Electron dialog (`AXManualAccessibility` off, then on), a Docker-style update window, a dialog from a hung app. Run the watcher and `dialogs.respond`. | Every high-confidence case is detected in under 1.5 s with stable fingerprints. The Electron case is reported only when its mode is on. The fingerprint mismatch path fails closed. | DW-03..05, §3.5 |
| **V-21** | Peer authentication: connect from (a) the real daemon, (b) a same-user ad-hoc binary, (c) a binary signed with a different self-signed key, (d) a copy of the daemon at another path with the same signature. | (a) accepted. (b), (c) rejected before any byte is read. (d) accepted (identity, not path). Logs show the rejection without peer data. | §2.2, RPC-01 |
| **V-22** | The `PAUSE` file: create it with the daemon stopped. Confirm the helper refuses mutating calls and `killswitch.pressed` is emitted on the next connect. Remove it and confirm calls work again only after a daemon `status.set{paused:false}`. | The kill switch works without the daemon. | SAFE-12, POL-06 |
| **V-23** | List the bundle IDs of the password managers and Keychain Access actually installed or likely (1Password, Bitwarden, KeePassXC, Dashlane, LastPass, Passwords) with `mdls -name kMDItemCFBundleIdentifier`, open one, and capture the display with it excluded (SHOT-08). | The built-in list holds verified IDs, and the excluded window is absent from the image. | SHOT-08, U24 |

**Exit criteria for S2 and S3 (refine SPEC §15):** **S2** (V-01 to V-12): V-01 to V-05, V-08, V-10 and V-11 passed or understood, the rest recorded; topology B (§1.5) and the self-signed identity (§7.3) confirmed or replaced by what was observed. **S3** (V-13 to V-23): V-13, V-14, V-15, V-20, V-21 passed or understood, the rest recorded; the system-UI list (§3.4) replaced by what V-13 observed.

---

## 10. Notes for the spec owner

Written against SPEC v0.1. **Status after SPEC v0.2:** notes 2 (topology), 3 (bundle wrapper), 4 (FDA inheritance), 5 (Automation on the helper), 6 (unsaved work), 7 (UI-04 panes) and 9 (D10 self-signed) are now in SPEC §4.1, §6.6, §10.1, §10.2 and SEC-01 and are kept here only as the reasoning. Notes 1, 8, 10 to 14 are still open or are M0 questions.

1. **§10.2 predates macOS 27.3.** This Mac runs 27.3, where Apple split "Device Control and Data Access" into **System & App Protection Override** and a narrower **Accessibility** (entitlement-gated, for assistive technology), added per-app and ask-every-time modes and a transparency indicator, changed the Full Disk Access flow (warnings, folder scope), and reportedly stopped `AXIsProcessTrustedWithOptions(prompt)` from showing an alert or listing the app. The §10.2 table, SEC-02 and the S2 spike need rewording around those panes. Sources: Apple Developer News, "Updates to Device Control and Data Access, and Full Disk Access in macOS" (2026-11-16); forum threads 860570, 860768, 859368, 857997; 9to5Mac and Huntress write-ups. The entitlement details were still pending at that date.
2. **§4.1 says the helper is a "login item via `SMAppService`".** This document recommends a launchd LaunchAgent for both executables (§1.5), for crash restarts and scriptability, with `SMAppService` and a `open -g -j` watchdog as the fallback. M0 decides (V-02, V-11).
3. **§4.1 and §14 do not mention wrapping `commanderd` in a bundle.** A bare Go binary is an unreliable Full Disk Access client on macOS 26 and 27 (§1.4, HP-03). `packaging/` needs two `Info.plist` files, two entitlements files and the signing script, and the repository layout needs `packaging/commanderd.app` as a build output. Not a change to the Go code.
4. **Full Disk Access is inherited by everything `commanderd` spawns.** That includes `shell_readonly`, `shell_exec`, `brew`, `du`, `mdls` and the `claude` CLI. §10.1's sensitive-path denylist therefore cannot lean on TCC. It must be enforced in the tools, and the `claude` child should be spawned with the disclaim attribute if V-09 shows it works.
5. **§10.2 puts Automation on "`commanderd` or `Commander.app`".** Decide on the helper (§1.4). A grant for System Events on the daemon would also pass to its children.
6. **"Commander never discards unsaved work" (§0, §5.6, §6.6) is best-effort.** It holds for document-based apps through `AXEdited` and a Save sheet check. Apps with in-memory drafts that quit without asking (Electron apps, terminals with running jobs, browsers with forms) cannot be detected by any AX check. Suggested wording: "never discards unsaved work in apps that report it", plus a rule that the **first** quit of any app with a non-document model needs an explicit approval, and that `apps.quit` is never issued by a rule for those apps.
7. **§6.6 UI-04's example ("open System Settings and turn on X") conflicts with "Commander never defeats TCC".** If the helper can drive the Privacy & Security pane it can grant itself access. The helper therefore refuses to act in the Privacy & Security, Login Items & Extensions and 27.3 override panes (§3.4). Other panes are allowed. UI-04 should say so.
8. **§6.6 says AXObservers watch "system UI processes".** Only an explicit list is watched, and every Apple UI agent is notify-only (§3.4). `AXSheetCreated` must be registered on each window, not on the app element, so the "register one observer per app" description is incomplete.
9. **§1 lists "Swift" among toolchains without saying what is installed.** It is Command Line Tools only: Swift 5.10, SDK 14.4, no Xcode, and `security find-identity` shows **zero** code-signing identities. D10's first option (Apple Development certificate) is not possible today without installing Xcode and signing in with an Apple ID. This document picks self-signed (§7.3).
10. **§10.2's "recent macOS versions may ask you to confirm [Screen Recording] again from time to time"** comes from the macOS 15 behavior. It is not confirmed for 27.x (§5). Keep the wording, but the helper must treat any capture as able to fail.
11. **§6.1 gets thermal state from the helper only.** If the helper is down, thermal data disappears. The same level is published to every process through the `com.apple.system.thermalpressurelevel` notification key (libnotify), which `commanderd` could read through cgo without the helper. **Verify in M0** before relying on it.
12. **POL-06 says the `PAUSE` file works even when the daemon is wedged.** That is only true if something besides the daemon reads it. §4.4 makes the helper do so (SAFE-12). The daemon doc should say the same for the daemon's own tool server.
13. **Mac mini operations.** Auto-login is currently set and FileVault is off. Turning FileVault on disables auto-login, and then neither agent starts after a reboot until someone logs in. This belongs in the operations notes (§8.1 table row "Session"), and Settings → Permissions could show it.
14. **NFR-02 has a measured floor.** A bare AppKit accessory app on this Mac measures 7.4 MB (§6.1), so 20 MB is achievable but not lavish. NFR-13's "5 × 5 MB" is read here as per component for the daemon and 3 × 2 MB for the helper (§8.6).

**What could not be verified here** (everything marked V-nn above, in short): how TCC attributes grants to a launchd-started process on 27.3 and whether a bundle-wrapped Go binary is a valid Full Disk Access client; what the 27.3 override flow requires of a self-signed app; whether read-only AX use needs any grant; the owners of the system dialogs (SecurityAgent and the others); the Screen Recording re-confirmation on 27.x; the real memory and CPU cost of the dialog watcher with many apps; whether a hand-written LaunchAgent needs an approval on 27.3; and Put Back behavior of the Trash APIs. No grant, signing, launchctl or keychain change was made on this Mac; the only things run were read-only checks and two throwaway memory probes (a bare AppKit app, and one linking ScreenCaptureKit) built and run in the session scratch folder.
