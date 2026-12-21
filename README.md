<img src="assets/icon.svg" width="64" height="64" alt="">

# mac-commander

An ultra-low-memory agent that watches this Mac, explains what's going on, and (from milestone M4) fixes things with your approval. Claude is the brain, through the `claude` CLI on your own plan. You talk to it in a small dashboard or in a private Discord channel.

- `commanderd`: a Go daemon (about 20–30 MB). It runs the metric collectors, inventory and storage analysis, the dashboard, the Discord bot, the Claude session manager and its MCP tool server.
- `Commander.app`: a Swift helper for accessibility, screenshots and dialogs. Coming in M5.

The spec lives in [docs/SPEC.md](docs/SPEC.md), with detailed companion docs in [docs/spec/](docs/spec/).

## Install

```sh
MC_DISCORD_ENABLE=1 make install   # LaunchAgent in ~/Applications/MacCommander, no admin rights
make uninstall                     # removes the agent; keeps your data
make purge                         # also removes data, logs and Keychain items
```

The install does three things:

- It writes `~/Library/Application Support/MacCommander/config.toml`. Every key is optional; see [data.md §5](docs/spec/data.md).
- It adds a Tailscale Serve entry, so the dashboard is reachable from your tailnet (never Funnel) at `https://<this-mac>.<tailnet>.ts.net:7777`.
- It starts the daemon.

**First run:** open the setup link on this Mac to choose the dashboard passphrase:

```sh
open "$(cat ~/Library/Application\ Support/MacCommander/setup-url)"
```

Forgot it? Run `~/Applications/MacCommander/commanderd.app/Contents/MacOS/commanderd reset-passphrase`.

**Discord:** the bot token is stored in the Keychain. Import it with `commanderd discord import-token [--delete] [path]`. The bot lives in `#mac-commander` and answers only its owner.

## Develop

```sh
make check          # what a change must pass: formatting, vet and all tests
make build          # bin/commanderd
make dev            # run against ./build/dev, never your real data
go generate ./web   # rebuild web/app.js from web/src/*.js
```

The dev harnesses live in `cmd/dev/`:

- `mockdash`: the dashboard against fake data
- `fakeclaude`: a stand-in for the `claude` CLI
- `brain`, `collect`, `inventory`, `web`: one component each

Logs go to `~/Library/Logs/MacCommander/commanderd.log`.
