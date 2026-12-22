# mac-commander

A Go daemon that watches this Mac, with Claude as its brain and the owner approving what it does.

- `make check` must pass. It covers formatting, vet, all tests and whether `web/app.js` matches `web/src/`; after a change there, run `go generate ./web`.
- `docs/SPEC.md` is authoritative, then `docs/spec/decisions.md`, then the other files in `docs/spec/`. Code and tests cite their ids, such as PL-03. When a change goes against one, ask, and record what was decided as a new U entry in `decisions.md`.
- An installed copy runs on this Mac with the owner's data. Try things with `make dev`, which has a data folder of its own, and use `cmd/dev/fakeclaude` where the real `claude` isn't needed, because that uses the owner's plan.
- `make install` replaces the copy that runs, so ask first. `make purge` deletes its data, logs and Keychain items, and is blocked for agents.
- Never print the values of its Keychain items (`com.maccommander.*`): they would stay in the transcript.
