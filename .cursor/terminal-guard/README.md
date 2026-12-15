# Cursor terminal guard

Enforces [docs/agents/process/terminal-policy.md](../../docs/agents/process/terminal-policy.md) in Cursor. Cursor is a **script-hook** environment: `beforeShellExecution` runs a script that can hard-**deny** a command before it executes. This is the robust path — Cursor's built-in allow/deny lists have documented bypass gaps, so the hook is what actually enforces.

## What's here

- `../hooks.json` — wires `beforeShellExecution` to the guard (fixed path Cursor requires).
- `guard.mts` — imports the engine at `.agent/terminal-guard/engine.mts` + Cursor's deny envelope; its branch contract is `interaction.spec.md` and its tests `guard.test.mts`.
- reads `../../.agent/terminal-guard/allowlist.json` — the shared allowlist (see below).

## Activate

`hooks.json` is already in place. If you already had a `.cursor/hooks.json`, merge the `beforeShellExecution` entry into your existing `hooks` object rather than overwriting. Requires Cursor 1.7+ (agent hooks). Reload the window after adding hooks.

## Runtime

The guard runs under Node 22.18+, which strips TypeScript types natively. The `.mts` extension makes it an ES module whatever `package.json` lies above the repo. The command in `../hooks.json` is repo-relative:

```json
{ "command": "node .cursor/terminal-guard/guard.mts" }
```

### Requirements and limits

- **Node version.** The `node` on the `PATH` is 22.18 or later, the first release that strips TypeScript types without a flag. An older Node cannot load the guard, and the hook errors.
- **Working folder.** Cursor runs hook commands from the repo root, where the repo-relative path resolves. A hook run from any other folder cannot find its script, and the hook errors.
- **A hook that errors.** With `failClosed` at its default, false, Cursor lets the command run unguarded.

## Set the allowlist

The allowlist lives **once**, shared by every script-hook environment, in [`.agent/terminal-guard/allowlist.json`](../../.agent/terminal-guard/allowlist.json). It names tools in one place: `toolchains`, which binds each language's command prefixes to check categories. `allow`, `root`, and `roles` admit categories (`@typecheck`) and a few literal prefixes. To bind your language's toolchain, copy its entries from `examples` into `toolchains`:

```json
{ "toolchains": { "typescript": { "typecheck": ["tsc --noEmit"], "lint": ["eslint"], "test": ["vitest run"] } } }
```

Entries under `root` are admitted, in addition to `allow`, to the root session, where the orchestrator runs, with the path-scoped moves and deletes of `paths`. Cursor carries no role into its hooks, as `.agent/scope-guard/README.md`, "Environment contract", records, so this guard decides every command as the root session's: the `allow` entries, the `root` entries, and `paths`, for a dispatched run alike.

Rules for entries (full spec in the policy doc):

- Each expanded entry is a **literal command prefix** — `cargo check` also permits `cargo check -p domain`.
- A command with any shell metacharacter (`; & | > < ` `` ` `` ` $ ( )`) is **always denied**, even if it starts with an allowed prefix (`cargo check && rm -rf x` → denied), outside a receipt suffix (` 2>&1 | Tee-Object <file>` or ` 2>&1 | tee <file>`) naming the file `receipts` maps to the command's prefix or category.
- Only bind commands that pass **both gates**: read-only *and* with no internal-tool equivalent, apart from the exceptions the policy names. Type-check and lint qualify; file reading, web fetch, tests, and anything that mutates or installs do not.

## Limits

- **Hard enforcement, full policy** — Cursor can run the engine, so this adapter blocks exactly per the two-gate test. No approximation.
- The guard only governs the **agent's shell tool**. It does not (and should not) touch the integrated terminal you type into yourself.
- Cursor also exposes Settings → Agents → Approvals & Execution (run modes + allow/deny lists). You can leave those at defaults; the hook enforces regardless. If you set a Cursor *denylist* too, it takes priority and can only tighten, never loosen, this guard.

