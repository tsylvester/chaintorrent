# Lint and documentation-check once, after the edits

Part of [Linting & Proof](../linting-proof.md).

- After the last edit, where the `roles` map of the [terminal-policy](../../terminal-policy/by-category.md) allowlist admits the `format` category to your role, run it once over the package before any check, so a layout difference never reaches the `format-check` category.
- After the last edit, run the package's type-check, lint, and documentation tool once over private and public items alike with unresolved references denied, and resolve every warning and error in your scope; after resolving, run them again, repeating until they are clean or `loopBound` runs (`.agent/orchestrate/settings.json`) have been made.
- After the last edit, run the [line-length](../../turn/line-length.md) check ("Line length check before you return") over every file you touched, and recompose each line it finds before you return.
- In an [implement](../../roles/implementation/implement.md) or [revise](../../roles/implementation/revise.md) run, once those checks are clean, run the package's tests in the run's worktree, resolve each in-folder failure by the dispositions of [test-failure](../../roles/implementation/test-failure.md), and run the checks and tests again, repeating until the tests pass or `loopBound` runs have been made; report each failure that remains.
- Never run them before the first edit or between edits. The work starts from a clean committed state — in an orchestrated run, its worktree's — and proves only its own increment. The one check between edits is a RED proof (see below).
- Use your own linter tool where available; otherwise run the `typecheck`, `lint`, `format-check`, and `doc` categories the package's language binds in the [terminal-policy](../../terminal-policy/by-category.md) allowlist.
- A commit that changes a build manifest or lockfile includes the `advisory` category over the committed lockfile, and an advisory against an admitted version fails the check. The advisory check reads the network, so the [orchestrate role](../../roles/orchestrators/orchestrate.md) runs it in its check pass ([orchestration](../../orchestration/checks-and-live-verification.md)).
- Do not claim an in-scope lint or documentation error is pre-existing and ignore it.
- Evaluate whether each error lies inside your assigned folder or in another folder. Resolve in-folder errors; report errors in another folder and halt or route per [discovery-halt](../../turn/discovery-halt.md) and [roles](../../roles.md).
