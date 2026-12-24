# By category

Part of [Terminal policy](../terminal-policy.md).

The rules name check **categories**, never tools. Each language binds its own command prefixes to the categories in `toolchains` of `.agent/terminal-guard/allowlist.json`, the one place a tool is named; its `examples` hold candidate bindings to copy. A run that needs a category its language leaves unbound halts with a discovery report naming the binding to add.

| Category | What it proves or does | Admitted to |
|---|---|---|
| `typecheck` | read-only type-check over every target | every session |
| `lint` | read-only lint (never a `--fix` or `--write` flag) | every session |
| `format-check` | read-only format check | every session |
| `doc` | documentation verification over private and public items alike, unresolved cross-references denied | every session |
| `format` | rewrites one package's layout only | `run-checks`, in a unit's worktree; the build roles and `validate` the `roles` map names |
| `test` | runs the package's tests and executable documentation examples | `run-checks`; `implement`, `revise`, `optimize`, `amend-adopted`, and `validate` in their worktree |
| `bench` | runs the package's microbenchmarks | `run-checks`; `implement`, `revise`, and `optimize` in their worktree |
| `advisory` | checks dependencies against an advisory database | `run-checks` |
| `fuzz` | runs a fuzz target at its configured cadence | `run-checks` |

`mkdir` (directory creation, which the file tools cannot do) is admitted to the roles the `roles` map names.

**Denied, and why:**

- file read/search (`cat`, `head`, `grep`, `find`, `ls`) — gate 1: use Read / Grep / Glob
- web fetch (`curl`, `wget`) — gate 1: use the internal fetch tool
- test / app execution — gate 2: state is proven by the compiler, not by running; except the `test`, `bench`, `advisory`, and `fuzz` categories the `roles` map admits to [run-checks](../roles/orchestrators/run-checks.md), the `test` and `bench` categories it admits to [implement](../roles/implementation/implement.md), [revise](../roles/implementation/revise.md), and [optimize](../roles/implementation/optimize.md) in their worktree, and the `test` category it admits to [validate](../roles/planning/validate.md) in its worktree after it applies edits, and to [amend-adopted](../roles/implementation/amend-adopted.md) in its worktree
- mutation (a git command no `root` or `run-git` entry admits, a `--fix` or `--write` flag, file writes) — gate 2; except the path-scoped moves and deletes admitted to the root session and [run-git](../roles/orchestrators/run-git.md) ([engine](engine.md))
- installs (any package manager's add or install) — gate 2: mutation + network + supply chain
