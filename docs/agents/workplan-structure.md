# Package, Node Folder, and Executable-Spec Structure

The statement of work lives directly inside the application as **plan-only packages**, **plan-only node folders**, and **module documentation** carrying structured requirement tags and branch contracts. Separate markdown checkbox workplans and `Commit` checkboxes are retired. This topic owns package and node-folder anatomy, plan-only folders, edges, executable module documentation, commits, and the orchestrator's walk across Rust and TypeScript; [tdd-ordering](tdd-ordering.md) owns the intra-folder and inter-folder build order.

Cited by: planning view (`refine`, `frame`, `plan`, `generate`, `validate`, `fix`, `correction`) and implementation view (`implement`, `revise`, `lint-complaint`, `test-failure`, `orchestrate`). Governed by all Process topics.

## Tautological, stateless, and unnumbered

- Module documentation and planning documents state **what must be true** for a folder to meet its requirements — descriptively, tautologically, and idempotently, regardless of implementation progress.
- Never write stateful or historical narration: no `AMENDED`, `CORRECTED`, `REVISED`, `UPDATED`, or `"was X, now Y"` prose. Revise specifications in place; obligation changes on built folders are tracked mechanically through `@vN` tag revisions (below), never prose change logs.
- Never defer authoring decisions (`"check if"`, `"determine whether"`, `"grep for"`): planning roles resolve exact folder module paths, requirement tags, types, and branch outcomes before implementation begins.
- **Nothing is numbered.** Packages, folders, milestones, clusters, requirements, and branches use descriptive relational identifiers — never ordinals (`Phase 2`, `Step 3`).

<a id="node-folder-anatomy"></a>
## Package and node-folder anatomy

- **Node = folder; package = flat child node folders.** A node is a folder, and a package is a folder holding flat child node folders beneath its library module root (`src/lib.rs` in Rust; `src/` in TypeScript). Node folders **never nest** inside other node folders. An executable package wraps a thin binary or CLI entrypoint (`src/main.rs` in Rust; thin CLI entrypoint in TypeScript) around its library root so documentation tests and module checks run uniformly.
- **Types and interfaces have their own node folders.** A family's package holds its product and boundary types, declaration and identifier types, dynamically dispatchable port interface, acceptance function, family call, reconciliation entrypoint (where irreversible), port substitute (where applicable), and family helpers — **each in its own flat node folder** ordered from leaf types up to the family call. Concrete and adapter packages likewise hold flat child node folders, declaring exported entry folders public at the package root (with root re-exports and `provides` barrels forbidden; see [boundaries](boundaries.md)) and internal helper or concrete-type folders package-visible only.
- **No cross-folder edits when building.** A plan-only package's build manifest declares every sibling and third-party dependency its folders will use, and a plan-only folder is declared in its package root when planned, so building a node folder edits **no other folder**.

<a id="plan-only-folder"></a>
## Plan-only packages and plan-only folders

Unbuilt work is a **plan-only package** or **plan-only folder**: its level's built form with the implementation content left empty.

- **Plan-only package.** A package build manifest (`Cargo.toml` in Rust; `package.json` or `deno.json` in TypeScript) declaring its edges plus a package module root (`src/lib.rs` in Rust; package root module in TypeScript) holding only its package documentation, building cleanly as an empty package.
- **Plan-only folder.** Inside a package, a folder declared at the package root whose folder module root (`src/<folder>/mod.rs` in Rust; `src/<folder>/<folder>.ts` in TypeScript) holds **only** its module documentation (cross-references, `Requirements:` tags, and branch contract), building cleanly as an empty module (accompanied, where the folder's dependency-map row declares a microbenchmark, by an empty plan-only `src/<folder>/bench.rs` registered as a `harness = false` `[[bench]]` target in Rust, or an empty plan-only `src/<folder>/<folder>.bench.ts` omitted from package `exports` in TypeScript).
- A plan-only folder is a planned node, not a stub. The no-stubs and every-file-once rules explicitly admit rewriting that folder module root (and any plan-only benchmark file) across the folder's build steps before its node commit.

<a id="edges"></a>
## Edges and documentation verification

- **Definition.** A folder's edges are every folder it names in its own package or another — every source path or `import`/`use` naming another folder, and every cross-reference in its module documentation. Module documentation cross-references the **module path** of each folder it depends on (`[`crate::other_folder`]` or `[`other_pkg::other_folder`]` in Rust; `{@link @workspace/other-pkg/other-folder}` or module link in TypeScript), **never** an item inside one. A plan-only folder's edges are its module-documentation cross-references alone.
- **Planning updates.**
  - Planning a **new** folder declares it in its package root with non-empty `Requirements:` tags and, where it holds a function, a non-empty branch contract.
  - Planning a **change to a built folder** updates its module-documentation cross-references, adds any new package dependencies to its build manifest, updates or versions its affected requirement tags (`REQ-ID@vN`), and adds, removes, or versions affected branch tags (`BRANCH-ID@vN`) in its branch contract — so the walk detects every amended obligation from module documentation alone without planning roles editing test files.
- **Verification.** Every build check runs the documentation tool (allowlisted in [terminal-policy](terminal-policy.md) for all build and lint roles) over private and public items alike with unresolved references denied (`cargo doc --no-deps --document-private-items` in Rust; `deno doc --lint` / JSDoc link verification in TypeScript). Package cycles and folder cycles across the workspace graph are forbidden and refused by the walk as defects.

<a id="executable-spec"></a>
<a id="the-branch-contract"></a>
<a id="the-interaction-spec-is-a-branch-contract"></a>
## Executable spec in module documentation

Each planned or built folder's module documentation carries:

1. **Cross-references** to the module path of every folder it depends on.
2. **A non-empty structured `Requirements:` list** of its assigned requirement tags (`REQ-ID` or `REQ-ID@vN`). Application requirements are assigned **only** to their owning application folders, never to a measurement or compatibility harness.
3. **A branch contract** for each function the folder holds, stating per named branch tag (`BRANCH-ID` or `BRANCH-ID@vN`):
   - **Condition** — the input state, receipt check, or port state selecting this branch;
   - **Decision** — the conformance check, guard, or comparison applied;
   - **Dependency called** — which injected port or inner family call is invoked, if any;
   - **Outcome** — the exact output product/value returned or typed error raised/propagated.

A folder that holds a function has a non-empty branch contract. A folder that holds only types or an interface has **no** branch contract; it proves its requirement tags through executable documentation examples where the folder is public and through tagged in-folder unit tests where the folder is package-visible.

```rust
// src/my_stage/mod.rs — Rust module-documentation executable spec
//! Bounded stage transform over [`crate::my_product`] and [`other_pkg::store_port`].
//!
//! Requirements:
//! - `REQ-STAGE-ACCEPT`
//! - `REQ-STAGE-CUSTODY@v2`
//!
//! Branches (`invoke`):
//! - `BRANCH-UNACCEPTED-FORM`: Condition: received form descriptor not accepted by declaration.
//!   Decision: family acceptance function refuses descriptor before decode. Dependency: none.
//!   Outcome: returns `MyFamilyError` (`ValueRefusal`, `ReceiptFormRefusal`, unconsumed single-use input).
//! - `BRANCH-COMMIT-SUCCESS@v2`: Condition: accepted form and valid encoding.
//!   Decision: receipt decoder produces typed view; store takes custody. Dependency: `store_port::record`.
//!   Outcome: commits single-use wrapper and returns encoded `MyFamilyOutput`.
```

```ts
// src/myStage/myStage.ts — TypeScript module-documentation executable spec
/**
 * @module myStage
 * Bounded stage transform over {@link ../myProduct/myProduct.ts} and {@link @workspace/store-port/call}.
 *
 * Requirements:
 * - `REQ-STAGE-ACCEPT`
 * - `REQ-STAGE-CUSTODY@v2`
 *
 * Branches (`invoke`):
 * - `BRANCH-UNACCEPTED-FORM`: Condition: received form descriptor not accepted by declaration.
 *   Decision: family acceptance refuses descriptor before decode. Dependency: none.
 *   Outcome: returns `MyFamilyError` (`valueRefusal`, `receiptFormRefusal`, unconsumed single-use input).
 * - `BRANCH-COMMIT-SUCCESS@v2`: Condition: accepted form and valid encoding.
 *   Decision: receipt decoder produces typed view; store takes custody. Dependency: `storePort.record`.
 *   Outcome: commits single-use wrapper and returns encoded `MyFamilyOutput`.
 */
```

### Tag matching and obligation surfaces

- **Structured `Covers:` matching.** Every unit test's contract header and every executable documentation example's leading comment carries a structured `Covers:` line naming the exact requirement tag(s) it proves, including any `@vN` revision, and also the exact branch tag (including `@vN`) where the folder has a branch contract (see [tests](tests.md#every-test-states-its-contract)).
- **Executable documentation examples** (`///` doctests in Rust; `@example` JSDoc doctests in TypeScript) carry the **public surface**.
- **Test-file headers** (`test.rs` / `test_*.rs` in Rust; `*.test.ts`, `*.interface.test.ts`, `*.guard.test.ts` in TypeScript) carry the **private obligations**.
- **Contract tests** carry the **declarations** (form conformance, producer, consumer, boundary refusal, and port contracts; see [integrationTest](integrationTest.md#contract-tests)).
- **Plan tests** carry **only the plans the planning documents name** (run at the composition root).
- **No carried cross-folder integration entries.** A property that spans folders is a form property, proven against the owning product package's conformance check.

<a id="element-files-by-language"></a>
## Element files by language

Within a node folder, files are written in dependency order: interface, then builders, then tests, then conformance checks and implementation, wired into the folder's module root at each step (see [tdd-ordering](tdd-ordering.md)).

| Role in node folder | TypeScript | Rust |
| --- | --- | --- |
| folder module root & executable spec | `[folder].ts` carrying `/** @module */` (`Requirements:`, cross-references, branch contract, `@example` doctests) | `mod.rs` carrying `//!` (`Requirements:`, cross-references, branch contract) and `///` doctests |
| interface test | `[folder].interface.test.ts` | — |
| interface | `[folder].interface.ts` | `interface.rs` |
| builders, invalidators & substitutes | `[folder].mock.ts` (exposed via `/test-support` subpath) | `mock.rs`, behind `#[cfg(any(test, feature = "test-support"))]` |
| guard test | `[folder].guard.test.ts` | — |
| conformance check / guard | owning product receipt decoder + `[folder].guard.ts` | owning product receipt decoder (`mod.rs`) |
| unit test | `[folder].test.ts` (may split by behavior as `[folder].*.test.ts`) | `test.rs`, `#[cfg(test)]` (may split by behavior as `test_*.rs`) |
| contract / plan test | `[folder].contract.test.ts` / `[plan].plan.test.ts` (or in-target runner invocation) | `#[cfg(test)]` or `tests/` target invoking reusable contract runner or plan test |
| implementation | `[folder].ts` | `mod.rs` |
| microbenchmark (optional) | `[folder].bench.ts` (omitted from package `exports`) | `bench.rs` (external `[[bench]]` target at `path = "src/<folder>/bench.rs"` with `harness = false`, never declared via `mod bench;` in `mod.rs`, exercising only the public and `test-support` surface) |

External-runtime counterparts (such as Solidity contracts and Foundry tests under a concrete or adapter package) are private to that concrete or adapter package and verified from its test target (see [families](families.md#concretes-adapters-and-ports), [mocks](mocks.md#external-runtime-counterparts)).

<a id="commits"></a>
## Commits and package build unit

- **The orchestrator commits.** The [orchestrate role](roles/orchestrate.md) commits each unit ([orchestration](orchestration.md#units-and-worktrees)) below once it passes validation where its role routes to `validate`, and the format, lint, type-check, documentation, and test checks of its package pass in its worktree with no error and no warning. A commit holds, by path, only the files the unit's runs touched, each lockfile the toolchain rewrote while resolving the unit's manifests, and the [receipts](linting-proof.md#work-receipts) of the checks that proved the unit. No other agent makes a commit.
- **Frame and plan commits.** A frame commit holds one `frame` run's package: its build manifest, its package module root where the run created it, and the root workspace manifest where the run registered it. A plan commit holds one `plan` run's package root declarations, plan-only folder module roots holding their cross-references, and microbenchmark entries and plan-only benchmark files. Each leaves the workspace building and acyclic, because plan-only folders build empty.
- **Planning-document commits.** A planning-document commit holds the planning documents one `refine`, `correction`, or `planning-correction` run edited.
- **Documentation commits.** A documentation commit holds one planned or amended folder's module documentation — its cross-references, non-empty `Requirements:` assignments, and branch contract — once the folder passes validation; for a built folder, the module documentation a [detached](orchestration.md#units-and-worktrees) fix edited, once it passes validation; for a released correction, it holds the module documentation, package roots, and build manifests of the folders that correction updated, once each passes validation. Committed module documentation is the record that it is validated.
- **Node and coupled revision commits.** The node commit holds **one node folder** and touches no other folder, made once that folder meets its requirements and passes review (`validate`). Where a single released correction alters a type or signature across already-built folders, a **coupled revision commit** holds the revised folders of that correction together once every affected package meets its requirements and passes review.
- **"Meets its requirements"** means the folder's package builds, its tests and documentation check pass, and every current requirement tag and branch tag declared in the folder's module documentation is matched by a structured `Covers:` header in that folder's unit tests or executable documentation examples.
- **Package build unit and plan-only lint flags.** The unit of build is the package: a node folder is built and tested in its unit's worktree alongside the committed and plan-only sibling folders of its package. While a package still contains any plan-only folder, check invocations pass **CLI flag-level allowances** (never source-level suppression attributes) admitting unused package-internal items and unused manifest dependencies declared for planned siblings; once zero plan-only folders remain in the package, dead-code and unused-dependency checks run with strict denial and zero exemptions, and the orchestrator runs them at the commit that removes the package's last plan-only folder (see [linting-proof](linting-proof.md)).
- **Acyclic readiness.** Because plan-only folders build empty and the folder graph is acyclic, a folder is ready to build as soon as its module documentation is committed and every folder it depends on is done. Two unbuilt folders requiring each other form a cycle, which the walk refuses as a defect.

<a id="walk"></a>
## The walk and progress

- **The walk.** The walk is the [orchestrate role's](roles/orchestrate.md) own procedure: it reads the committed folder graph, module documentation, and build, documentation, and test check outputs — **no script, command, marker, checkbox, or stored state performs it**. It runs as each run returns and as each commit lands.
- **Rejection rules.** Walking dependencies first, it rejects any package or folder cycle, and any function-holding folder whose committed module documentation declares `Requirements:` tags and zero branch tags.
- **Declared, documented, done, and ready.** A folder is *declared* when its committed module root holds only its cross-references; it awaits `generate`. It is *documented* when its module documentation is committed with its `Requirements:` tags and branch contract. It is *done* when it is committed and meets its requirements (mechanical `Covers:` tag match including `@vN` revisions + passing build, doc, and test checks). A plan-only folder has obligations and no tests, so it is not done; an amended built folder has a new or `@vN` tag with no matching `Covers:` yet, so it is not done. The walk reports every documented folder that is not done whose dependencies are all done.
- **Judgment.** Whether tests genuinely prove the requirements and branches is judged in review (`validate`) before commit; the committed folder is the record of progress.

## Precedence

This topic outranks any individual plan or prompt. Any work that introduces external markdown checkbox workplans, nests node folders, omits `Requirements:` tags or function branch contracts, assigns application requirements to a harness, omits `@vN` tag versioning when amending a built folder, suppresses plan-only unused warnings in source code, or carries cross-folder integration entries is defective — comply with this topic and report the discrepancy.


