# Tests

Tests and executable documentation examples prove a folder's requirements, branch contracts, product form contracts, port contracts, and named application plans. This topic owns shared test standards, contract headers with structured `Covers:` tags, error assertions, fixture rules, test derangement probes, and block remedies across Rust and TypeScript. Scope-specific rules live in [interface](interfaceTest.md), [guard](guardTest.md), [unit](unitTest.md), [integration and contract](integrationTest.md), and [e2e](e2eTest.md).

Cited by: planning view (`generate`, `validate`) and implementation view (`implement`, `revise`, `test-failure`, and every test prompt). Governed by all Process topics.

<a id="shared-standards-all-test-files"></a>
## Shared standards (all test files and executable doc examples)

- Tests define the requirements for the code to be correct and complete, and assert those requirements are met.
- Assert the desired **passing** state. No RED/GREEN labels in names. New tests are appended to the end of the file; tests for retired branches are removed during revision.
- Tests are stateless — no `"was"`, `"used to be"`, or `"will later"`.
- Requirements are finite and bounded; negative conditions are infinite. Assert bounded requirements and bounded negative cases derived from requirements (such as the TypeScript guard checklist, unaccepted form-descriptor variants, and out-of-bounds boundary refusals).
- Each test covers **one** behavior so a failure names the exact defect.
- Use production types, objects, helpers, builders, and port substitutes. Never invent parallel shadow types.
- Never change an assertion to match broken code — fix the code.
- **Whole-error, opaque-source, and single-use recovery assertions.** Assert an error outcome by equality with the whole expected outer error (`assert_eq!` in Rust; deep value equality in TypeScript over disposition, stage context, family-level refusal details, and owned fields), recover each opaque member source by reference (via `Error` downcasting in Rust or typed `cause`/`instanceof` recovery in TypeScript, including nested inner-family opaque sources) to assert equality with the whole expected member error where equality is implemented, and where applicable extract by value and assert any returned single-use inputs (using test-only constant-time equality on secret and single-use wrappers; see [errors-and-returns](errors-and-returns.md#error-equality-and-opaque-source-recovery)).
- Fixtures come from builders, invalidators, product form generators, and port substitutes (see [mocks](mocks.md)), never hand-rolled.
- In TypeScript, test files live in their node folder (`[folder].interface.test.ts`, `[folder].guard.test.ts`, `[folder].test.ts`, splitting by behavior as `[folder].basic.test.ts`, `[folder].error.test.ts`).
- In Rust, unit tests live in the node folder as `test.rs` (`#[cfg(test)]`), splitting by behavior as `test_basic.rs`, `test_error.rs`; executable documentation examples live as `///` doctests on public items and `//!` module examples.
- Only the [orchestrate role](roles/orchestrate.md) executes tests (see [environment](environment.md)); every other role proves RED/GREEN compile and lint state statically and reasons from test output provided by the orchestrator or user.
- End each test block with a trailing comment stating the test's unique name so every block has a unique start and stop anchor.
- Reason and write every test block by block in a single turn; halt only once every required block in the file is written.

<a id="every-test-states-its-contract"></a>
## Every test states its contract and `Covers:` tags

Every folder's module documentation declares a non-empty `Requirements:` list (`REQ-ID` or `REQ-ID@vN`) and, where the folder holds a function, a branch contract (`BRANCH-ID` or `BRANCH-ID@vN`; see [workplan-structure](workplan-structure.md#executable-spec)). The walk matches those obligations mechanically against structured `Covers:` lines in unit test headers and executable documentation examples.

In full form (unit, contract, plan, and integration tests), every test block carries:

- a **fixed-field header comment** immediately above the block — `Covers`, `Contract`, `Arrange`, `Act`, `Assert` (plus `Boundary` and `Mocked` where a boundary is crossed);
- **inline section markers** — `// Arrange`, `// Act`, `// Assert` — at the body's section boundaries.

Field meanings:

- **Covers** names the exact requirement tag(s) (`REQ-ID` or `REQ-ID@vN`) and, where the folder has a branch contract, the exact branch tag (`BRANCH-ID` or `BRANCH-ID@vN`) this block proves.
- **Contract** transcribes the single branch or requirement condition → outcome.
- **Arrange** names the fixture and the input or port-substitute variation it establishes.
- **Act** names the single call under test.
- **Assert** names every property the body checks — no more, no fewer.

<a id="doctest"></a>
### Executable documentation examples (public surface)

Executable documentation examples (`///` doctests in Rust; `@example` JSDoc doctests in TypeScript) prove a public folder's public-surface obligations. Each example's leading comment carries a structured `Covers:` line naming the exact `REQ-ID` (and `BRANCH-ID` where applicable), including any `@vN` revision.

### The collapsed form (TypeScript `interfaceTest` and `guardTest`)

Where a scope's blocks are a single typed assignment or single guard expression — TypeScript [interface](interfaceTest.md) and [guard](guardTest.md) tests — the header collapses to `Contract` (with `Covers` where tied to a folder requirement tag) and inline markers are omitted, because `Arrange`, `Act`, and `Assert` are structurally invariant across every block in that scope.

Rendered — the full form:

```ts
/**
 * Covers: REQ-ITEM-FILTER, BRANCH-MATCHING-GROUP@v2
 * Contract: given items from more than one group, only items in the requested group are returned.
 * Arrange: two items in group "alpha", one item in group "beta".
 * Act:     selectGroupItems over all three for group "alpha".
 * Assert:  both "alpha" items are returned; the "beta" item is absent.
 */
test("selectGroupItems returns only items in the requested group", () => {
  // Arrange
  const firstMatch = buildMyItem({ groupId: "alpha" });
  const secondMatch = buildMyItem({ groupId: "alpha" });
  const excluded = buildMyItem({ groupId: "beta" });

  // Act
  const result = selectGroupItems([firstMatch, secondMatch, excluded], "alpha");

  // Assert
  assert(result.length === 2);
  assert(!result.includes(excluded));
}); // selectGroupItems returns only items in the requested group
```

```rust
/// Covers: REQ-ITEM-FILTER, BRANCH-MATCHING-GROUP@v2
/// Contract: given items from more than one group, only items in the requested group are returned.
/// Arrange: two items in group "alpha", one item in group "beta".
/// Act:     select_group_items over all three for group "alpha".
/// Assert:  both "alpha" items are returned; the "beta" item is absent.
#[test]
fn select_group_items_returns_only_items_in_the_requested_group() {
    // Arrange
    let first_match = build_my_item(MyItemOverrides { group_id: Some("alpha".into()), ..Default::default() });
    let second_match = build_my_item(MyItemOverrides { group_id: Some("alpha".into()), ..Default::default() });
    let excluded = build_my_item(MyItemOverrides { group_id: Some("beta".into()), ..Default::default() });

    // Act
    let result = select_group_items(&[first_match, second_match, excluded.clone()], "alpha");

    // Assert
    assert_eq!(result.len(), 2);
    assert!(!result.contains(&excluded));
} // select_group_items_returns_only_items_in_the_requested_group
```

**Contract canary.** A test block or executable doc example missing its required contract header or `Covers:` tag, or whose `Assert` line names a property the body does not check, is discarded (see [traceability](traceability.md)).

<a id="fixtures-call-the-builder-directly"></a>
## Fixtures: call the builder directly

Applies to every scope that uses fixtures — [guard](guardTest.md), [unit](unitTest.md), [integration](integrationTest.md). [Interface tests](interfaceTest.md) are the exception: they never call builders, using typed literals and type-only surface assertions instead.

Every fixture is a direct call to the mock's builder, passing **only** the overrides that test needs; the builder fills every other field with a valid default. The builder call *is* the fixture — there is nothing to stage, spread, or assemble around it, and no fixture in the file is exempt.

```ts
// RIGHT — call the builder at each point of need, overriding only what matters
const active  = buildMyObject({ status: "active" });
const expired = buildMyObject({ status: "expired" });
```

Each of the following defeats the builder and is forbidden — the builder already does every one of them for you:

```ts
// FORBIDDEN 1 — a hand-written object the builder would produce
const x = { id: "1", status: "active", createdAt: 0 /* ...every field by hand... */ };

// FORBIDDEN 2 — build once, then spread into variants
const base = buildMyObject();
const a = { ...base, status: "active" };    // → buildMyObject({ status: "active" })
const b = { ...base, status: "expired" };   // → buildMyObject({ status: "expired" })

// FORBIDDEN 3 — spread a built value back through the builder
buildMyObject({ ...base, status: "active" });   // the ...base is redundant

// FORBIDDEN 4 — decompose fields, then reassemble by hand
const id = "1"; const status = "active";
const x = { id, status /* ... */ };

// FORBIDDEN 5 — re-wrap the builder in a local helper
const make = (o) => buildMyObject({ ...fixed, ...o });   // buildMyObject already is that helper
```

If you catch yourself writing a local object, spreading a built value, reassembling fields by hand, or wrapping the builder, stop — the builder replaces all of it. One direct `buildMyObject({ … })` per fixture, with only the overrides that fixture needs. The same applies to invalidators: `invalidateMyObject({ … })` directly, never staged or spread.

In a concrete or adapter package's private Solidity counterpart suite, a builder takes no overrides (see [mocks](mocks.md#external-runtime-counterparts)). A fixture is one direct builder call, followed by one member assignment for each member the test's objective depends on, made on the value that call returned and before the value is used. That assignment is the override; it is not a spread, a decomposition, or a reassembly. A block reaches a refusal the same way: it assigns the member a value its type admits and its invariant refuses, stated as an independent literal. Solidity has no invalidator.

**Overrides are scoped to the test's objective.** Pass only the fields this test asserts on or depends on; every other field takes the builder's default. When adapting an existing test, do not carry the old literal's incidental values into the builder call — overriding `irrelevantField` merely because the pre-builder object happened to set it rebuilds the hand-rolled object one override at a time, which is the same defeat. Ask of each field: does this test's objective depend on it? If not, omit the override and let the default stand.

<a id="repeated-cases"></a>
## Repeated cases: one body, many cases

Tests that share the same Act and Assert, and differ only in inputs and expected outcomes, are one test over a table of cases.

- Each row holds the case's name, a direct builder or invalidator call with only that case's overrides ([fixtures](#fixtures-call-the-builder-directly)), and the expected outcome.
- The body calls the real subject once per row and asserts that row's outcome. Each assertion's message carries the row's name, so a failure names its case.
- The test's contract header lists every `Covers:` tag its rows prove. Each row names the branch tag it proves.

A function local to the test file may hold an Act and Assert sequence that several tests repeat. It calls the real subject and takes built values as arguments. It never builds a fixture, never wraps a builder, and never returns a value that stands in for the subject. Building or wrapping fixtures is still forbidden by the fixtures rule above.

## Test scopes

Each scope is its own topic file. Load only the ones you are working; the shared standards and fixture rules above apply to all of them.

<a id="interface"></a>
- **[Interface test (TypeScript)](interfaceTest.md)** — proves a TypeScript interface's contract by typed assignment before the interface exports exist (TDD RED).
<a id="guard"></a>
- **[Guard test (TypeScript)](guardTest.md)** — proves a TypeScript guard has no false positives and no false negatives, per the mechanical case checklist.
<a id="unit"></a>
- **[Unit test and executable doc examples](unitTest.md)** — proves folder requirements and branch contracts (`Covers:` tags), with executable documentation examples carrying the public surface and unit test files carrying private obligations.
<a id="contract"></a>
<a id="plan"></a>
<a id="integration"></a>
- **[Contract, port, plan, and boundary integration tests](integrationTest.md)** — owns product form conformance tests, reusable producer/consumer/port contract test runners, out-of-band live port verification, composition-root plan tests, and TypeScript non-stage-pair outer-boundary integration tests.
<a id="e2e"></a>
- **[End-to-end test](e2eTest.md)** — reserved; full-stack against real infrastructure in an isolated pipeline outside package checks.

<a id="audit"></a>
## Test derangements

A green test is not evidence of a covered behavior. A test passes because the code is correct, or because the test was built such that it could never have failed. The two are indistinguishable by reading the result, so they are separated by **probe**, not by judgment: change something, and ask whether this test would have noticed.

Audit one test block at a time. A file-wide pass produces a summary, not an audit — the probes are per-block and must be run per-block.

Every derangement below is a defect in the **test**. Finding one is not a licence to edit the source.

### Incidental — the arrangement admits no counterfactual

The test asserts an outcome, but the fixture contains no subject the behavior would treat differently, so the assertion holds whether or not the behavior exists. A filtering test arranged with a single matching item passes with the filter deleted.

**Probe.** No-op the behavior under test — delete the filter, skip the transform, return the input unchanged. Does the test still pass? If yes, it is incidental.

**Remedy.** Populate the arrangement with the variation the behavior discriminates over — at least one subject that must be excluded, transformed differently, or rejected — and assert both sides: what survives and what does not. The `Arrange` line then names that variation, which is why it is a required field.

### Tautological — the expectation is derived from the arrangement

The test cannot fail because the answer was supplied to it. The input was constructed to be the expected output, or the expected value is computed by the same expression the implementation uses. A filtering test handed exactly the item that satisfies its assertion proves only that the item it was given is the item it was given.

**Probe.** Is any expected value produced by, derived from, or identical to the arrangement, rather than stated independently? If yes, it is tautological.

**Pass-through form.** The asserted value came from a builder default or a substitute's return and the subject merely relayed it. The test proves the fixture, not the transform.

**Remedy.** State expectations as independent literals, and arrange inputs that are not already the answer. Where the value must originate in a builder, assert what the subject *did to it*, never the value itself.

The separator in one line: **incidental fails to vary the input; tautological derives the expectation from it.** Both pass; neither can fail.

### Contract–assertion mismatch

The header claims a property or `Covers:` tag the body does not check, or the body checks a property the header does not claim. An unenforced comment drifts, and a drifted header is worse than no header — it tells the next auditor to stop looking.

**Probe.** Walk the `Covers` and `Assert` lines and the body's assertions in both directions. Every claim has an assertion; every assertion has a claim.

**Remedy.** Correct whichever is wrong. If the body is right, restate the header. If the header is right, the missing assertion is the defect.

### Layer misplacement — the property belongs to another scope

Each scope owns a kind of property: TypeScript shape and membership to the interface test, TypeScript guard validity to the guard test, public-surface usage to executable documentation examples, private folder and branch behavior to the unit test, product form and port declarations to contract tests, named pipeline plans to plan tests, and non-family TypeScript outer-boundary chains to integration tests.

**Probe.** Name the property the test asserts, then name the scope that owns it. If that is not this file's scope, the test is misplaced. A test naming a producer-consumer pair of plan stages or mocking both a producer and a downstream call is likewise misplaced (see [integrationTest](integrationTest.md)).

**Remedy.** Report the owning scope and where the property is already covered. Deleting a misplaced test that duplicates real coverage is correct; deleting one whose property is covered nowhere is a coverage loss — propose the move, not the deletion.

### Subject misplacement — the assertions exercise a collaborator

The behavior asserted belongs to a different function. The subject appears in the call but is incidental to the outcome: swap the subject for another implementation and the assertion still holds, because the value under assertion was produced by a dependency.

**Probe.** Which function must be correct for this assertion to hold? If it is not the subject, the test belongs to that function.

**Remedy.** Report the function the test actually covers, and propose it against that function's own folder.

### Audit evidence — the carve-out from Reviewer mode

[modes](modes.md) requires each EO&D finding to be proven by a test that fails now and passes once the defect is fixed. A deranged test is an exception: the defect **is** the test, so there is no failing test to write. The evidence is the probe result stated concretely — "no-op the filter and this test still passes," "the expected id is the id the fixture was built with." A fabricated failing test is not evidence, and a finding with no probe result is not a finding.

The audit reports and halts; it does not edit ([discovery-halt](discovery-halt.md)).

<a id="applying-a-remedy"></a>
## Applying a remedy

A **block remedy** is an instruction to correct one existing test block.

Two things produce one, and they are not interchangeable:

- **An audit** ([Test derangements](#audit)) — the block passes but could not have failed, or its header and body disagree. The evidence is the probe result.
- **A failure diagnosis** — the block fails, and the root cause is the block rather than the source: a stale expectation after a `@vN` tag update, or an assertion that never matched the folder's module documentation. The evidence is the failure output and the requirement or branch tag the block misstates.

A remedy from either producer carries three things forward: **the block's location**, **the contract and `Covers:` tags it should prove**, and **what must change** for it to prove it. A remedy missing any of the three is not actionable, and the receiving step halts rather than inventing the difference (see [discovery-halt](discovery-halt.md)).

An audit does not edit; a failure diagnosis is applied by the run that made it where its role's product holds the block, and otherwise in a later step. A remedy is governed by two rules:

**A corrected block is fixed where it sits.** Rewrite the defective block in place rather than appending a corrected copy below it.

**A misplaced test moves; it is not rewritten.** Layer misplacement and subject misplacement relocate the block to its owning scope or folder.

## Precedence

This topic outranks the statement of work. Any folder contract or edit that silences a RED compiler error, omits `Covers:` tags or contract headers, hand-rolls fixtures, elides outer error fields or skips opaque-source downcasting and single-use input extraction, arranges an incidental or tautological test, tests a producer-consumer stage pair, mocks both a producer and a downstream call, or retains tests for retired branches is defective — comply with this topic and report the discrepancy.


