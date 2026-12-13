# Every test states its contract and `Covers:` tags

Part of [Tests](../tests.md).

Every folder's module documentation declares a non-empty `Requirements:` list (`REQ-ID` or `REQ-ID@vN`) and, where the folder holds a function, a branch contract (`BRANCH-ID` or `BRANCH-ID@vN`; see [workplan-structure](../../structure/workplan-structure/executable-spec.md)). The walk matches those obligations mechanically against structured `Covers:` lines in unit test headers and executable documentation examples.

In full form (unit, contract, plan, and integration tests), every test block carries:

- a **fixed-field header comment** immediately above the block — `Covers`, `Contract`, `Arrange`, `Act`, `Assert` (plus `Boundary` and `Mocked` where a boundary is crossed);
- **inline section markers** — `// Arrange`, `// Act`, `// Assert` — at the body's section boundaries.

Field meanings:

- **Covers** names the exact requirement tag(s) (`REQ-ID` or `REQ-ID@vN`) and, where the folder has a branch contract, the exact branch tag (`BRANCH-ID` or `BRANCH-ID@vN`) this block proves.
- **Contract** transcribes the single branch or requirement condition → outcome.
- **Arrange** names the fixture and the input or port-substitute variation it establishes.
- **Act** names the single call under test.
- **Assert** names every property the body checks — no more, no fewer.

## Executable documentation examples (public surface)

Executable documentation examples (`///` doctests in Rust; `@example` JSDoc doctests in TypeScript) prove a public folder's public-surface obligations. Each example's leading comment carries a structured `Covers:` line naming the exact `REQ-ID` (and `BRANCH-ID` where applicable), including any `@vN` revision.

## The collapsed form (TypeScript `interfaceTest` and `guardTest`)

Where a scope's blocks are a single typed assignment or single guard expression — TypeScript [interface](../scopes/interface.md) and [guard](../scopes/guard.md) tests — the header collapses to `Contract` (with `Covers` where tied to a folder requirement tag) and inline markers are omitted, because `Arrange`, `Act`, and `Assert` are structurally invariant across every block in that scope.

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

**Contract canary.** A test block or executable doc example missing its required contract header or `Covers:` tag, or whose `Assert` line names a property the body does not check, is discarded (see [traceability](../../../process/turn/traceability.md)).
