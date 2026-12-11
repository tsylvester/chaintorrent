# Guard test (TypeScript)

Part of the [Tests](tests.md) topic; the [shared standards](tests.md#shared-standards-all-test-files) and [fixture rules](tests.md#fixtures-call-the-builder-directly) apply here.

Cited by: planning view (TypeScript node folders) and implementation view (TypeScript `guardTest` step). Governed by all Process topics.

The interface and mock file exist and compile. `[folder].guard.ts` does not export the guard yet. Proves the guard has no false positives and no false negatives.

- Only type/interface imports, contract headers, test blocks, and assertions. Guards imported by production name (`isObjectName`); fixtures from builders and invalidators.
- The compiler reports missing exports from the **guard file and nothing else** — interface and mock imports resolve cleanly. An error elsewhere means the test is broken, not RED.
- No cast anywhere: the guard takes `unknown` and the invalidator returns `unknown`. If you reach for `as`, `satisfies`, or a fitting annotation, the fixture is built wrong — use the builder or invalidator.
- Never relies on implementation details.


### Case checklist — mechanical, per owned guard

For `isOwnedObject`:

1. `buildOwnedObject()` → `true`
2. `buildOwnedObject({ ...valid overrides... })` → `true`
3. `null`, `undefined`, a primitive, an array → `false`
4. Each property corrupted: `invalidateOwnedObject({ property: <wrong value> })` → `false` — one case per property, including imported-typed properties (one corruption proves the guard delegates; the imported type's own invalid states are its own guard test's job).
5. Each required property omitted (rest-destructure the builder output) → `false`
6. Each optional property absent → `true`; present but corrupted → `false`

In a concrete or adapter package's private Solidity counterpart suite, the ABI decoder narrows calldata to the declared types before the contract's revert paths run (see [mocks](mocks.md#external-runtime-counterparts)), so non-object and omitted-property cases are the decoder's and a corrupted-property case assigns an invariant-violating literal on the builder's return and asserts `vm.expectRevert` of the full error data.

### The contract header here

The checklist **is** the contract, so this scope collapses to a **one-line `Contract` header** naming the case the block proves. There are no inline markers: the block is a single expression (see [tests](tests.md#every-test-states-its-contract)).

Rendered — copy this shape, covering every owned guard in `[folder].guard.ts`:

```ts
import { isOwnedObject } from "./myFolder.guard.ts";
import { buildOwnedObject, invalidateOwnedObject } from "./myFolder.mock.ts";

/** Contract: case 1 — the builder's valid default is accepted. */
test("isOwnedObject accepts the valid default", () => {
  assert(isOwnedObject(buildOwnedObject()));
}); // isOwnedObject accepts the valid default

/** Contract: case 2 — valid overrides are accepted. */
test("isOwnedObject accepts valid overrides", () => {
  assert(isOwnedObject(buildOwnedObject({ foo: someValidFoo })));
}); // isOwnedObject accepts valid overrides

/** Contract: case 3 — null, undefined, primitives, and arrays are rejected. */
test("isOwnedObject rejects non-objects", () => {
  for (const x of [null, undefined, 7, "x", []]) assert(!isOwnedObject(x));
}); // isOwnedObject rejects non-objects

/** Contract: case 4 — each property, corrupted in turn, is rejected. */
test("isOwnedObject rejects each corrupted property", () => {
  assert(!isOwnedObject(invalidateOwnedObject({ foo: null })));
  assert(!isOwnedObject(invalidateOwnedObject({ bar: 42 })));
}); // isOwnedObject rejects each corrupted property

/** Contract: case 5 — each required property, omitted in turn, is rejected. */
test("isOwnedObject rejects each omitted required property", () => {
  const { foo: _f, ...missingFoo } = buildOwnedObject();
  assert(!isOwnedObject(missingFoo));
}); // isOwnedObject rejects each omitted required property
```

Scope: test only guards for types this folder's interface owns. A foreign guard is tested in its home folder and is exercised here only indirectly through case 4 — never imported into this test.

Forbidden: importing the implementation, creating/editing the guard file; defining a guard in the test; silencing the compiler; hand-rolled fixtures duplicating builders; testing a foreign guard; hand-building fixtures for imported types. A needed builder or invalidator missing from this folder's mock file or an imported type's home folder is a discovery: report it against that folder and halt (see [tdd-ordering](tdd-ordering.md#outcomes-of-the-search), [discovery-halt](discovery-halt.md)).


