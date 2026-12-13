# Interface test (TypeScript)

Part of the [Tests](../tests.md) topic; the [shared standards](../tests/shared-standards.md) apply here. **The fixture rule is the one exception:** interface tests never call builders — they use typed literals for owned types and type-only surface assertions for imported ones, as shown below.

Cited by: planning view (TypeScript node folders) and implementation view (TypeScript `interfaceTest` step). Governed by all Process topics.

Written **before** `[folder].interface.ts` (TDD). Proves the TypeScript interface's contract by typed assignment.

- Contains only type/interface imports, contract headers, type-only assertions, test blocks, and typed assertions — nothing else.
- Every type and symbol is imported from `[folder].interface.ts` by its production name.
- Never relies on implementation details.
- Contract is proven by typed assignment — a value annotated with the imported type, an assignment that only compiles if the contract holds:

```ts
import type {
  MyFunctionSuccessReturn,
  MyFunctionReturn,
  ComputedItemReturn,
} from "./myFunction.interface.ts";

/** Contract: MyFunctionSuccessReturn is a member of MyFunctionReturn. */
test("MyFunctionSuccessReturn is a member of MyFunctionReturn", () => {
  const success: MyFunctionSuccessReturn = { kind: "cached", count: 1 }; // typed literal, never a builder
  const result: MyFunctionReturn = success; // compiles only if membership holds
  assert(result === success);
}); // MyFunctionSuccessReturn is a member of MyFunctionReturn

/** Contract: ComputedItemReturn is a flavor of the MyFunctionSuccessReturn arm. */
test("ComputedItemReturn is a member of MyFunctionSuccessReturn", () => {
  const computed: ComputedItemReturn = { kind: "computed", itemId: "item-1" }; // typed literal
  const success: MyFunctionSuccessReturn = computed; // flavor membership (see errors-and-returns)
  assert(success === computed);
}); // ComputedItemReturn is a member of MyFunctionSuccessReturn
```

### Every exported symbol is proven

The interface's export surface is the checklist. **Every symbol `[folder].interface.ts` exports has at least one block proving it** — not merely a subset summarized in prose (see [scope](../../../process/turn/scope.md#node-silence-is-not-exclusion)).

Enumerate the export surface before writing, and prove each symbol by the form its kind takes:

- **Object type** — the required-key surface record, `Record<keyof MyObject, true>`.
- **Function type** — a surface record per parameter object from `Parameters<MyFunction>[n]`, plus the declared-return assertions in the sync or async form (for family calls, port methods, acceptance functions, and orchestrator entries, the two arms are the direct `MyOutput | MyError` union with no per-function return wrapper).
- **Union type** — membership by typed assignment, one block per member, plus flavor membership where an arm has flavors.
- **Enum or string-literal alias** — a typed literal assigned to the alias, one block covering its admitted values.
- **Class** — the surface record for its `ConstructorParams` object type. The class itself is proven by construction elsewhere, never by a literal here.

If a kind is not listed, it is not a kind this interface should export — report it and halt ([discovery-halt](../../../process/turn/discovery-halt.md)) rather than inventing a proof form.

**Report the enumeration** — the symbols the interface exports and each one's block — per the coverage canary ([scope](../../../process/turn/scope.md#coverage-canary)).

### The contract header here

This scope collapses to a **one-line `Contract` header** (plus `Covers:` where proving a folder-level type requirement tag) naming the membership or surface the block proves. There are no inline markers: each statement is already its own section (see [tests](../tests/contract-headers.md)).

**There is no action in this scope, and none is invented.** The assignment is the act.

Prove **flavor membership** too: each flavor of an arm is assignable to its arm, which is assignable to `Return` (see [errors-and-returns](../../code/errors-and-returns/two-arm-returns.md)).

### Imported object contracts: do not use `declare const`

Owned types are proven with typed literals, as above. When a contract contains a value whose type another folder owns — an imported record, a form view, or a config — do not construct that value in this interface test.

Test the object contract owned by the interface under test by enumerating its required keys in a boolean surface record. The record is a witness for the key surface, not an instance of the production object:

```ts
import type { MyObject } from "./myObject.interface.ts";

/** Contract: MyObject's required key surface is exactly arg1 and arg2. */
test("MyObject has the required surface", () => {
  const surface: Record<keyof MyObject, true> = {
    arg1: true,
    arg2: true,
  };
  assert(Object.keys(surface).length === 2);
}); // MyObject has the required surface
```

If the interface under test accepts an imported object as a field, enumerate that field in the owning interface's surface test. Do not add an imported-record fixture, import its builder, or compare the field with the same imported type.

**Function types are proven without stubbing them.** A value that inhabits a function type *is* an implementation, however empty; `const fn: MyFunction = () => …` is a function body and does not belong in the test. There is no stub that is not an implementation. Do not use `declare const` for the function or its arguments, and never call an ambient function. Prove each parameter object's required surface with an explicit boolean record derived from `Parameters<MyFunction>`; no function value is constructed or referenced.

```ts
import type {
  MyFunction,
} from "./myFunction.interface.ts";

/** Contract: MyFunction's deps parameter requires exactly dep1 and dep2. */
test("MyFunction has the required deps surface", () => {
  const surface: Record<keyof Parameters<MyFunction>[0], true> = {
    dep1: true,
    dep2: true,
  };
  assert(Object.keys(surface).length === 2);
}); // MyFunction has the required deps surface

/** Contract: MyFunction's params parameter requires exactly arg1 and arg2. */
test("MyFunction has the required params surface", () => {
  const surface: Record<keyof Parameters<MyFunction>[1], true> = {
    arg1: true,
    arg2: true,
  };
  assert(Object.keys(surface).length === 2);
}); // MyFunction has the required params surface
```

Prove the return type against the function's **declared** return. Pick the form that matches the signature — do not reason about it, copy the matching one (for family calls, ports, acceptance functions, and orchestrators, `MyFunctionReturn` is the direct `MyOutput | MyError` union with no per-function return wrapper):

```ts
import type {
  MyFunction,
  MyFunctionSuccessReturn,
  MyFunctionErrorReturn,
  MyFunctionReturn,
} from "./myFunction.interface.ts";

// SYNC — MyFunction returns MyFunctionReturn
/** Contract: MyFunction's declared return admits its success arm. */
test("MyFunction returns its declared success type", () => {
  const success: MyFunctionSuccessReturn = { count: 1 };
  const returned: ReturnType<MyFunction> = success;
  const declared: MyFunctionReturn = returned;
  assert(declared === success);
}); // MyFunction returns its declared success type

/** Contract: MyFunction's declared return admits its error arm. */
test("MyFunction returns its declared error type", () => {
  const error: MyFunctionErrorReturn = { error: "failed" };
  const returned: ReturnType<MyFunction> = error;
  const declared: MyFunctionReturn = returned;
  assert(declared === error);
}); // MyFunction returns its declared error type

// ASYNC — MyFunction returns Promise<MyFunctionReturn>
/** Contract: MyFunction's declared Promise return admits its success arm. */
test("MyFunction resolves to its declared success type", () => {
  const success: MyFunctionSuccessReturn = { count: 1 };
  const returned: ReturnType<MyFunction> = Promise.resolve(success);
  const declared: Promise<MyFunctionReturn> = returned;
  assert(declared instanceof Promise);
}); // MyFunction resolves to its declared success type

/** Contract: MyFunction's declared Promise return admits its error arm. */
test("MyFunction resolves to its declared error type", () => {
  const error: MyFunctionErrorReturn = { error: "failed" };
  const returned: ReturnType<MyFunction> = Promise.resolve(error);
  const declared: Promise<MyFunctionReturn> = returned;
  assert(declared instanceof Promise);
}); // MyFunction resolves to its declared error type
```

An async function's `ReturnType` is the `Promise`, so the annotation is `Promise<MyFunctionReturn>` — never unwrap it with `await` (there is nothing to run) or `Awaited<…>` (that would assert the wrong contract). Match the `Promise` exactly.

Do not write a `declare const` binding for an interface test. If you begin writing a function body — even `throw`, even `return undefined` — inside an interface test, stop: you have begun implementing, and the contract is proven by types, never by a body.

**RED is the interface not yet providing the symbols.** Whether the interface file does not exist yet (greenfield) or exists without the new exports (extension), the resulting compiler errors — missing module or missing export — **are the deliverable**. Report them verbatim and stop. That is success, not a halt.

- Never create or edit the interface file. "I'm only creating the file" is editing it.
- Halt applies to one case only: the test needs a type owned by a **different** interface that does not exist in its home — a dependency-ordering violation. Report and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)).

Forbidden: importing an implementation, defining types locally ("temporary, I'll move it later"); silencing the compiler (`@ts-expect-error`, `as`, `satisfies`, `unknown`); importing mocks, builders, or guards; constructing a value of an imported type — a hand-rolled literal or its builder — instead of a type-only surface assertion; using `declare const` in an interface test; stubbing a function to inhabit its type (`const fn: MyFunction = …`); a broad primitive where a narrow type exists; redefining an imported type locally. A file that compiles cleanly at this stage is a failed task.
