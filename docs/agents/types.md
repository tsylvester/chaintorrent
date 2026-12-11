# Types

Every object and variable owned by the repo is explicitly and strictly typed. This topic owns the typing rules; [composition](composition.md) owns the function signature shape that uses them.

Cited by: planning view (package and folder module documentation) and implementation view (interface step, and every file author, since every file types its values). Governed by all Process topics.

## Strict typing

- Explicit types everywhere for any object the repo owns. No `any`, `as`, `as const`, inline ad-hoc types, or casts. In Rust: no numeric `as` in any file, mock and test files included; the conversion is explicit through `TryFrom`. No `unwrap`, `expect`, or `panic!` in production code, no `Box<dyn Any>`, no `unsafe`. A mock or test file carries `expect` on a conversion or construction whose success the built values guarantee, the message naming the invariant (see [mocks](mocks.md#builders--valid-objects-only)).
- Every object and variable is typed. If you find an untyped var or object while working, stop, report the discovery, propose the planning update to type it, and halt (see [discovery-halt](discovery-halt.md)).
- Construct full objects that satisfy their interface. Compose complex objects from smaller typed components. Never rely on defaults, fallbacks, or backfilling to "heal" missing data.

### The one casting exception

Casting is permitted **only** for external-service client SDKs whose types the repo does not own and that are not publicly, fully defined. This is a closed list of a kind, not a general escape hatch.

Intentionally malformed test data is **not** an exception. Corruption is produced by the per-type invalidator or malformed-encoding generator, which returns `unknown` or untrusted bytes — no cast is needed or allowed. See [mocks](mocks.md). (This retires the former "use `as` on an incomplete test object" rule; it no longer exists.)

## Narrowest type wins

- Use the narrowest type available for the purpose. Never use a broad type where a narrower, more specific one exists.
- Locate and use application and product types before persistence or wire-schema types. Persistence or wire-schema types stay inside the concrete or adapter package that owns them and are used only when no application or product type applies.

## `unknown` — forbidden as a dodge, required at a boundary

`unknown` may **not** substitute for locating and applying a specific application or database type. Typing something `unknown` to avoid finding its real type is a laziness dodge and is prohibited.

`unknown` **is** required at a genuine runtime boundary — where untrusted data enters (queue, JSON, external API, DB row, user input) and is immediately narrowed by a guard. This is the strictest possible handling, not the weakest: `unknown` forbids all access until proven. See [guards](guards.md#guard-on-entry--validating-functions-take-unknown). In Rust the boundary type is the untrusted input the guard consumes, `serde_json::Value` for structured data and `&[u8]` for wire bytes, and it forbids the same access until the guard has produced the owned type.

## No inline or renegotiated types

- Never redefine an object's type inline, for any reason. Use the exact type defined for it and declare that type when instancing the object.
- If a non-primitive value has no locatable type, explain the problem and halt. Do **not** type it inline.
- Types are a fixed contract to the application and the user. Do not edit a type you were not explicitly given permission to edit, and never edit a type to dodge strict compliance with these rules.

### Inline unions are inline type definitions — always prohibited

Writing `A | B` at any annotation site — a variable, parameter, return, or cast — mints a new type, `A | B`, at that site. That the members `A` and `B` are each already named and defined is **irrelevant**: the *union* is not named and exists in no definition. `A | B` is a third type, composed inline at the point of use. It is an inline type definition, and it is prohibited, always.

Do not reason around this. "Both members are already typed, so the union is not a redefinition" is false — the members being defined does not make the union defined. Unionizing two named types inline is still typing inline, because the union does not exist in any definition. The only question is:

> **Does this exact union exist as a named type, declared in a type file, that I
> imported?** If no, it is inline — prohibited.

You always know which concrete types you may receive. Branch on them explicitly, and inside each branch hold and guard the **one** exact type. Never carry a union in a variable so you can "narrow it later."

```ts
// WRONG — inline union; the value is now "either", and every use must re-narrow
let item: itemA | itemB;
if (isItemA(raw)) { item = raw; } else { item = other; }

// RIGHT — branch first, then handle one concrete, guarded type per branch
if (isItemA(raw)) {
  return handleItemA(raw);      // raw is itemA here — one type
}
if (isItemB(raw)) {
  return handleItemB(raw);  // raw is itemB here — one type
}
return failClosed(raw);          // exhaustive; nothing falls through untyped
```

A union is only ever *used* through a name that already exists in a definition:

```ts
// declared once, in the owning type file — never at the use site:
export type itemAOrB = itemA | itemB;

// at the use site — a named import, not an inline composition:
import type { itemAOrB } from "./x.interface.ts";
```

The Rust form. A union is a named `enum` declared in the owning `interface.rs`. Rust has no inline union syntax, and the substitutes are the same violation: `Result<A, B>` used as a sum type, `Either<A, B>`, a tuple, or `Box<dyn Any>` at a use site. Branch by `match` on the named enum and hold one concrete type per arm:

```rust
// declared once, in the owning interface.rs — never at the use site
pub enum ItemAOrB {
    A(ItemA),
    B(ItemB),
}

// at the use site — one concrete type per arm; no arm falls through untyped
match raw {
    ItemAOrB::A(item) => handle_item_a(item),
    ItemAOrB::B(item) => handle_item_b(item),
}
```

If you need a union that does not yet exist as a named type, that is a **type change**: stop, propose the planning update to declare it in its owning interface, and halt (see [discovery-halt](discovery-halt.md)). You do not mint it inline.

### Signatures name every type (Rust)

Every signature — an exported function, a trait method, a private function in `mod.rs` — names each of its parameter and return types. A tuple, a `Result` written over composed generics, and a nested generic written in the signature are inline types. A grouped value is a named struct with named fields. Family calls, port trait methods, family acceptance functions, and the orchestrator return either their output object or their typed error directly (`Result<MyOutput, MyFamilyError>`, or a named `type` alias over that `Result` in `interface.rs`), with **no per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper** around the output or error. Standalone non-family functions that originate discrete success or error flavors declare named `<Fn>SuccessReturn` and `<Fn>ErrorReturn` types and `<Fn>Return` in the owning `interface.rs`.

Mechanical resolution, applied when `clippy::type_complexity` fires, and applied when authoring a signature so it never fires:

- Identify the composed type in the signature: the tuple, the `Result<…>`, or the nested generic.
- For a tuple, declare a named struct in the owning `interface.rs` whose fields are the tuple's members, each named by its role, carrying the type parameters and bounds the members depend on.
- For a `Result<…>` on a family call, port method, acceptance function, or orchestrator entry, declare the named alias `Result<<Output>, <Error>>` directly in the owning `interface.rs` without adding a per-function return wrapper struct; for any other fallible function, declare `<Fn>SuccessReturn`, `<Fn>ErrorReturn` (unless the error arm is already a named type), and `<Fn>Return<…> = Result<<Fn>SuccessReturn<…>, <Fn>ErrorReturn>` in the owning `interface.rs`.
- For any other nested generic, declare a named struct or alias for it in the owning `interface.rs`, generic in exactly the parameters it depends on.
- Change the signature to the named type, and change every construction site to build the named struct and every use site to read its named fields in place of tuple positions.
- Never add `#[allow(clippy::type_complexity)]`, and never declare a local `type` alias in `mod.rs` or a test module; the named type lives only in the owning `interface.rs`.

### Nullable and absent states belong in the definition

A value with a predictable empty state — a front end awaiting user input, an optional selection, a resource not yet loaded — **is** nullable, and that nullability is part of its contract. A front end awaits input, so `itemA | null` is an expected, ordinary state, not an edge case. Declare it where the type is defined: `selection: itemA | null` in the interface, or a named nullable type the interface owns. Null is not an afterthought; it is a state you already know the value will occupy.

Do not under-specify the definition and patch it later. Typing a field `itemA` in the definition — pretending it is never null — and then widening it to `itemA | null` in the implementation is two violations at once: an under-specified contract, **and** an inline union minted at a use site. You knew at definition time the value could be absent. Model it there.

```ts
// WRONG — definition pretends non-null; implementation widens inline
// interface:  selection: itemA
// impl:       let selection: itemA | null = null;   // ← both wrong

// RIGHT — nullability declared once, in the definition
export interface FormState {
  selection: itemA | null;   // awaiting input is a real, declared state
}

// impl — branch the null case explicitly, then hold the one concrete type:
if (state.selection === null) {
  return promptForSelection();
}
return handleItemA(state.selection); // selection is itemA here — one type
```

The Rust form: the definition carries `Option<ItemA>`, and the use site matches it.

```rust
// interface.rs
pub struct FormState {
    pub selection: Option<ItemA>,   // awaiting input is a real, declared state
}

// mod.rs — branch the None case explicitly, then hold the one concrete type
match state.selection {
    None => prompt_for_selection(),
    Some(item) => handle_item_a(item),   // item is ItemA here — one type
}
```

If you discover a value must be nullable but its definition does not say so, that is a **type change**: propose the planning update to correct the definition in its owning interface, and halt (see [discovery-halt](discovery-halt.md)). You never add `| null` at the use site to cover for a definition that should have carried it.

## Family boundary products, secret wrappers, and single-use wrappers

Products crossing a family boundary carry strict structural guarantees in both Rust and TypeScript (see [families](families.md#family-boundary-types)):

- **Closed bounded form descriptors.** A form descriptor is a value of a closed descriptor type — a finite set of `enum` variants in Rust, or a named discriminated union in TypeScript — with every parameter typed and drawn from declared bounds.
- **Product wrappers and typed views.** Each product crossing a family boundary is a form descriptor plus a canonical encoding held in a wrapper defined by the owning product package. The encoding is private to that package (private struct fields in Rust; an owned class with private `#encoding` state in TypeScript). Producers build a product only through the owning package's form encoder from that form's typed view; consumers read a product only through the owning package's receipt decoder, which validates the encoding under an accepted form descriptor and returns the typed view exposing only the properties the form declares.
- **Secret wrappers.** Any encoding carrying secret material stays in a secret wrapper from emission to decode, and the typed view wraps each secret-bearing property in a secret wrapper. The wrapper zeros its bytes when dropped or disposed (`Drop` clearing in Rust; explicit `.fill(0)` disposal on the private byte buffer in TypeScript), exposes a keyed digest operation for idempotency fingerprinting without exposing raw bytes, and renders only its form descriptor in `Debug`/`Display` (Rust) and `toString`/`toJSON`/custom inspect (TypeScript) so values and errors holding it reach instrumentation safely. Under the test configuration alone, it implements constant-time equality over its form descriptor and content.
- **Single-use wrappers.** A single-use product crosses a family boundary inside a move-only wrapper that cannot be copied or cloned (omitting `Clone` and `Copy` in Rust; a non-cloneable owned class with private `#encoding` and single-commit state in TypeScript). Its receipt decoder borrows the wrapper without consuming it, and its `commit` operation consumes it once when custody transfers to a durable idempotency store or when a stage with no irreversible effect emits its output. Under the test configuration alone, it implements constant-time equality over its form descriptor and content.

## No production defaults

A ternary is not a type guard — a ternary supplies a default value. Default values are prohibited in production code. The only defaults permitted anywhere are declared configuration settings applied by a concrete's or adapter's settings admission (see [families](families.md#configuration-intake)) and the documented defaults inside test builders (see [mocks](mocks.md)).

In Rust the documented defaults a builder holds are values it computes from its owner's builders, from constants, or from operations a production bound declares. A `Default` bound on a type parameter is not a documented default, and neither is `#[derive(Default)]` over a struct generic in a type parameter, which adds that bound (see [mocks](mocks.md#fields-with-no-default-rust)).

## A name is a typed identifier; text exists only at a boundary

A value that names a member of a closed set — a family member, a form variant, a capability choice, a kind, a destination — is that set's identifier type. It is never a `String`, a `&str`, or a `&'static str` (nor an unnarrowed `string` in TypeScript), and two such values are compared as identifiers, never as text.

Text that names a member exists only at a boundary:

- **Entering** — in a document the code reads (configuration, user input, wire metadata). Plan intake or the set's owner admits the text into the identifier by comparing it with each identifier's declared spelling (see [families](families.md#configuration-intake)); a text matching no identifier is a typed configuration or intake refusal.
- **Leaving** — in a document or an encoding the code writes (a report, an outcome record, a path). The identifier's spelling is rendered there.

Between the two boundaries the identifier is carried. A record field, a map key, a function's params or payload, a refusal, and a comparison all hold the identifier.

The identifier's spelling is one total mapping from each member to its text, declared beside the type by the type's owner, so no member exists without its spelling and every spelling is visible in one place. The Rust form is `fn name(self) -> &'static str`, an exhaustive `match`; the TypeScript form is the named string-literal union, each literal its member's spelling. The owner's tests prove that every member's spelling is distinct and that admitting a member's spelling returns that member.

`Debug` and `Display` text never names anything that is admitted, compared, keyed, or written; `Debug` exists for diagnostics alone.

Forbidden substitutes:

```rust
let key = format!("{:?}", declaration.item_kind);              // 1 — Debug text used as a name or a key
pub target_kind: &'static str,                                 // 2 — a member's name held as text in a type
pub primary_kind: String,                                      // 2
records: BTreeMap<String, Record>                              // 3 — a map keyed by a member's text
if declaration.target_kind == "alpha" { … }                    // 4 — a comparison of members as text
```

If a value names a member of a closed set and no identifier type for that set exists, that is a **type change**: propose the planning update that declares it in its owning product or family package (see [families](families.md#what-a-form-describes)), and halt (see [discovery-halt](discovery-halt.md)).

## Imports

- In TypeScript: use `import type { … }` for type-only imports. The `type` modifier is required wherever every imported symbol is a type, so type elision is explicit.
- Never import an entire library with `*`.
- Never alias imports (`import { a as b }` in TypeScript; `use path::Item as Other` in Rust).
- Barrel re-export modules and package-root re-exports are prohibited in both TypeScript and Rust (see [boundaries](boundaries.md)). Callers import directly from the exporting node folder's module path — in TypeScript via the folder's subpath export or folder module root without `export *` barrels, and in Rust via `use pkg::folder::Item` or `use crate::folder::Item` with no `use path::*`.

## Precedence

This topic outranks the statement of work. A folder contract or step that casts a repo-owned object, types a value `unknown` to skip finding its real type, redefines a type inline, exposes raw secret bytes or clones a single-use wrapper, carries a member's name as text between boundaries, uses `Debug` or `Display` text as a name, key, or comparison operand, or edits a type without authorization is defective — comply with this topic and report the discrepancy.


