# No inline or renegotiated types

Part of [Types](../types.md).

- Never redefine an object's type inline, for any reason. Use the exact type defined for it and declare that type when instancing the object.
- If a non-primitive value has no locatable type, explain the problem and halt. Do **not** type it inline.
- Types are a fixed contract to the application and the user. Do not edit a type you were not explicitly given permission to edit, and never edit a type to dodge strict compliance with these rules.

## Inline unions are inline type definitions — always prohibited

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

If you need a union that does not yet exist as a named type, that is a **type change**: stop, propose the planning update to declare it in its owning interface, and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)). You do not mint it inline.
