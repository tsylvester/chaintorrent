# Nullable and absent states belong in the definition

Part of [Types](../types.md).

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

If you discover a value must be nullable but its definition does not say so, that is a **type change**: propose the planning update to correct the definition in its owning interface, and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)). You never add `| null` at the use site to cover for a definition that should have carried it.
