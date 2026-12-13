# Builders — valid objects only

Part of [Mocks](../mocks.md).

In TypeScript, overrides are `Partial<T>`. The builder returns a valid production object; overrides replace defaults; omitted properties keep defaults.

```ts
export type MyObjectOverrides = Partial<MyObject>;

export function buildMyObject(overrides?: MyObjectOverrides): MyObject {
  const base: MyObject = {
    first: buildFirstPart(),
    second: buildSecondPart(),
  };
  return overrides ? { ...base, ...overrides } : base;
}
```

In Rust, the overrides struct has one `Option` per field with `Default` derived, so `build_my_object(Default::default())` is the no-override call:

```rust
// mock.rs — behind `#[cfg(any(test, feature = "test-support"))]`
#[derive(Default)]
pub struct MyObjectOverrides {
    pub first: Option<FirstPart>,
    pub second: Option<SecondPart>,
}

pub fn build_my_object(overrides: MyObjectOverrides) -> MyObject {
    MyObject {
        first: overrides.first.unwrap_or_else(|| build_first_part(Default::default())),
        second: overrides.second.unwrap_or_else(|| build_second_part(Default::default())),
    }
}
```

## Fields with no default (Rust)

Where a Rust struct holds a borrow, an injected port reference, or a generic algebraic-capability type parameter with no `Default`:

- **Handed.** A borrow, an injected port handle, or a generic value no production bound constructs from constants is taken as a leading parameter on the builder ahead of `overrides`, in field order, and omitted from the overrides struct.
- **Produced.** Inside an algebraic-capability or concrete package, a value of a type parameter bounded by an algebraic trait is defaulted through the operations or constants that production bound declares (using `expect` naming the invariant), keeping the field overridable. Because `#[derive(Default)]` on a generic struct adds an unwanted `T: Default` bound, implement `Default` by hand on generic overrides structs with every field `None`.
- **Independent.** A mock constant that depends on zero type parameters of a generic item is declared once on a parameter-free constant item and referenced from the generic impl (see [composition](../../code/composition/type-parameters.md)).

```rust
pub struct MyElementHolderOverrides<E> {
    pub element: Option<E>,
}

impl<E> Default for MyElementHolderOverrides<E> {
    fn default() -> Self {
        Self { element: None }
    }
}

pub fn build_my_element_holder<E: IMyAlgebraicElement>(
    overrides: MyElementHolderOverrides<E>,
) -> MyElementHolder<E> {
    MyElementHolder {
        element: overrides.element.unwrap_or_else(|| {
            E::from_canonical_seed(&[1_u8; E::SEED_LENGTH])
                .expect("constant seed bytes of declared length construct a valid element")
        }),
    }
}
```

## Nested object composition and missing-field corruption (TypeScript)

Compose parent builders recursively from nested builders (`address: buildAddress()`), override nested objects with complete built instances (`buildUser({ address: buildAddress({ city: "Chicago" }) })`), compose nested invalidators without casts (`invalidateUser({ address: invalidateAddress({ city: null }) })`), and test omitted required fields in TypeScript via rest-destructuring (`const { foo: _omit, ...missingFoo } = buildMyObject();`).
