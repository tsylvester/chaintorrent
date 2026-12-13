# Invalidators — corruption, typed `unknown`

Part of [Mocks](../mocks.md).

Provide one invalidator per owned object type that has an untrusted intake form (configuration documents, member settings documents, driving-adapter wire inputs). Types that never cross an untrusted raw boundary — `deps`, types holding handed borrows/ports, and fieldless unit structs — take no invalidator.

```ts
export type MyObjectCorruptions = { [K in keyof MyObject]?: unknown };

export function invalidateMyObject(corruptions: MyObjectCorruptions): unknown {
  return { ...buildMyObject(), ...corruptions };
}
```

```rust
#[derive(Default)]
pub struct MyObjectCorruptions {
    pub first: Option<serde_json::Value>,
    pub second: Option<serde_json::Value>,
}

pub fn invalidate_my_object(corruptions: MyObjectCorruptions) -> serde_json::Value {
    let mut value = serde_json::to_value(build_my_object(Default::default())).expect("a built object serializes");
    let fields = value.as_object_mut().expect("a built object is an object");
    if let Some(first) = corruptions.first { fields.insert("first".into(), first); }
    if let Some(second) = corruptions.second { fields.insert("second".into(), second); }
    value
}
```

Do not create generic shared invalidators (`invalidate<T>`); each is per-type in its owning mock file.
