# Any function that can fail returns a two-arm union

Part of [Errors and Returns](../errors-and-returns.md).

- Every fallible function returns a two-arm outcome: `Result<Success, Error>` in Rust, or a discriminated union `Success | Error` in TypeScript. Never three top-level arms, never one.
- Callers narrow the return and handle both arms; reading only the success arm drops an error path.

## Either arm may be a union of flavors

For standalone functions that originate discrete outcomes, either arm may itself be a named union (TypeScript) or `enum` (Rust) of flavors nested **inside** the arm, never hoisted beside `Success` and `Error`:

```ts
export type MyOperationReturn = MyOperationSuccessReturn | MyOperationErrorReturn;

export type MyOperationSuccessReturn =
  | CachedItemReturn
  | ComputedItemReturn;

export type MyOperationErrorReturn =
  | ValidationError
  | StorageError;
```

```rust
pub type MyOperationReturn = Result<MyOperationSuccessReturn, MyOperationErrorReturn>;

#[derive(Debug, PartialEq, Eq)]
pub enum MyOperationSuccessReturn {
    CachedItem(CachedItemReturn),
    ComputedItem(ComputedItemReturn),
}

#[derive(Debug, PartialEq, Eq)]
pub enum MyOperationErrorReturn {
    Validation(ValidationError),
    Storage(StorageError),
}
```

```ts
// FORBIDDEN — hoisting a flavor to create a three-arm top-level union
export type MyOperationReturn = CachedItemReturn | ComputedItemReturn | MyOperationErrorReturn;
```

In TypeScript, flavor membership (`ComputedItemReturn` assignable to `MyOperationSuccessReturn` assignable to `MyOperationReturn`) is proven by typed assignment in the interface test (see [tests](../../testing/scopes/interface.md)).
