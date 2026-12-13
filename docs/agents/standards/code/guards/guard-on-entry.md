# Guard on entry — validating functions take `unknown`

Part of [Guards](../guards.md).

A function that runtime-validates an untrusted external parameter (configuration intake, member settings-document admission, or driving-adapter inbound message parsing) accepts **untrusted input**: in TypeScript that parameter is typed `unknown` and narrowed on the first line (in Rust `serde_json::Value` or `&[u8]` narrowed via `TryFrom` or an intake decoder). See [types](../types.md) for the boundary carve-out.

```ts
export async function myFunction(
  deps: MyFunctionDeps,
  params: MyFunctionParams,
  payload: unknown,
): Promise<MyFunctionReturn> {
  if (!isMyFunctionPayload(payload)) {
    return { ok: false, error: new MyFunctionValidationError({ field: "payload" }) };
  }
  const { target } = payload; // narrowed to MyFunctionPayload for the whole body
  return performOperation(deps, params, target);
}
```

```rust
pub fn my_function(
    deps: &MyFunctionDeps,
    params: MyFunctionParams,
    payload: serde_json::Value,
) -> MyFunctionReturn {
    let payload = match MyFunctionPayload::try_from(payload) {
        Ok(payload) => payload,
        Err(error) => return Err(MyFunctionErrorReturn::Validation(error)),
    };
    let MyFunctionPayload { target, .. } = &payload; // narrowed to MyFunctionPayload for the whole body
    perform_operation(deps, params, target)
}
```

The guard is the single source of truth for untrusted shape validity. The function body consumes it and never re-implements shape-checking by hand.

A failed guard **returns the function's error arm — it never throws** (returning a configuration refusal during configuration/settings intake or a value refusal on runtime inbound messages). `unknown` does not retire the payload type: `MyFunctionPayload` is the guard's narrowing target, still defined, mocked, and guard-tested. Guard once, here — downstream functions receive the narrowed type in the trusted form and never re-guard it (see [composition](../composition/parameter-jurisdiction.md)).

## Family product boundaries use the owning package's receipt decoder

Across a family boundary in both Rust and TypeScript, products travel inside their owning product package's wrapper (form descriptor plus private canonical encoding) rather than as raw `unknown` (see [families](../../families/boundary-products.md)). On receipt, a concrete or adapter runs its family's acceptance function over the received form descriptors first, then calls the owning product package's **receipt decoder** — which serves as the form's conformance check, decoding and validating every declared form property (and cross-input relations) before returning that form's typed view. Consumers never hand-roll structural checks over raw product encodings.
