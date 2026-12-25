# Family call, port, and acceptance signatures (Rust and TypeScript)

Part of [Composition](../composition.md).

Family calls, port interfaces, acceptance functions, and the orchestrator return **directly, with no per-function return wrapper** (see [families](../../families.md), [errors-and-returns](../errors-and-returns/family-errors.md)). A call that can fail returns either its output object or its typed error. A call that cannot fail returns its output object.

- **Port interface.** A family's port interface is dynamically dispatchable (`dyn`-compatible in Rust; a pure `interface` in TypeScript):
  - In Rust, it requires no `Sized` bound on implementers or any extended supertrait, declares no associated constants, no associated types, and no generic methods, takes `&self` by shared reference, names the implementing type nowhere but the receiver, and declares no `async fn` and no `impl Trait` opaque return type.
  - Each port operation takes only call `params` and the family call `payload` (per-run execution context plus the stage invocation envelope).
  - An operation that cannot make its caller wait in any member, directly or through an inner call, returns synchronously.
  - An operation that can make its caller wait in some member, directly or through an inner call, returns inside a heap-allocated, sendable future type named by the family package in Rust, and a `Promise` in TypeScript.
- **Family call.** The single entry into its family takes `deps` (holding the constructed port members keyed by identifier), `params` (carrying the selected member identifier and stage plan parameters from the admitted plan), and `payload` (holding per-run execution context such as the stage's idempotency key together with the invocation envelope: a fresh input object, or a key-only resume for an irreversible stage whose single-use inputs are in store custody). It returns the output object or family error directly, with no per-function return wrapper.
- **Acceptance function.** Owned by the family package (one per family): given a member's declaration, the stage's plan parameters, and the input form descriptors, it checks slot forms and descriptor relations and returns the computed output forms or the composition refusal directly, with no per-function return wrapper.

```rust
// my_family/port/interface.rs — an operation that can make its caller wait
pub type MyFamilyCallFuture<'a> =
    Pin<Box<dyn Future<Output = Result<MyFamilyOutput, MyFamilyError>> + Send + 'a>>;

pub trait IMyFamilyPort: Send + Sync {
    fn invoke<'a>(&'a self, params: MyPortParams, payload: MyFamilyPayload) -> MyFamilyCallFuture<'a>;
}
```

```ts
// myFamily/port/port.interface.ts — an operation that can make its caller wait
export type IMyFamilyPortInvokeFn = (
  params: MyPortParams,
  payload: MyFamilyPayload,
) => Promise<MyFamilyOutput | MyFamilyError>;

export interface IMyFamilyPort {
  readonly invoke: IMyFamilyPortInvokeFn;
}
```
