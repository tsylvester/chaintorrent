# The standalone function signature

Part of [Composition](../composition.md).

For standalone functions, the payload slot has two forms chosen by the function's role; `deps` and `params` never vary between them.

```ts
// TRUSTED form — payload arrives already narrowed, from an in-TS caller
myFunction: MyFunctionFn {
  deps:    MyFunctionDeps
  params:  MyFunctionParams
  payload: MyFunctionPayload
}: MyFunctionReturn = MyFunctionSuccessReturn | MyFunctionErrorReturn

// VALIDATING form — payload arrives as untrusted data from a runtime boundary
// (configuration document, wire JSON, inbound message). Typed `unknown`, guarded on line 1,
// narrowed to MyFunctionPayload for the whole body. Mechanics: ../guards/guard-on-entry.md.
myFunction: MyFunctionFn {
  deps:    MyFunctionDeps
  params:  MyFunctionParams
  payload: unknown
}: MyFunctionReturn = MyFunctionSuccessReturn | MyFunctionErrorReturn
```

The Rust form, with the same slots and the same two-arm `Result`:

```rust
// interface.rs
pub type MyFunctionReturn = Result<MyFunctionSuccessReturn, MyFunctionErrorReturn>;

// interface.rs — TRUSTED form
pub type MyFunctionFn = fn(&MyFunctionDeps, MyFunctionParams, MyFunctionPayload) -> MyFunctionReturn;

// interface.rs — VALIDATING form: the payload slot is the untrusted type the intake consumes
pub type MyFunctionFn = fn(&MyFunctionDeps, MyFunctionParams, serde_json::Value) -> MyFunctionReturn;

// mod.rs — TRUSTED form: payload arrives already narrowed, from an in-crate caller
pub fn my_function(
    deps: &MyFunctionDeps,
    params: MyFunctionParams,
    payload: MyFunctionPayload,
) -> MyFunctionReturn { … }

// mod.rs — VALIDATING form: payload arrives as untrusted data from a runtime boundary,
// narrowed on the first line to MyFunctionPayload for the whole body
pub fn my_function(
    deps: &MyFunctionDeps,
    params: MyFunctionParams,
    payload: serde_json::Value,
) -> MyFunctionReturn { … }
```

`Result` is the two-arm union: `Ok` is the success arm, `Err` the error arm. `deps` is a struct of collaborator handles typed by repo-owned port traits (`Arc<dyn IMyPort>`, `&dyn IMyPort`, `Box<dyn IMyPort>`, or an algebraic-capability generic bound inside a concrete), never by an implementing concrete or adapter type.

Rules:

- **Deps are never placed in params.** Do not blob `params` and `payload`, and do not invent extra positional slots.
- **Supply every slot** (`deps`, `params`, `payload`) on standalone four-slot functions, even when a slot is currently fieldless.
- **Deps hold only what the function calls.** Every handle in `deps` is called on some branch of the function's branch contract or handed to a callee whose own `deps` hold it; a handle no branch uses is not in `deps`. A function never receives a wider collaborator to reach a narrower one through it. An adapter's constructor params hold only the collaborators its methods call.
- **Any function that can fail always returns a two-arm union.** See [errors-and-returns](../errors-and-returns.md) for how arms and flavors are handled.
- **One primary function per node folder.** Tempted to add an unrelated function to a folder → stop, report, propose the planning update for its own folder, and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)).
