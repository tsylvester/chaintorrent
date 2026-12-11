# Composition

Every exported function has a defined signature built from typed input objects and a two-arm outcome, and only data objects cross call boundaries. This topic owns the **shape** of standalone, family-call, port, acceptance, and class signatures across Rust and TypeScript.

Cited by: planning view (folder module-documentation contracts) and implementation view (interface and implementation steps). Governed by all Process topics.

## Only objects cross

No adapter, concrete, or callback is ever returned to a caller. Collaborators are built at the composition root and passed down as dependencies, never handed back up. Every call takes typed request/input objects and returns a typed output object or typed error.

## The standalone function signature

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
// narrowed to MyFunctionPayload for the whole body. Mechanics: guards.md#guard-on-entry--validating-functions-take-unknown.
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
- **The return is always a two-arm union.** See [errors-and-returns](errors-and-returns.md) for how arms and flavors are handled.
- **One primary function per node folder.** Tempted to add an unrelated function to a folder → stop, report, propose the planning update for its own folder, and halt (see [discovery-halt](discovery-halt.md)).

## Family call, port, and acceptance signatures (Rust and TypeScript)

Family calls, port interfaces, acceptance functions, and the orchestrator return either their output object or their typed error **directly, with no per-function return wrapper** (see [families](families.md), [errors-and-returns](errors-and-returns.md#a-familys-errors)):

- **Port interface.** A family's port interface is dynamically dispatchable (`dyn`-compatible in Rust; a pure `interface` in TypeScript):
  - In Rust, it requires no `Sized` bound on implementers or any extended supertrait, declares no associated constants, no associated types, and no generic methods, takes `&self` by shared reference, names the implementing type nowhere but the receiver, and declares no `async fn` and no `impl Trait` opaque return type.
  - Each port call takes only call `params` and the family call `payload` (per-run execution context plus the stage invocation envelope) and returns the family boundary output object or the family error directly.
  - A family whose members are all in-process concretes returns synchronously (`Result<MyFamilyOutput, MyFamilyError>` in Rust; `MyFamilyOutput | MyFamilyError` in TypeScript).
  - A family whose members include an adapter returns inside a heap-allocated, sendable future type named by the family package in Rust (`Pin<Box<dyn Future<Output = Result<MyFamilyOutput, MyFamilyError>> + Send + '_>>`) and `Promise<MyFamilyOutput | MyFamilyError>` in TypeScript.
- **Family call.** The single entry into its family takes `deps` (holding the constructed port members keyed by identifier), `params` (carrying the selected member identifier and stage plan parameters from the admitted plan), and `payload` (holding per-run execution context such as the stage's idempotency key together with the invocation envelope: a fresh input object, or a key-only resume for an irreversible stage whose single-use inputs are in store custody). It returns the output object or family error directly, with no per-function return wrapper.
- **Acceptance function.** Owned by the family package (one per family): given a member's declaration, the stage's plan parameters, and the input form descriptors, it checks slot forms and descriptor relations and returns the computed output forms or the composition refusal directly, with no per-function return wrapper.

```rust
// my_family/port/interface.rs — adapter-bearing family
pub type MyFamilyCallFuture<'a> =
    Pin<Box<dyn Future<Output = Result<MyFamilyOutput, MyFamilyError>> + Send + 'a>>;

pub trait IMyFamilyPort: Send + Sync {
    fn invoke<'a>(&'a self, params: MyPortParams, payload: MyFamilyPayload) -> MyFamilyCallFuture<'a>;
}
```

```ts
// myFamily/port/port.interface.ts — adapter-bearing family
export type IMyFamilyPortInvokeFn = (
  params: MyPortParams,
  payload: MyFamilyPayload,
) => Promise<MyFamilyOutput | MyFamilyError>;

export interface IMyFamilyPort {
  readonly invoke: IMyFamilyPortInvokeFn;
}
```

<a id="methods-take-params-and-payload-never-positional-arguments-rust"></a>
## Methods take params and payload, never positional arguments (Rust)

Every method of a repo-owned trait — a family port trait or an algebraic-capability trait — takes `&self`, one `params` struct, and one `payload` struct, and returns its named return type. No method takes a collaborator, a borrow, or a data value as an extra positional argument. Control and plan parameters live on `params`; borrows and data values live on `payload`. A method with no control parameters still takes a fieldless `<Method>Params`, and a method with no data values takes a fieldless `<Method>Payload`. Method arity is therefore fixed at three, and `clippy::too_many_arguments` cannot fire on it.

Mechanical resolution, applied when `clippy::too_many_arguments` fires outside `mock.rs`, and applied when authoring a trait method so it never fires:

- List every argument other than `&self` and classify each into `params` (selections and fixed parameters) or `payload` (borrows, execution context, and input data).
- Declare `<Method>Params` and `<Method>Payload` in the owning `interface.rs`.
- Re-declare the method as `(&self, params: <Method>Params, payload: <Method>Payload) -> <Return>`.
- In the owning `mock.rs`, add `build_<method>_params` and `build_<method>_payload` (taking handed fields as leading parameters; see [mocks](mocks.md#fields-with-no-default-rust)).
- Update implementers and callers to pass the typed structs (via builders in tests and struct literals in production code).
- Never add `#[allow(clippy::too_many_arguments)]` outside `mock.rs`, never group arguments into an unnamed tuple, and never drop a required field.

<a id="type-parameters-follow-dependency-rust"></a>
## Type parameters follow dependency (Rust)

Inside algebraic-capability and concrete packages that use generic traits (never on a family port trait, which has zero generic parameters and zero associated types), an item carries **only** the type parameters its value depends on:

- **Depends on one or more type parameters.** Declare the item generic in those parameters; builders obtain defaults through handed parameters or the production bound's operations (see [mocks](mocks.md#fields-with-no-default-rust)).
- **Depends on no type parameter.** Declare the value once on a parameter-free item; generic impls reference that item rather than duplicating literals, and parameter-free callers read it without inventing a dummy type argument such as `()`.

<a id="nested-calls-build-their-inputs-from-what-they-receive-rust"></a>
## Nested calls build their inputs from what they receive

A function making an inner call or delegating to a lower module builds the callee's `params` and `payload` from what the current level owns or received:

- **Fixed inner selection or plan parameter** — comes from the concrete's own declaration or admitted stage `params`, never relayed for an unrelated member.
- **Determined property** — read from a declaration or form descriptor, never guessed or duplicated by matching member names at a caller.
- **Runtime input data and derived execution context** — assembled in `payload` (for an inner irreversible call, under an idempotency key derived from the enclosing stage's key and the inner call's identity; see [families](families.md#inner-calls)).

<a id="classes--two-admitted-roles-and-how-the-signature-maps"></a>
## Classes — two admitted roles, and how the signature maps

"One function per file" governs **exported standalone functions**. A class holding several methods is not an exception to that rule and not a way around it; it is a different kind of symbol, admitted in exactly two roles:

1. **An adapter at the boundary** — it implements a repo-owned interface and wraps an external dependency, so the rest of the repo depends on the interface rather than the vendor (see [dependency-injection](dependency-injection.md)).
2. **An owned value or error type** the code constructs — a domain entity, a value object, a product/secret/single-use wrapper, or a typed error.

Anything that is neither is a function, and takes the signature above. Tempted to write a class for a third reason → stop, report, propose the planning update, halt.

**One class per file, one file per class** — the same rule, one level up. A class file hosts no standalone exported functions beside the class.

The four-slot signature maps onto an adapter without changing:

- the **constructor** takes the deps slot, as one typed constructor-params object — its collaborators and configuration, supplied once at the composition root, never per call;
- each **method** takes its own named `params` and `payload` types and returns its own `Success | Error` union, exactly as a standalone function does.

A method is the adapter's surface, not an independent exported function, so it does not claim a file of its own — but every method's function type is **named in the interface** (an inline function type at a property is an inline type definition; see [types](types.md)). A value or error class declares only the constructor-params object; its members follow [types](types.md) and, for errors, [errors-and-returns](errors-and-returns.md).

The Rust form of the two roles: an adapter is a struct implementing the repo-owned trait declared in `interface.rs`, constructed once at the composition root from one typed constructor-params struct, and the trait's method signatures are the named function types; an owned value or error type is a struct or enum with a fallible constructor, `try_new(params) -> Result<Self, …>`, and no other producer.

How each role is mocked is owned by [mocks](mocks.md#classes--decompose-never-mock-the-class); how each is guarded is owned by [guards](guards.md#classes--instanceof-for-owned-classes-shape-for-their-params).

## Everything constructed or emitted is fully typed and composable

Any object the function constructs or emits has a defined type. If the type is nested, every layer is defined, typed, and composable, recursing until a primitive is reached:

```ts
ExampleObject = {
  key1: Key1Type
  key2: Key2Type
}

Key1Type = {
  subKeyA: SubKeyA
  subKeyB: SubKeyB
}

Key2Type = SomeOtherThing   // recurses until primitive
```

Emitting an untyped object is prohibited. Even primitives are typed so the receiving function knows exactly what it is given. Any object passed into the function must have a type defined in the interface of its owner (wherever the object originates). See [types](types.md) for locating and narrowing types.

### Which shapes this interface owns

The signature is not the whole surface. A function also builds objects on the way to its return, and those need types as much as the return does. The interface declares them — which means deciding, per object, whether this interface owns its type at all.

Two questions, in order:

1. **Does a named type already describe this shape?** Locate before you create (see [tdd-ordering](tdd-ordering.md)). If one exists, use it; it belongs to whoever declared it, and this interface declares nothing.
2. **Did this function originate the shape?** Only then does this interface own it.

What originates a shape: the success and error arms and their flavors; an intermediate assembled during the operation whose shape no named type describes; a value derived from an input that is a **different shape** from that input.

### Two things that are not construction

**Modifying an object you were handed.** A function that receives a `MyRecord`, changes it, and returns or passes it on is still working with a `MyRecord` — same shape, same type, same owner, nothing to declare here. The discriminator is the shape, not the values in it: changing what a field holds does not produce a new kind of thing. Only a genuinely different shape does.

**Building a value for a collaborator.** A dependency's signature already declares its own `params` and `payload` types, so a function assembling one is constructing a *value* of a type that dependency's interface owns — not a new type of its own. The type lives with the receiver, not the builder.

If the dependency declares no type for what it receives, that is a defect in **that** interface. Report it and halt (see [discovery-halt](discovery-halt.md)). Declaring the missing type here puts it in the wrong file, where the owner cannot maintain it and every other caller will mint its own.

**Resolve this at the interface, not in the body.** An object first noticed while writing the implementation is a type discovered at the worst moment — the quick exits are all prohibited: typing it inline, widening it to `unknown`, or minting a union at the use site (see [types](types.md)). The folder's module-documentation branch contract (see [workplan-structure](workplan-structure.md)) states per branch what is decided, called, and returned, making every intermediate object visible when `interface` is written.

<a id="parameter-jurisdiction--what-is-trusted-vs-proven"></a>
## Parameter jurisdiction — what is trusted vs. proven

The three parameters differ by where their values come from, which decides how they are typed:

- **`deps`** — constructed in trusted TypeScript by the composition root, never serialized. Typed strong, never `unknown`, never guarded at entry. Typing deps `unknown` would blind the compiler where it is competent and break DI. See [dependency-injection](dependency-injection.md).
- **`params`** — assembled by the caller in-TS from already-narrowed values. Typed strong. A field that provably originates from outside the type system is payload-natured and belongs in `payload`.
- **`payload`** — the data the function operates on. When it arrives from a runtime boundary (configuration document, wire JSON, inbound message) and the function validates it, the parameter is typed `unknown` and guarded on the first line. See [guards](guards.md#guard-on-entry--validating-functions-take-unknown).

The rule the agent cannot fumble: **does this value arrive as data from outside the type system?** Yes → `unknown` + guard. No → strong type, trust it.

<a id="the-validating-form--what-changes-what-does-not"></a>
### The validating form — what changes, what does not

`payload: unknown` is the entry annotation only, and only for the one function that validates untrusted input. Four things follow; none is optional.

- **The payload type is not retired — it is the guard's target.** `MyFunctionPayload` is still defined in the interface, guarded by `isMyFunctionPayload`, built by the mock, and exercised by the guard test. The first line narrows `unknown` back to `MyFunctionPayload` and the whole body runs on the strong type. `unknown` never means "no payload type" — it means the type is proven at entry instead of assumed.
- **Guard once, at the boundary; downstream trusts.** Only the validating function takes `unknown`. Every function it calls receives the already-narrowed `MyFunctionPayload` in the trusted form. The same payload is `unknown` in the boundary signature and `MyFunctionPayload` everywhere downstream — do not spread `unknown` inward, and do not re-guard what the boundary already proved.
- **A failed guard returns the error arm — it never throws.** `if (!isMyFunctionPayload(payload)) return <MyFunctionErrorReturn>`. This is why the return is always the union (a validating function structurally always has a failure arm) and why the boundary is pulled inside the function: the error becomes a handled return value, not an exception leaked to a caller who cannot catch it. See [errors-and-returns](errors-and-returns.md).
- **The payload contract is proven by the unit and guard tests, not the interface test.** `Parameters<MyFunctionFn>[payload]` is `unknown`, so an interface-test assignment to it proves nothing — everything is assignable to `unknown`. "Rejects an invalid payload with an error return" is a unit test over an `invalidate`d payload, backed by the guard test. See [tests](tests.md).

Deps and params never take this form. A params field that originates outside the type system is payload-natured and moves to payload; params itself is never `unknown`.

## Precedence

This topic outranks the statement of work. Any contract or step that returns a concrete, adapter, or callback to a caller, wraps a family/port/acceptance/orchestrator return in a per-function wrapper, makes a family port trait non-`dyn`-compatible, puts deps inside params, blobs params and payload, returns only the success arm on a fallible operation, types an untrusted TypeScript payload strong instead of `unknown` + guard, or throws on an invalid payload instead of returning the error arm is defective — comply with this topic and report the discrepancy.


