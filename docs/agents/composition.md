# Composition

Every exported function has a defined signature built from four typed objects and a discriminated-union return. This topic owns the **shape** of that signature.

Cited by: construction view (workplan node `interface` and `implementation` elements) and implementation view (interface prompt, implement prompt). Governed by all Process topics.

## The signature

The payload slot has two forms, chosen by the function's role; deps and params never vary between them.

```ts
// TRUSTED form — payload arrives already narrowed, from an in-TS caller
myFunction: MyFunctionFn {
  deps:    MyFunctionDeps
  params:  MyFunctionParams
  payload: MyFunctionPayload
}: MyFunctionReturn = MyFunctionSuccessReturn | MyFunctionErrorReturn

// VALIDATING form — payload arrives as untrusted data from a runtime boundary
// (queue, JSON, API, DB row). Typed `unknown`, guarded on the first line, narrowed
// to MyFunctionPayload for the whole body. Mechanics: guards.md#guard-on-entry--validating-functions-take-unknown.
myFunction: MyFunctionFn {
  deps:    MyFunctionDeps
  params:  MyFunctionParams
  payload: unknown
}: MyFunctionReturn = MyFunctionSuccessReturn | MyFunctionErrorReturn
```

The Rust form, with the same slots and the same two-arm return:

```rust
// interface.rs
pub type MyFunctionReturn = Result<MyFunctionSuccessReturn, MyFunctionErrorReturn>;

// interface.rs — TRUSTED form
pub type MyFunctionFn = fn(&MyFunctionDeps, MyFunctionParams, MyFunctionPayload) -> MyFunctionReturn;

// interface.rs — VALIDATING form: the payload slot is the untrusted type the guard consumes
pub type MyFunctionFn = fn(&MyFunctionDeps, MyFunctionParams, serde_json::Value) -> MyFunctionReturn;

// mod.rs — TRUSTED form: payload arrives already narrowed, from an in-crate caller
pub fn my_function(
    deps: &MyFunctionDeps,
    params: MyFunctionParams,
    payload: MyFunctionPayload,
) -> MyFunctionReturn { … }

// mod.rs — VALIDATING form: payload arrives as untrusted data from a runtime boundary,
// guarded on the first line and narrowed to MyFunctionPayload for the whole body
pub fn my_function(
    deps: &MyFunctionDeps,
    params: MyFunctionParams,
    payload: serde_json::Value,
) -> MyFunctionReturn { … }
```

`Result` is the two-arm union: `Ok` is the success arm, `Err` the error arm, and each may be an enum of flavors. An `async fn` keeps the same slots and the same `Result`. `deps` is a struct of collaborator handles, each typed by the repo-owned trait its adapter implements, `Box<dyn LoggerAdapter>` or a generic bound, never by the implementing type.

- a defined function name
- a signature type ending in `Fn`
- a typed `deps` object — injected collaborators
- a typed `params` object — per-invocation control values
- a typed `payload` object — the data the function operates on; typed `unknown` in the validating form (see [parameter jurisdiction](#parameter-jurisdiction--what-is-trusted-vs-proven))
- a return that is a discriminated union of a named success and a named error

Rules:

- **Deps are never placed in params.** Do not blob `params` and `payload`, and do not invent other objects to define the function.
- **Supply every element**, even one the function does not use *right now*. The slot is part of the contract, not an optimization.
- **The return is always the union.** "This function only ever succeeds, so it returns only the success type" is not the author's call. The union is deliberate. See [errors-and-returns](errors-and-returns.md) for how the union is handled; this topic owns only its shape.
- **One function per file, one file per function.** Tempted to add a second function to a file → stop, report, propose the node, halt (see [discovery-halt](discovery-halt.md)).

## A return that carries the caller's type (Rust)

A function that hands its caller a value only it can produce, such as the concrete a factory selects, delivers it by calling a consumer the caller supplies. The caller cannot name the concrete's type, so the signature stays generic over the consumer and the output the consumer returns is the caller's type.

- The consumer is a repo-owned trait declared in the function's `interface.rs` with one associated `Output`, held in `deps` like any other collaborator.
- The success return is generic over the output and holds it in a field.
- The function type names the output through the trait, so the return is the two-arm union at every consumer.

```rust
// interface.rs
pub trait IMyConsumer {
    type Output;

    fn consume<K: IMyAdapter>(&self, params: ConsumeParams, payload: ConsumePayload<K>) -> Self::Output;
}

pub struct MyFunctionDeps<C: IMyConsumer> {
    pub consumer: C,
}

pub struct MyFunctionSuccessReturn<O> {
    pub output: O,
}

pub type MyFunctionReturn<O> = Result<MyFunctionSuccessReturn<O>, MyFunctionErrorReturn>;

pub type MyFunctionFn<C> = fn(&MyFunctionDeps<C>, MyFunctionParams, MyFunctionPayload)
    -> MyFunctionReturn<<C as IMyConsumer>::Output>;
```

How the builders take the output and the consumer is owned by [mocks](mocks.md#fields-with-no-default-rust); how the function is mocked is owned by [mocks](mocks.md#a-return-that-carries-the-consumers-type-rust).

## Methods take params and payload, never positional arguments (Rust)

Every method of a trait — a consumer trait, a case consumer trait, an adapter trait — takes exactly `&self`, one params object, and one payload object, and returns its named return. No method takes an adapter, a borrow, or a value as a positional argument of its own. A selection is a field of the params; every adapter, borrow, and data value the method receives is a field of the payload. The params and payload are named structs declared in the same `interface.rs` as the trait, under the same `cfg` as the trait, and carry the method's type parameters and bounds where a field depends on them. A method that takes no selection still takes its params, as a fieldless struct, and a method that receives nothing still takes its payload, as a fieldless struct. Their builders live in the mock file. The arity of a method is therefore fixed at three, and `clippy::too_many_arguments` cannot fire on it.

Mechanical resolution, applied when `clippy::too_many_arguments` fires on a method or function outside `mock.rs`, and applied when authoring a trait method so it never fires:

- List every argument other than `&self`. Classify each as a selection (params) or as an adapter, borrow, or data value (payload), by the rule in [Nested calls build their inputs from what they receive](#nested-calls-build-their-inputs-from-what-they-receive-rust).
- Declare `<Method>Params` with the selections as fields, fieldless if there are none, in the owning `interface.rs`.
- Declare `<Method>Payload<'a, …>` with the remaining arguments as fields of the same names and types, carrying the method's lifetime and type parameters with the bounds the method carries, in the owning `interface.rs`.
- Re-declare the method as `(&self, params: <Method>Params, payload: <Method>Payload<'a, …>) -> <its return>`, keeping its type parameters and bounds.
- In the owning `mock.rs`, add `build_<method>_params` and `build_<method>_payload`, the payload builder taking its handed fields as leading parameters (see [mocks](mocks.md#fields-with-no-default-rust)).
- Rewrite every implementer of the method to read each value from `payload.<field>` and each selection from `params.<field>`.
- Rewrite every caller of the method to build both objects through their builders in a mock or test, and through their struct literals in production code, and pass them.
- Never add `#[allow(clippy::too_many_arguments)]` outside `mock.rs`, never split the arguments into an unnamed tuple, and never drop an argument the callers need.

A standalone function already takes the four-slot signature above, so this lint firing on a standalone function outside `mock.rs` means its signature departed from that form; restore the four slots by the same classification.

## Type parameters follow dependency (Rust)

An item carries exactly the type parameters its value depends on. A value depends on a type parameter when the parameter's choice can change it. A generic item's associated items are reached only by filling in every parameter of the item, so the item a value is declared on decides who can reach it.

For each value an item declares or computes — an associated constant, a default, a field — list the type parameters it depends on:

- **One or more.** The value is declared on an item generic in those parameters, and a reader reaches it by filling them in. A mock's forms for such a value are handed and produced (see [mocks](mocks.md#fields-with-no-default-rust)).
- **None.** The value is declared once, on an item that has no type parameter. The generic item's associated item names it rather than repeating it, and a reader not generic in the parameter reads the parameter-free item.

Forbidden as substitutes:

- choosing a type for a parameter only to reach a value that depends on none of it — another family's concrete or mock concrete, or a placeholder such as `()`;
- adding a type parameter to an item whose output does not carry it;
- repeating the value as literals in a second item.

This holds for production items and mocks alike. How a mock file declares the parameter-free item is owned by [mocks](mocks.md#fields-with-no-default-rust).

## Configuration follows ownership (Rust)

A family's factory takes its configuration in two kinds, and each is declared by the owner it belongs to:

- **The family's.** A value the factory takes whichever concrete the selection names, the mock concrete's included, is the family's. Its type is declared in the factory module's interface, it is carried in the factory's params beside the selection, and its builder lives in the factory module's mock file.
- **A concrete's own.** A value the factory takes for one concrete alone is that concrete's. Its type is declared in the interface of the concrete's settings module, it is carried in that concrete's variant of the selection, and its builder lives in the settings module's mock file. A concrete with no value of its own has no settings module, and its variant carries none.

The test is the one the type-parameter rule above applies: declare a value on the least specific owner that serves every reader. A family value carried inside one concrete's configuration is repeated in every other concrete's configuration or missing from it; a concrete's own value carried in the family's params is configuration every other concrete must ignore.

How a test varies each kind is owned by [integrationTest](integrationTest.md#configuration-over-the-declared-set-rust); how a test obtains a concrete's default configuration is owned by [mocks](mocks.md#families--the-mock-is-a-concrete-of-the-family-rust).

## Collaborators follow ownership (Rust and TypeScript)

The same ownership split governs the collaborators a family's factory takes in `deps`:

- **The family's.** A collaborator every concrete uses, the mock concrete included, is the family's: it sits directly on `Create<Family>Deps` as a handle typed by its repo-owned trait.
- **A capability bundle's.** Collaborators that only a subset of concretes require are grouped into a **collaborator bundle** named by capability, never by concrete. The factory's `deps` holds one `collaborators` handle, and only a caller selecting a member that requires a capability supplies that capability's collaborators or names their type parameters.

Forbidden as substitutes:

- placing a subset-only collaborator directly on `Create<Family>Deps`, which forces callers of members that do not use it to construct an unused adapter or supply a placeholder type parameter;
- wrapping a collaborator on `deps` in `Option<…>` or ` null` (see [dependency-injection](dependency-injection.md));
- carrying a collaborator's factory params on `Create<Family>Params` and constructing the collaborator privately inside one branch of `create_<family>`, which puts concrete-owned configuration in family params and hides an injected boundary;
- `Box<dyn Any>`, `unsafe`, `panic!`, or `unreachable!` to downcast or unwrap a bundle.

**The Rust form.** Because a collaborator trait with associated types or `Sized` methods is not `dyn`-compatible and an `enum` over bundles would still expose an unused type parameter on its other variants, the factory module's `interface.rs` owns:

1. `<Family>CollaboratorSet`, a value identifier with `fn name(self) -> &'static str` naming `None` (where any member or `MockI<Trait>` requires none) and each capability combination any member requires;
2. `I<Family>Collaborators`, held on `Create<Family>Deps<B: I<Family>Collaborators, C: I<Family>Consumer>` as `pub collaborators: B`, declaring `const SET: <Family>CollaboratorSet` and one visitor-dispatch method per non-empty variant in the three-argument method form, whose visitor trait carries a generic method receiving the bundle's typed collaborator borrows;
3. one bundle struct per variant of `<Family>CollaboratorSet`, carrying **only** the lifetime and type parameters its own fields hold (`No<Family>Collaborators` has zero type parameters).

```rust
// my_family/factory/interface.rs
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MyCollaboratorSet {
    None,
    Other,
}

impl MyCollaboratorSet {
    pub const fn name(self) -> &'static str {
        match self {
            MyCollaboratorSet::None => "none",
            MyCollaboratorSet::Other => "other",
        }
    }
}

pub trait IOtherMyCollaboratorsVisitor {
    type Output;

    fn visit_other<A: IOtherAdapter>(
        self,
        params: VisitOtherParams,
        payload: VisitOtherPayload<'_, A>,
    ) -> Self::Output;
}

pub struct VisitOtherCollaboratorsParams;

pub struct VisitOtherCollaboratorsPayload<V: IOtherMyCollaboratorsVisitor> {
    pub visitor: V,
}

pub struct VisitOtherCollaboratorsSuccessReturn<O> {
    pub output: O,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisitCollaboratorsErrorReturn {
    Mismatch {
        expected: MyCollaboratorSet,
        provided: MyCollaboratorSet,
    },
}

pub type VisitOtherCollaboratorsReturn<O> =
    Result<VisitOtherCollaboratorsSuccessReturn<O>, VisitCollaboratorsErrorReturn>;

pub trait IMyCollaborators {
    const SET: MyCollaboratorSet;

    fn visit_other_collaborators<V: IOtherMyCollaboratorsVisitor>(
        &self,
        params: VisitOtherCollaboratorsParams,
        payload: VisitOtherCollaboratorsPayload<V>,
    ) -> VisitOtherCollaboratorsReturn<V::Output>;
}

pub struct NoMyCollaborators;

pub struct OtherMyCollaborators<'a, A: IOtherAdapter> {
    pub other: &'a A,
}
```

`admit_<family>_composition` compares `declaration.collaborators == B::SET` before construction (see [families](families.md#compatibility-is-admitted-before-construction-and-before-effort)). In `create_<family>`, a member's branch dispatches through `deps.collaborators.visit_<bundle>_collaborators(…)`: the matching bundle invokes the visitor with its borrows, constructs the concrete, hands it to `deps.consumer` (whose `IMyConsumer` bound carries none of the bundle's type parameters), and returns the consumer's output; every non-matching bundle returns `Err(VisitCollaboratorsErrorReturn::Mismatch { … })`, propagated in `Create<Family>ErrorReturn::Collaborators`.

**The TypeScript form.** Interfaces carry no monomorphized associated-type parameter, so `factory.interface.ts` declares `<Family>CollaboratorSet`, one bundle interface per literal (`NoMyCollaborators { readonly set: "none" }`, `OtherMyCollaborators { readonly set: "other"; readonly other: IOtherAdapter }`), and the named union `MyCollaborators` held on `CreateMyAdapterDeps`; `admitMyFamilyComposition` compares `declaration.collaborators` with `deps.collaborators.set` before construction, and `createMyAdapter` narrows `deps.collaborators` by `switch (deps.collaborators.set)`.

## Nested calls build their inputs from what they receive (Rust)

The type-parameter rule above, applied along a call chain. A function that composes nested calls — a factory's consumer calling the next factory, a case runner's levels — builds each call's deps, params, and payload from what the calling level received, through the owners' builders in a mock and the owners' constructors and operations in production code. Each input is one of three things, and its kind decides where it comes from:

- **A selection** — a choice no received type or adapter fixes, such as which concrete or which scope. It is configuration, carried from the caller in params.
- **A determined value** — a value whose correct value a received type or adapter fixes, such as the form a received type declares. It is read at the level that receives the type or adapter and handed inward. It is never carried in as configuration, and never supplied by a caller that already knows, or guesses, the answer.
- **Handed data** — a value the caller owns that no level determines. It is carried in the payload.

A function generic in a type parameter that takes, as a param, a value that type parameter declares has taken a determined value as a selection: the wrong value constructs, and the error surfaces nowhere. The function reads the value from the type parameter, and an admission it performs compares what the type declares with what the selected concrete declares, returning its own error where they disagree.

Forbidden as substitutes:

- a determined value carried in params, defaulted by a builder, or left for the caller to supply;
- a caller that reproduces a determined value from its own knowledge of the concretes — a `match` on a selection that restates each concrete's declaration;
- a level whose inputs are assembled by hand where its owner's builder or constructor exists.

## Classes — two admitted roles, and how the signature maps

"One function per file" governs **exported standalone functions**. A class holding several methods is not an exception to that rule and not a way around it; it is a different kind of symbol, admitted in exactly two roles:

1. **An adapter at the boundary** — it implements a repo-owned interface and wraps an external dependency, so the rest of the repo depends on the interface rather than the vendor (see [dependency-injection](dependency-injection.md)).
2. **An owned value or error type** the code constructs — a domain entity, a value object, a typed error.

Anything that is neither is a function, and takes the signature above. Tempted to write a class for a third reason → stop, report, propose the node, halt.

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

**Modifying an object you were handed.** A function that receives a `PipelineObject`, changes it, and returns or passes it on is still working with a `PipelineObject` — same shape, same type, same owner, nothing to declare here. The discriminator is the shape, not the values in it: changing what a field holds does not produce a new kind of thing. Only a genuinely different shape does.

**Building a value for a collaborator.** A dependency's signature already declares its own `params` and `payload` types, so a function assembling one is constructing a *value* of a type that dependency's interface owns — not a new type of its own. The type lives with the receiver, not the builder.

If the dependency declares no type for what it receives, that is a defect in **that** interface. Report it and halt (see [discovery-halt](discovery-halt.md)). Declaring the missing type here puts it in the wrong file, where the owner cannot maintain it and every other caller will mint its own.

**Resolve this at the interface, not in the body.** An object first noticed while writing the implementation is a type discovered at the worst moment — the element that should have declared it is closed, and the quick exits are all prohibited: typing it inline, widening it to `unknown`, or minting a union at the use site (see [types](types.md)). The node's `interaction.spec` (see [workplan-structure](workplan-structure.md)) states per branch what is decided, called, and returned, which is where these objects are visible while the interface is still open.

## Parameter jurisdiction — what is trusted vs. proven

The three parameters differ by where their values come from, which decides how they are typed:

- **`deps`** — constructed in trusted TypeScript by the composition root, never serialized. Typed strong, never `unknown`, never guarded at entry. Typing deps `unknown` would blind the compiler where it is competent and break DI. See [dependency-injection](dependency-injection.md).
- **`params`** — assembled by the caller in-TS from already-narrowed values. Typed strong. A field that provably originates from outside the type system is payload-natured and belongs in `payload`.
- **`payload`** — the data the function operates on. When it arrives from a runtime boundary (queue, JSON, external) and the function validates it, the parameter is typed `unknown` and guarded on the first line. See [guards](guards.md#guard-on-entry--validating-functions-take-unknown).

The rule the agent cannot fumble: **does this value arrive as data from outside the type system?** Yes → `unknown` + guard. No → strong type, trust it.

### The validating form — what changes, what does not

`payload: unknown` is the entry annotation only, and only for the one function that validates untrusted input. Four things follow; none is optional.

- **The payload type is not retired — it is the guard's target.** `MyFunctionPayload` is still defined in the interface, guarded by `isMyFunctionPayload`, built by the mock, and exercised by the guard test. The first line narrows `unknown` back to `MyFunctionPayload` and the whole body runs on the strong type. `unknown` never means "no payload type" — it means the type is proven at entry instead of assumed.
- **Guard once, at the boundary; downstream trusts.** Only the validating function takes `unknown`. Every function it calls receives the already-narrowed `MyFunctionPayload` in the trusted form. The same payload is `unknown` in the boundary signature and `MyFunctionPayload` everywhere downstream — do not spread `unknown` inward, and do not re-guard what the boundary already proved.
- **A failed guard returns the error arm — it never throws.** `if (!isMyFunctionPayload(payload)) return <MyFunctionErrorReturn>`. This is why the return is always the union (a validating function structurally always has a failure arm) and why the boundary is pulled inside the function: the error becomes a handled return value, not an exception leaked to a caller who cannot catch it. See [errors-and-returns](errors-and-returns.md).
- **The payload contract is proven by the unit and guard tests, not the interface test.** `Parameters<MyFunctionFn>[payload]` is `unknown`, so an interface-test assignment to it proves nothing — everything is assignable to `unknown`. "Rejects an invalid payload with an error return" is a unit test over an `invalidate`d payload, backed by the guard test. See [tests](tests.md).

Deps and params never take this form. A params field that originates outside the type system is payload-natured and moves to payload; params itself is never `unknown`.

## Precedence

This topic outranks the workplan. A node step that puts deps inside params, blobs params and payload, puts a subset-only collaborator on family-wide deps or constructs a collaborator privately inside a factory branch, returns only the success type, hosts two functions in one file, types an untrusted payload strong instead of `unknown` + guard, throws on an invalid payload instead of returning the error arm, or takes as a param a value a received type or adapter determines is defective — comply with this topic and report the discrepancy.


