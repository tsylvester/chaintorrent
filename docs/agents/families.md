# Families

A family is a bounded product transform behind a dynamically dispatchable port package, implemented by separate concrete and adapter packages, admitted before execution by a DAG fold over declarations and forms, and invoked only through its family call. This topic owns families, algebraic capabilities, product forms and wrappers, ports, configuration intake, declarations, acceptance, the fold, inner calls, and irreversible side effects across Rust and TypeScript.

Cited by: planning view (`refine`, `frame`, `plan`, `generate`, `validate`, `correction`) and implementation view (every family, shared-product, algebraic-capability, concrete, adapter, and composition-root package). Governed by all Process topics.

Every example in this topic uses placeholder names (`MyFamily`, `IMyFamilyPort`, `MyConcrete`, `MyAdapter`, `MyProduct`, `MyForm`, `MyCapability`) and no domain, vendor, or project term.

<a id="what-a-family-is"></a>
## Family vs algebraic capability

- **Family.** A family is a bounded transform. It takes an input object holding one or more named input products whose forms are declared at intake, and emits an output object holding one or more named output products whose forms are declared at emission. A family exists wherever a bounded transform has selectable implementations or wraps a process boundary, even when only one member exists today.
- **Algebraic capabilities are not families.** A capability whose surface is a set of operations over its own value types, rather than a transform from input products to output products, is **not** a family. Shared algebraic capability traits/interfaces and implementations live in algebraic-capability packages below the concrete packages that use them, and are consumed through a trait or interface those concretes are generic over.
- **Selectable instantiations.** Each algebraic instantiation a plan can select has its own concrete identifier and its own thin concrete package exporting that instantiation's constructor and declaration, wired by the composition root's exhaustive `match` (Rust) or `switch` (TypeScript). Its declaration states the capability choice as a property of the forms it emits and accepts. Where several stages must use the same capability choice, that choice is a form property of the products they exchange, and the fold checks it like any other form property. No value of an algebraic capability crosses a family boundary except inside a family's product encoding.

<a id="configuration-intake"></a>
## Configuration intake

The plan and every member's operational settings arrive as a configuration document:

- **Plan intake.** The application's plan intake admits the document (narrowing untrusted `serde_json::Value` in Rust or `unknown` via guards in TypeScript; see [guards](guards.md)), maps each member name to its family's identifier by that identifier's spelling (see [types](types.md#a-name-is-a-typed-identifier-text-exists-only-at-a-boundary)), and refuses any name matching no identifier.
- **Cycle check.** Before the fold, the composition root walks the declaration graph from the plan's selected members through each member's declared inner selections, refusing any cycle in that graph as a **composition refusal**.
- **Member settings admission.** Each concrete or adapter package exports a settings admission (and in TypeScript, the settings-document guard narrowing `unknown` before settings admission) that applies its declared bounds and defaults and refuses values outside them (or refuses extra settings when the member declares none).
- **Distinct refusal class.** The composition root runs plan intake and settings admission for every member in the declaration graph before the fold; their refusals are **configuration refusals**, distinct from **composition refusals**, **service-declaration refusals**, and runtime **value refusals** (see [errors-and-returns](errors-and-returns.md#orchestrator-error-single-use-recovery-and-pre-run-refusals)).

<a id="family-boundary-types"></a>
## Family boundary types, secret wrappers, and single-use products

- **Product wrapper, encoder, and receipt decoder.** Each product crossing a family boundary is a closed bounded form descriptor plus a canonical encoding, held in a wrapper defined by the owning product package. The encoding is private to that package (private struct fields in Rust; an owned class with private `#encoding` state in TypeScript).
  - A producer builds a product **only** through the owning package's encoder for the emitted form, which takes that form's typed view.
  - A consumer reads a product **only** through the owning package's receipt decoder, which takes the wrapper and an accepted form descriptor, decodes and validates the encoding (serving as the form's conformance check), and returns that form's typed view exposing **exactly** the properties the form declares.
  - On receipt, the concrete or adapter first checks acceptance against its declaration and the received form descriptors (before decoding), then obtains the typed view through the receipt decoder and maps it into its own private concrete types.
- **Concrete boundary.** Behind the family boundary, each concrete or adapter has a specific input object type and a specific output object type, both private to its own package.
- **Secret wrapper.** An encoding carrying secret material stays in a secret wrapper from emission to decode, and the typed view holds each secret-bearing property inside a secret wrapper. The secret wrapper clears its bytes when dropped or disposed, exposes a keyed digest operation for idempotency fingerprinting without exposing raw bytes, and renders only its form descriptor so values and errors holding it reach instrumentation safely (see [types](types.md#family-boundary-products-secret-wrappers-and-single-use-wrappers)).
- **Single-use products.** A product is single-use when reusing it breaks a property it protects. It crosses a family boundary inside a move-only wrapper that cannot be copied or cloned. Its receipt decoder borrows the wrapper to produce the typed view, and its `commit` operation consumes the wrapper only when custody transfers to a durable idempotency store or, for a stage with no irreversible effect, when its output is emitted. Where the protected property continues past a stage, that stage emits its successor as a named output product. The fold refuses any plan in which a single-use product has more than one consumer.
  - **Pre-effect recovery.** Receipt validation checks every slot's form and obtains every slot's typed view through its receipt decoder — decoding and validating **all** inputs before committing consumption of any single-use wrapper. If a pre-effect store write fails or conflicts before taking custody, it returns the unconsumed wrappers to the stage. Any error raised before an irreversible effect enters in-flight store custody, by a stage with no irreversible effect, or when an outside service definitively refuses without performing an effect (`ValueRefusal` or `PreEffectFailure`) returns all single-use inputs unchanged by move inside the error (see [errors-and-returns](errors-and-returns.md#orchestrator-error-single-use-recovery-and-pre-run-refusals)).
  - **Store custody.** A single-use product is never persisted outside its wrapper except in an idempotency store enforcing single use. While an irreversible effect is in flight, the store holds single-use inputs in custody, and retrying or reconciling an in-flight key resumes by key without re-supplying moved inputs. When the effect settles as committed, the store erases the custodied input and delivers any recorded single-use output by move at most once, refusing later claims under that key as `AlreadyClaimedSingleUseOutput`. When it settles as a definitive refusal with no effect performed, the store moves the unconsumed single-use input into the live error once; later retries under that key return `ReplayedFailure` with no single-use wrapper remaining.

<a id="concretes-adapters-and-ports"></a>
## Concretes, adapters, ports, and third-party capabilities

- **Concrete or adapter.** A **concrete** wraps a capability that runs in-process. An **adapter** wraps whatever lies across a process boundary. What lies on the other side decides which applies, not where the wrapped library runs. Both keep vendor types private inside their own package.
  - Any source an in-process concrete draws from outside the process — the operating system's entropy, clock, or file system — lies across a process boundary, is an injected adapter dependency of the concrete, and has a stateful port substitute in its family package so the concrete's tests reach its failure states without touching the live OS.
  - External-runtime counterparts (such as smart-contract suites or remote schemas) are owned privately by their concrete or adapter package under that member's identity and verified through their own toolchain from that package's test target.
- **Third-party capabilities.** Every capability an existing third-party package provides is consumed from that package inside a concrete or adapter and never reimplemented. Instrumentation is the single exception to keeping vendor types inside: the instrumentation facade is used directly in every module, and the application selects the collector (see [logging](logging.md)).
- **Ports.** A family's package is the port for its concretes and adapters: it holds the interface each implements and the boundary objects that cross it.
  - The port interface is dynamically dispatchable (`dyn`-compatible in Rust: no `Sized` requirement on implementers or extended supertraits, no associated constants, no associated types, no generic methods, `&self` shared-reference receiver, implementing type named nowhere else, no `async fn`, and no `impl Trait` return; pure `interface` in TypeScript; see [composition](composition.md#family-call-port-and-acceptance-signatures-rust-and-typescript)).
  - Each port call takes only call `params` and the family call `payload` (per-run execution context plus invocation envelope) and returns the family output object or family error directly — inside a family-named heap-allocated `Send` future (Rust) / `Promise` (TypeScript) if the family's members include an adapter, or synchronously if all members are in-process concretes.

## Placement and dependency boundary

- **Family and shared-product packages.** A family's package holds its product and boundary types, declaration and identifier types, port interface, acceptance function, family call, reconciliation entrypoint (where irreversible), port substitute (behind test-support), and family helpers, each in its own flat node folder ordered from leaf types up to the family call. Single-family products live with their family; multi-family products live in a shared-product package below all of them.
- **Concrete and adapter packages.** Each concrete (one thin package per selectable concrete identifier) and each adapter is its own package, exporting **only** its constructor, declaration (or service-declaration reader), settings admission, member error type, and the public settings, params, deps, and return types their signatures name, with root re-exports forbidden (see [boundaries](boundaries.md#package-placement-and-dependency-boundary)).
- **Dependency boundary.** Production code outside composition roots depends only on family and shared-product packages (plus algebraic-capability and third-party packages inside concrete/adapter packages). Only composition roots — and a concrete package's test target when wiring its declared inner concretes — depend on concrete or adapter packages. Measurement and compatibility harnesses are driving composition roots over application families and plans, never parallel owners of transforms or requirements.

<a id="construction-wiring-and-family-call"></a>
## Construction, wiring, family call, and driving side

- **Before the fold.** Across the cycle-free declaration graph, the composition root collects each member's declaration from its package, constructing ahead of the fold **only** adapters whose declared forms must be read from the outside service. Reading a service's declared forms has no effect on the service; constructing such an adapter ahead of the fold opens only the session that read needs and performs no other effect until the plan is admitted. Failure to read the forms is a **service-declaration refusal**, distinct from a composition refusal.
- **After the fold.** Once the fold admits the plan, the composition root constructs each remaining member in the declaration graph, deepest inner selection first, each once. Operational settings that do not alter any form are supplied to constructors here and never appear in plans or forms.
- **Wiring.** Each concrete receives **only** the inner family call its own declaration names, holding only that declared inner selection and never relaying another member's selection. The composition root gives each stage's family call its constructed members keyed by identifier.
- **Family call.** The family call is the single entry into its family; callers never receive a concrete or adapter. It takes `params` (member identifier and stage plan parameters from the admitted plan) and `payload` (per-run execution context such as stage idempotency key plus the stage invocation envelope: a fresh input object, or a key-only resume for an irreversible stage with single-use inputs in store custody), performs its side effects if any, and returns the output object or family error directly with no per-function return wrapper.
- **Driving side.** Work initiated from outside arrives through a driving adapter built at the composition root. It holds any required long-lived session, converts each inbound message into the handling plan's input object, and invokes the orchestrator. The intake form is a plan parameter admitted by the fold before messages arrive; an inbound message failing intake validation is a **value refusal**.

```rust
// my_family/call/interface.rs
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MyFamilyIdentifier {
    MyConcrete,
    OtherConcrete,
}

impl MyFamilyIdentifier {
    pub const fn name(self) -> &'static str {
        match self {
            MyFamilyIdentifier::MyConcrete => "my_concrete",
            MyFamilyIdentifier::OtherConcrete => "other_concrete",
        }
    }
}

pub enum MyInvocationEnvelope {
    Fresh(MyFamilyInput),
    ResumeByKey,
}

pub struct MyFamilyCallParams {
    pub identifier: MyFamilyIdentifier,
    pub plan_params: MyStagePlanParams,
}

pub struct MyFamilyCallPayload {
    pub idempotency_key: StageIdempotencyKey,
    pub envelope: MyInvocationEnvelope,
}
```

```ts
// myFamily/call/call.interface.ts
export type MyFamilyIdentifier = "myConcrete" | "otherConcrete";

export type MyInvocationEnvelope =
  | { readonly kind: "fresh"; readonly input: MyFamilyInput }
  | { readonly kind: "resumeByKey" };

export interface MyFamilyCallParams {
  readonly identifier: MyFamilyIdentifier;
  readonly planParams: MyStagePlanParams;
}

export interface MyFamilyCallPayload {
  readonly idempotencyKey: StageIdempotencyKey;
  readonly envelope: MyInvocationEnvelope;
}
```

<a id="the-declaration"></a>
<a id="what-a-form-describes"></a>
## Declarations, forms, inheritance, acceptance, and the fold

- **Member and adapter declarations.** A member declares:
  - the forms it accepts for each named input slot;
  - any plan parameters governing acceptance or emission;
  - any relation required across slots;
  - its fixed inner family selection(s), if any (or expected service-varying inner forms);
  - whether it performs an irreversible side effect, together with its finality mode (`compensable`, `resumable`, or `terminal`) and crash-repetition behavior;
  - whether it can raise a runtime refusal or failure after plan admission; and
  - where it both performs an irreversible side effect and can raise a refusal, whether that refusal can follow its own effect.
  An adapter's declaration states the forms the outside service accepts and emits (read from the service before the fold where service-varying); a refusal raised by the service after plan admission is a **value refusal**.
- **What a form describes and inheritance.** A form fully describes the properties fixed by the selection, the input forms, and the plan parameters. A property that varies with payload values is stated as a relation to an input or as a plan parameter fixed before the run — **never** a value read from the payload. Every form is therefore computable from the plan and declarations alone (including pre-fold service declarations). Each output product's form declares which fields it inherits from which named input slot for every input property that output still depends on.
- **Acceptance.** Acceptance is **one function per family**, owned by the family package. Given a member's declaration, the stage's plan parameters, and the input form descriptors, it checks slot forms and descriptor relations and returns the computed output forms or the composition refusal directly.
  - **Fold and receipt checks.** The fold calls acceptance with declared forms and plan parameters; the concrete/adapter calls acceptance on receipt with the stage's plan parameters and received form descriptors before decoding. Cross-slot relations over decoded payload values are checked in the fold by DAG provenance where declared, and enforced by the concrete after decode as a **value refusal**.
- **Emission and plan shape.** A member emits a specific form, which a downstream stage may accept or refuse. The plan is a directed acyclic graph (DAG) of products; a stage consumes the objects earlier families define, may consume several earlier products, and states every constraint against a form it consumes.
- **The fold.** The orchestrator folds the plan over the cycle-free declaration graph in dependency order, reading declarations and plan parameters alone. Per stage it runs the family's acceptance function to compute output forms, checks inner service-adapter form expectations against service-read declarations, enforces single-use single-consumer rules, checks stage crash-repetition admission, and verifies irreversible-effect topological ordering and compensation/finalization wiring across the DAG. It refuses the plan at the first violation. Only once the whole plan is admitted does the composition root construct the remaining collaborators, and only then does the plan run.

<a id="inner-calls"></a>
## Inner calls and value refusals

- **Inner calls.** A concrete may invoke another family's call inside its transform and receive a product back. The inner selection is fixed per concrete identifier, declared on that concrete, and proven in the concrete's own producer and consumer contract tests (using the real inner concrete, or the port substitute where the inner family is an adapter). Where an inner call targets an adapter whose forms vary with the service, the concrete declares the forms it sends and accepts and the fold checks them against the service-read forms. The concrete's member error carries the inner family's error unchanged. An inner call with an irreversible side effect follows all irreversible-effect rules under an idempotency key derived from the enclosing stage's key and the inner call's identity.
- **Value refusal.** A value refusal partway through an admitted plan is distinct from a composition refusal: the plan was admitted, and a runtime payload value or outside service then failed stage validation.

<a id="irreversible-side-effects-and-saga-orchestration"></a>
## Irreversible side effects and saga orchestration

Every stage, inner call, or compensation performing an irreversible side effect is idempotent under a run-supplied key carrying its issue time:

- **Durable store and at-rest encryption.** Records live in an injected durable store adapter port and are retained for the stage's configured retention. Any secret-wrapped encoding held in in-flight custody or in an outcome record is encrypted at rest under an injected cipher port and erased when claimed or expired.
- **Before the effect.** The stage records the key, a keyed digest fingerprint of the input object (computed via any secret wrapper's keyed digest operation without exposing raw secret bytes), any in-flight single-use input custody, and the deduplication identity the effect will carry with the outside service.
- **Outcome records.** On settlement, the stage writes an outcome record holding either output product encodings or observed service settlement (never stored errors or error codes; see [errors-and-returns](errors-and-returns.md#outcome-records-are-data-never-errors)). Retries with a matching key and input fingerprint (or key-only resume when single-use inputs are in custody) return the recorded outputs or `ReplayedFailure` carrying the outcome record. Reusing a key with a different input fingerprint is refused as `KeyPayloadMismatch`. Every refusal decidable before an irreversible stage is decided before it.
- **In-flight leases.** An unsettled record holds a configured lease with a fencing token the store increments on every grant. The holder renews the lease and writes the outcome under its token; the store rejects any renewal or write carrying a superseded token. A retry while a lease is live is refused as `LiveLeaseConflict`.
- **Retry, reconciliation, and completion.** After a lease lapses, a retry or background completer reconciles by querying the outside service under the recorded identity. If the service has no record and deduplicates on that identity, the stage re-runs the effect under the same identity. If the service cannot query or deduplicate by identity, the member declares that its effect may repeat after a crash; the plan must explicitly admit repetition for that stage as a plan parameter or the fold refuses the plan. Each irreversible family exposes a reconciliation entrypoint over its store and service ports; a completer reconciles lapsed records without waiting for retries and raises unresolvable records through a driven operator-escalation adapter port.
- **Finality modes and later refusals.** Each irreversible member declares one finality mode:
  - *Compensable* — declares both an idempotent finalizer for pipeline completion and an idempotent compensation for later refusal, marking its effect provisional to outside readers until finalized or compensated;
  - *Resumable* — idempotent under its key and retried to completion once begun;
  - *Terminal* — neither resumable nor compensable.
  For every stage capable of raising a post-admission refusal, the fold refuses the plan unless every other irreversible stage not strictly downstream of it is *compensable* with both finalizer and compensation wired in the plan (and if that stage's refusal can follow its own effect, the stage itself must be *compensable* with both wired). *Resumable* and *terminal* stages therefore stand strictly downstream of every other refusal-capable stage; a *terminal* stage is the point past which the run no longer refuses, and *resumable* stages complete the run after it.
- **Orchestration and sagas.** The orchestrator invokes families in DAG dependency order without nesting composition. Where a plan contains compensable stages, the orchestrator persists run-level saga progress under the run's key, runs wired compensations in reverse topological order over provisionally committed stages if a later stage refuses, and runs wired finalizers once all refusal-capable stages succeed; the completer reconciles lapsed provisional saga runs and escalates unresolvable compensation failures.

## Canary, halt triggers, and precedence

- **Isolation canary.** Any concrete or adapter package imported by production code outside a composition root (or concrete test target wiring its declared inner concrete), any algebraic value crossing a family boundary outside a product encoding, any concrete variant added to a family error type, or any non-`dyn`-compatible item on a family port interface invalidates the folder (see [traceability](traceability.md)).
- **Halt triggers.** Report a discovery and halt (see [discovery-halt](discovery-halt.md)) whenever: a required form property cannot be computed from plan parameters and declarations alone; a stage needs a concrete's private type or vocabulary across a family boundary; an irreversible stage lacks a store port, cipher port (where secrets exist), finality declaration, or required compensation/finalizer wiring; or a declaration/package/folder cycle appears.
- **Precedence.** This topic outranks the statement of work. Any plan or implementation that models an algebraic capability as a family, returns a concrete or callback from a family entry, places concretes inside the family package, reads payload values into form descriptors, constructs non-service-reading members before the fold, omits single-use pre-effect recovery or store custody, or violates finality ordering is defective — comply with this topic and report the discrepancy.
