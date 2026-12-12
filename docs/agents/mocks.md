# Mocks

Test-support files provide reusable builders, invalidators, function mocks, multi-sample product form builders, malformed-encoding generators, and external-service port substitutes for the symbols a folder or package **owns**. All test-support items live behind the dedicated `test-support` Cargo feature in Rust and dedicated `/test-support` exports (`*.mock.ts`) excluded from production bundles in TypeScript.

Cited by: planning view (product, family, concrete, and adapter folders) and implementation view (builders/mock step, unit tests, guard tests, contract tests, and plan tests). Governed by all Process topics.

## Purpose

- **Owned-object builders** generate valid production objects with overridable defaults.
- **Invalidators** generate corrupt untrusted runtime data (`unknown` in TypeScript; `serde_json::Value` in Rust).
- **Function mocks** are the production function type, with zero configuration wrappers or call recording.
- **Product form builders and malformed-encoding generators** (in product-owning packages) generate multi-sample boundary, variant, and seeded interior instances — plus malformed encodings with shrinking and persisted regression replay — for form, producer, and consumer contract tests.
- **Port substitutes** (in external-service family packages) are stateful in-memory implementations of the family's port interface covering every contract response, refusal, and mutable protocol state across calls.

TypeScript interface tests never use builders or mocks.

## Ownership

Provide test-support items **only** for symbols owned by the folder or package being built:

- an owned **object type** → a builder (`buildObjectName` / `build_my_object`), plus an invalidator (`invalidateObjectName` / `invalidate_my_object`) where the type has an untrusted intake form;
- an owned **product form** → a multi-sample seeded form builder and malformed-encoding generator in the owning product package (see [Product form builders and malformed-encoding generators](#product-form-builders-and-malformed-encoding-generators));
- an owned **external-service family port** → a stateful in-memory port substitute (and reusable port-contract test runner) in that family's package (see [Port substitutes](#port-substitutes));
- an owned **standalone function** → a function mock (`mockFunctionName` / `mock_function_name`).

Every symbol this ownership rule requires is provided whether or not a consumer uses it today. An enum, a union or string-literal alias, a constant, or a TypeScript guard takes no mock of its own (each object-type member of a union gets its own builder).

Do **not** mock:

- symbols imported from another folder or package;
- third-party vendor clients directly (wrap external services in an adapter implementing a family port, and use the family package's port substitute);
- wrappers around another folder's builder or substitute.

### Locating an existing builder, mock, or port substitute

Search on the structural invariant rather than guessing names (see [tdd-ordering](tdd-ordering.md#search-the-invariant-never-the-convention)):

- **Builder** — returns the production type (`SomeType` in return position).
- **Function mock** — has the exact production function type (`: SomeFn`).
- **Port substitute** — implements the external-service family's port trait (`impl IMyServicePort for ...`) or TypeScript port interface (`: IMyServicePort`) inside the family package's test-support module.
- **Invalidator** — returns `unknown` (TypeScript) or `serde_json::Value` (Rust); find the type's builder first and inspect that mock file.

If a required builder, invalidator, form generator, or port substitute is missing, or exists in the wrong owner or under a non-compliant name, do **not** use a wrong-owner copy and do **not** hand-roll a duplicate inline — report a discovery naming the owning folder and halt (see [discovery-halt](discovery-halt.md)).

## Naming — symbols per owned object type and function

Use production names. Per owned object type:

- `ObjectNameOverrides` / `MyObjectOverrides` — the override type
- `buildObjectName` / `build_my_object` — the builder
- `ObjectNameCorruptions` / `MyObjectCorruptions` — the corruption type (where an untrusted intake form exists)
- `invalidateObjectName` / `invalidate_my_object` — the invalidator (where an untrusted intake form exists)

Per owned standalone function, generate `mockFunctionName` / `mock_function_name`. Do not append ad-hoc descriptors (`Default`, `NoOverrides`, `Unit`, `Integration`, `InvalidObjectName`).

<a id="builders--valid-objects-only"></a>
## Builders — valid objects only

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

<a id="fields-with-no-default-rust"></a>
### Fields with no default (Rust)

Where a Rust struct holds a borrow, an injected port reference, or a generic algebraic-capability type parameter with no `Default`:

- **Handed.** A borrow, an injected port handle, or a generic value no production bound constructs from constants is taken as a leading parameter on the builder ahead of `overrides`, in field order, and omitted from the overrides struct.
- **Produced.** Inside an algebraic-capability or concrete package, a value of a type parameter bounded by an algebraic trait is defaulted through the operations or constants that production bound declares (using `expect` naming the invariant), keeping the field overridable. Because `#[derive(Default)]` on a generic struct adds an unwanted `T: Default` bound, implement `Default` by hand on generic overrides structs with every field `None`.
- **Independent.** A mock constant that depends on zero type parameters of a generic item is declared once on a parameter-free constant item and referenced from the generic impl (see [composition](composition.md#type-parameters-follow-dependency-rust)).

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

### Nested object composition and missing-field corruption (TypeScript)

Compose parent builders recursively from nested builders (`address: buildAddress()`), override nested objects with complete built instances (`buildUser({ address: buildAddress({ city: "Chicago" }) })`), compose nested invalidators without casts (`invalidateUser({ address: invalidateAddress({ city: null }) })`), and test omitted required fields in TypeScript via rest-destructuring (`const { foo: _omit, ...missingFoo } = buildMyObject();`).

<a id="invalidators--corruption-typed-unknown"></a>
## Invalidators — corruption, typed `unknown`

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

<a id="function-mocks--the-production-function-nothing-else"></a>
## Function mocks — the production function, nothing else

For standalone functions, `mockFunctionName` / `mock_function_name` is an implementation of `FunctionNameFn` with identical signature, identical return type, and zero extra parameters, returning built defaults:

```ts
export const mockMyFunction: MyFunctionFn = async (_deps, _params, _payload) => {
  return buildMyFunctionSuccessReturn();
};
```

```rust
pub fn mock_my_function(
    _deps: &MyFunctionDeps,
    _params: MyFunctionParams,
    _payload: MyFunctionPayload,
) -> MyFunctionReturn {
    Ok(build_my_function_success_return(Default::default()))
}
```

A test needing alternate behavior for a standalone function declares a production-typed function locally composed from builders (`const failingFn: MyFunctionFn = async () => buildMyFunctionErrorReturn();`). Configurable mock factories, options bags, harness bundles (`{ fn, calls }`), and built-in call-recording arrays are forbidden.

<a id="classes--decompose-never-mock-the-class"></a>
## Classes — decompose, never mock the class

Spreading a TypeScript class instance strips its prototype and private fields, and casting a plain object to a class is prohibited by [types](types.md). Decompose every class by who constructs it:

<a id="injected-at-the-composition-root--mock-the-interface-never-the-class"></a>
### Injected collaborator → mock the port interface or use the family's port substitute

- **External-service or OS-boundary family port (Rust and TypeScript):** Use the family package's stateful **port substitute** (below), never a trivial constant-returning stub.
- **Non-family TypeScript collaborator interface:** Build the interface as an owned object type whose method properties default to this file's named function mocks:

```ts
export interface IMyCollaborator {
  readonly notify: IMyCollaboratorNotifyFn;
}

export type IMyCollaboratorOverrides = Partial<IMyCollaborator>;

export function buildIMyCollaborator(overrides?: IMyCollaboratorOverrides): IMyCollaborator {
  const base: IMyCollaborator = {
    notify: mockIMyCollaboratorNotify,
  };
  return overrides ? { ...base, ...overrides } : base;
}
```

### Constructed by the code itself → build a real instance

Owned value objects, wrappers, entities, and error classes take **one typed constructor-params object** owned by the interface. Generate the standard builder (and invalidator where untrusted) on `ClassNameConstructorParams`, and have `buildClassName` construct a **real instance** (`new MyEntity(buildMyEntityConstructorParams(overrides))` in TypeScript; `MyEntity::try_new(build_my_entity_constructor_params(overrides)).expect("built params are valid")` in Rust). Never generate `invalidateClassName` or `mockClassName`.

```ts
export interface MyEntityConstructorParams {
  readonly firstField: string;
  readonly secondField: string;
}

export type MyEntityConstructorParamsOverrides = Partial<MyEntityConstructorParams>;

export function buildMyEntityConstructorParams(
  overrides?: MyEntityConstructorParamsOverrides,
): MyEntityConstructorParams {
  const base: MyEntityConstructorParams = {
    firstField: "alpha",
    secondField: "beta",
  };
  return overrides ? { ...base, ...overrides } : base;
}

export function buildMyEntity(overrides?: MyEntityConstructorParamsOverrides): MyEntity {
  return new MyEntity(buildMyEntityConstructorParams(overrides));
}
```

<a id="product-form-builders-and-malformed-encoding-generators"></a>
## Product form builders and malformed-encoding generators (Rust and TypeScript)

A form is the contract between every producer and consumer of a product (see [families](families.md#family-boundary-types)). Behind the dedicated `test-support` feature (Rust) or `/test-support` export (TypeScript), excluded from production binaries and bundles, the package owning a product type exports for **each form** of that product:

1. **Multi-sample form builder.** Emits valid product instances encoded through the owning package's encoder that cover:
   - every variant of the closed form-descriptor type;
   - every declared parameter and payload bound; and
   - instances generated across the interior of every declared range from a deterministic seeded strategy, emitting related input tuples where the form states a cross-input relation.
2. **Malformed-encoding generators.** Emit corrupt canonical encodings wrapped under valid form descriptors so receipt-decoder and consumer-contract tests prove value refusals on malformed wire data.
3. **Shrinking and persisted regression replay.** Any generated instance that fails a test is automatically reduced to a minimal failing case and persisted inside the owning package as a regression fixture, which is replayed **before** new seeded instances are generated on every test run.

The owning product package's own tests prove that every form-builder instance passes its receipt decoder (the form conformance check) and every malformed-encoding instance fails it. Product and family packages also export reusable producer-contract and consumer-contract test runners behind test-support (see [integrationTest](integrationTest.md#contract-tests)).

<a id="port-substitutes"></a>
## Port substitutes (Rust and TypeScript)

Behind the dedicated `test-support` feature (Rust) or `/test-support` export (TypeScript), each family package for an outside service or OS process boundary (entropy, clock, file system, durable idempotency store, at-rest cipher, operator escalation, or remote service) provides:

1. **An in-memory stateful port substitute** implementing the family's dynamically dispatchable port interface (`IMyServicePort`).
   - It is constructed in an explicit initial service state — including a dedicated state for each outer-edge refusal no request payload reaches — and maintains whatever mutable in-memory state the service contract specifies across calls (such as monotonically increasing lease tokens, single-use input custody, and outcome records).
   - **No mock concrete variant is ever added to a family's production member identifier or selection type.** Concretes and plan tests wire the port substitute directly as an injected port dependency or family member in test targets.
2. **A reusable port-contract test runner** covering every response, refusal, and state transition the port contract specifies, executed over the substitute in the family package and over real adapters against deterministic fixtures and out-of-band live services (see [integrationTest](integrationTest.md#port-substitutes-and-port-verification)).

<a id="external-runtime-counterparts"></a>
<a id="the-solidity-form"></a>
## Private external-runtime counterparts (e.g., Solidity)

Where a concrete or adapter package privately owns an external-runtime counterpart such as a Solidity contract suite (see [families](families.md#concretes-adapters-and-ports)), its internal Foundry test suite uses `[Contract]Mock.sol` with free `pure` struct builders returning `memory` values at documented defaults (overridden via direct field assignment before use, with no `Overrides` or `Corruptions` types since the ABI decoder narrows calldata) and stateless `MockI<Interface> is I<Interface>` contracts whose call-specific responses or reverts are arranged at the call site via `vm.mockCall`, `vm.mockCallRevert`, and `vm.expectCall`.

## Residual limitation — TypeScript `exactOptionalPropertyTypes`

In TypeScript, `Partial<T>` overrides admit explicit `undefined` (`buildMyObject({ first: undefined })`). Callers must omit properties rather than pass `undefined` until `exactOptionalPropertyTypes` is enabled across TypeScript packages. Rust `Option<T>` overrides have no such residual (`None` preserves the default).

## Precedence

This topic outranks the statement of work. Any plan or implementation that puts a `Mock` variant into a family's production identifier or selection type, adds a `Default` bound on a generic type parameter to manufacture a fixture, exports single-instance-only product builders where multi-sample seeded form builders are required, uses a stateless stub in place of a service family's stateful port substitute, wraps or configures function mocks with options bags or call arrays, spreads or casts a TypeScript class instance, or uses a wrong-owner mock instead of halting with a discovery is defective — comply with this topic and report the discrepancy.


