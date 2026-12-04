# Mocks

The mock file provides reusable builders, invalidators, and function mocks for the symbols an interface **owns**. It is consumed by unit tests, integration tests, and guard tests.

Cited by: construction view (workplan node `mock` element) and implementation view (mock prompt). Governed by all Process topics.

## Purpose

- Builders generate **valid** production objects only.
- Invalidators generate corrupt runtime data, typed `unknown`.
- Function mocks **are** the production function type, exactly.

Interface tests do not use mocks.

## Ownership

Provide mocks only for symbols owned by the interface being mocked:

- a builder for every owned **object type**, and an invalidator for every owned object type that has an untrusted form (see [Invalidators](#invalidators--corruption-typed-unknown));
- a mock for every owned **function**.

Every symbol this ownership rule requires is provided whether or not a consumer uses it today. A mock is legitimately dead only when it breaks a construction rule, and then it is removed.

An owned symbol that is neither an object type nor a function needs no mock — an enum, a union or primitive/string-literal type alias, or a constant is used directly by its production value or type, and the object-type *members* of a union each get their own builder. Guards are not mocked here (see [guards](guards.md)).

Do **not** mock:

- imported symbols
- databases, repositories, APIs, external services
- objects owned by another interface
- wrappers around another interface's mock

Imported types are mocked by their own home package — locate and use existing mocks. Never assume you know the name of the mock; the **type declaration** of the mock is the invariant that locates it. If no mock for the type exists, halt and report per [discovery-halt](discovery-halt.md).

### Locating an existing mock

The general rule and its outcomes are owned by [tdd-ordering](tdd-ordering.md#search-the-invariant-never-the-convention) — search the structural invariant, never the name or the folder, because those describe where the codebase is going and not the code you are searching. This section names the invariant for each kind of mock.

- **Builder** — it returns the production type. `SomeType` in the return position is the invariant, whatever the function is called and wherever it lives.
- **Function mock** — it *is* the production function type, so its type annotation is the invariant: a value declared `: SomeFn`.
- **Family mock concrete** — in Rust it is the member the family's selection carries under the `mocks` feature (see [Families](#families--the-mock-is-a-concrete-of-the-family-rust)); read the selection, never a name. In TypeScript it is the builder returning the family's interface type in the factory module's mock file (see [Families — the TypeScript form](#families--the-typescript-form)); the return type is the invariant.
- **Invalidator** — it returns `unknown` by mandate, so **its signature ties it to nothing**. There is no invariant to search on. Find the builder first, then read the file the builder turned out to live in — and do not assume that file is beside the interface, or that it holds an invalidator at all.

An invalidator that does not exist is the found-but-missing outcome in [tdd-ordering](tdd-ordering.md#outcomes-of-the-search), not the not-found outcome: the mock file exists and is missing a symbol, which is another file's edit and so a discovery. Do not write the invalidator into a foreign mock file, and do not substitute a cast or a hand-rolled malformed object for the one that is missing.

A mock found under a non-compliant name, or in an unexpected file, is still the mock. Use it and record the debt; a second, correctly-named copy beside it is duplication, which is forbidden below.

## Which mock does an owned symbol get?

For each symbol the interface owns, ask what it is:

- An **object type** → a builder (`buildX`), and an invalidator (`invalidateX`) where the type has an untrusted form.
- A **function** → a function mock (`mockX`).
- A **union type** → nothing for the union itself; each object-type member gets its own builder, as an object type.
- An **enum, primitive/string-literal alias, or constant** → nothing. It is used directly by its production value or type.
- A family's **selection enum whose variants carry configuration a constant cannot hold** → the [declared-selection builder](#families--the-mock-is-a-concrete-of-the-family-rust), the one exception to the enum rule above.
- A **guard** → nothing here; guards are their own element (see [guards](guards.md)).
- A **class** → never mocked as a class. It decomposes by who constructs it: injected → mock the interface it implements, as an object type; constructed by the code itself → a builder returning a real instance, plus the object-type symbols on its constructor-params type (see [Classes](#classes--decompose-never-mock-the-class)). In Rust a trait a factory selects concretes for takes the [family form](#families--the-mock-is-a-concrete-of-the-family-rust); in TypeScript a family's interface takes the [TypeScript family form](#families--the-typescript-form).
- A **function whose return carries a consumer's type** → a function mock in the [consumer-invoking form](#a-return-that-carries-the-consumers-type-rust).
- A **subject whose deps hold the types of more than one family** → the [case runner](#the-case-runner--composing-families-for-a-subject-rust): its types in the subject's interface, its builders, levels, and runner here.

If a symbol is none of these, it does not belong to this interface — do not mock it.

## Naming — the symbols per owned object type

Use production names. Per owned object type, generate exactly:

- `ObjectNameOverrides` — the override type
- `buildObjectName` — the builder
- `ObjectNameCorruptions` — the corruption type, where the type has an untrusted form
- `invalidateObjectName` — the invalidator, where the type has an untrusted form

Per owned function, generate `mockFunctionName`.

In Rust the same names in the language's cases: `MyObjectOverrides`, `build_my_object`, `MyObjectCorruptions`, `invalidate_my_object`, `mock_function_name`.

In Rust the constant holding an associated item of a family's mock concrete that depends on none of the concrete's type parameters is named for the mock concrete followed by the associated item, in constant case: `MOCK_I_MY_ADAPTER_DECLARATION` for the `DECLARATION` of `MockIMyAdapter` (see [Fields with no default](#fields-with-no-default-rust)).

In Rust a family's declared-selection builder is named for the selection it returns, `build_my_concrete(identifier: MyConcreteKind, overrides: MyConcreteOverrides) -> MyConcrete`, with `MyConcreteOverrides` the fieldless unit struct (see [Families](#families--the-mock-is-a-concrete-of-the-family-rust)).

In Rust a subject's case runner is named for the subject: `IMySubjectCaseConsumer` with its method `consume_my_subject_case`, `MySubjectCaseDeps`, `MySubjectCaseParams`, `MySubjectCasePayload`, `MySubjectCaseSuccessReturn`, `MySubjectCaseErrorReturn`, `MySubjectCaseReturn`, and `RunMySubjectCaseFn` in the interface; the builders of those object types, one `CaseAtMyFamily` level per family, and `run_my_subject_case` in the mock file (see [The case runner](#the-case-runner--composing-families-for-a-subject-rust)).

Do not invent names. Do not append descriptors (`Default`, `NoOverrides`, `Contract`, `Guard`, `Unit`, `Integration`, `MissingDependency`). There is no `InvalidObjectName` or any other invalidator naming.

## Builders — valid objects only

Overrides are `Partial<T>`. The builder returns a valid production object; overrides replace defaults; omitted properties keep defaults. The return type is always the production type.

```ts
export type MyObjectOverrides = Partial<MyObject>;

export function buildMyObject(overrides?: MyObjectOverrides): MyObject {
  const base: MyObject = {
    foo: buildFoo(),
    bar: buildBar(),
  };
  return overrides ? { ...base, ...overrides } : base;
}
```

The Rust form: the overrides struct is the `Partial<T>`, one `Option` per field with `Default` derived, so `build_my_object(Default::default())` is the no-override call.

```rust
// mock.rs — behind the `mocks` feature
#[derive(Default)]
pub struct MyObjectOverrides {
    pub foo: Option<Foo>,
    pub bar: Option<Bar>,
}

pub fn build_my_object(overrides: MyObjectOverrides) -> MyObject {
    MyObject {
        foo: overrides.foo.unwrap_or_else(|| build_foo(Default::default())),
        bar: overrides.bar.unwrap_or_else(|| build_bar(Default::default())),
    }
}
```

Every property has a default, except a field the builder is handed (see [Fields with no default](#fields-with-no-default-rust)). Builders exactly match production types and names; they never invent shapes and never produce invalid objects.

### Fields with no default (Rust)

Some fields a builder cannot default on its own. The value's kind decides the form:

- **Handed.** A borrow, whose referent the caller owns; a family's concrete, which nothing constructs outside its factory; a collaborator or consumer the produced type holds; the output a consumer returns; a value of the owning family's own associated types, which only that family's concretes produce; any other value of a type parameter that the produced form does not supply. The builder takes each such field as a leading parameter, typed exactly as the field, in field order, ahead of `overrides`, and the overrides struct omits the field.
- **Produced.** A value of a type a collaborator family supplies — a dependency of the owning module, such as the pairing beneath a KEM — that the collaborator's own operations produce from constants, such as a group element from its generators. Where those operations need the collaborator's instance, the builder takes it as a leading parameter ahead of `overrides`; the field's default is computed through them and the field stays overridable. A value of the field's own type parameter is produced the same way, through the operations the type parameter's production bound declares, such as a constructor or a constant the trait carries, called with constants. The bound is the production item's own, so the builder adds none.
- **Independent.** A value of a mock item that depends on none of the type parameters of the item carrying it, such as the declaration of a mock concrete generic in a collaborator's type, which a builder not generic in that parameter reads for a default (see [composition](composition.md#type-parameters-follow-dependency-rust)). It is a constant in the mock file, typed by the interface's name, crate-visible like the mock concrete it belongs to, and named as [Naming](#naming--the-symbols-per-owned-object-type) states. The generic impl's associated item names the constant; the builder, and every invalidator whose baseline that builder supplies, read it. A test never reads it; its assertions state the declared values as independent literals (see [tests](tests.md#audit)).

A builder never adds a `Default` bound to a type parameter, never constructs a concrete to manufacture a default, and never lets the compiler add the bound: `#[derive(Default)]` over a struct generic in a type parameter bounds that parameter by `Default`, so an overrides struct generic in a type parameter implements `Default` by hand, every field `None`. A type that holds a handed value takes no invalidator (see [Invalidators](#invalidators--corruption-typed-unknown)).

```rust
// Handed — the output is a leading parameter; the overrides struct omits it and derives Default
#[derive(Default)]
pub struct MyObjectOverrides {
    pub label: Option<Label>,
}

pub fn build_my_object<O>(output: O, overrides: MyObjectOverrides) -> MyObject<O> {
    MyObject {
        output,
        label: overrides.label.unwrap_or_else(|| build_label(Default::default())),
    }
}

// Handed, fieldless — nothing else to override
#[derive(Default)]
pub struct MyOutputObjectOverrides;

pub fn build_my_output_object<O>(output: O, _overrides: MyOutputObjectOverrides) -> MyOutputObject<O> {
    MyOutputObject { output }
}

// Produced through the type parameter's production bound — the overrides struct is generic,
// so it implements Default by hand; the bound is IMyScalar, which the production item carries
pub struct MyScalarObjectOverrides<S> {
    pub scalar: Option<S>,
}

impl<S> Default for MyScalarObjectOverrides<S> {
    fn default() -> Self {
        Self { scalar: None }
    }
}

pub fn build_my_scalar_object<S: IMyScalar>(overrides: MyScalarObjectOverrides<S>) -> MyScalarObject<S> {
    MyScalarObject {
        scalar: overrides.scalar.unwrap_or_else(|| {
            S::from_uniform_bytes(FromUniformBytesParams, FromUniformBytesPayload { bytes: vec![1; S::UNIFORM_BYTES_LENGTH] })
                .expect("constant bytes of the declared length are a valid scalar")
                .scalar
        }),
    }
}
```

### Nested object composition

When an object property is another object type, compose the parent builder from that nested object's builder. This rule applies recursively at every depth. An owned nested type uses its builder in the same mock file; an imported nested type uses the builder from its home package. Do not duplicate the nested type's defaults, create a shallow placeholder, or wrap another interface's mock.

```ts
export interface Address {
  street: string;
  city: string;
}

export interface User {
  id: string;
  address: Address;
}

export type AddressOverrides = Partial<Address>;

export function buildAddress(overrides?: AddressOverrides): Address {
  const base: Address = {
    street: "1 Main Street",
    city: "Springfield",
  };
  return overrides ? { ...base, ...overrides } : base;
}

export type UserOverrides = Partial<User>;

export function buildUser(overrides?: UserOverrides): User {
  const base: User = {
    id: "user-1",
    address: buildAddress(),
  };
  return overrides ? { ...base, ...overrides } : base;
}
```

Override a nested object with a complete value from its own builder, rather than passing a partial nested object:

```ts
const user = buildUser({
  address: buildAddress({ city: "Chicago" }),
});
```

Invalid nested data composes through the per-type invalidators. The nested invalidator produces `unknown`, which the parent invalidator accepts as corruption; no cast or specialized invalid mock is needed:

```ts
const invalidAddress: unknown = invalidateAddress({ city: null });
const invalidUser: unknown = invalidateUser({ address: invalidAddress });
```

### Missing-field corruption

To test a missing required field, rest-destructure the builder output — honestly typed as `Omit<MyObject, "foo">`, fed to the guard as `unknown`:

```ts
const { foo: _omit, ...missingFoo } = buildMyObject();
```

## Invalidators — corruption, typed `unknown`

One invalidator per owned object type that has an untrusted form, a rendering of its values as data, composing its builder for the valid baseline. Keys are checked (`keyof T`); values are unrestricted; the return is `unknown`, so **no cast is ever needed** at the call site.

In Rust a type with no untrusted form takes no invalidator and no corruptions struct: deps, which are never serialized (see [composition](composition.md#parameter-jurisdiction--what-is-trusted-vs-proven)), and a type holding a handed value, which has no rendering as data (see [Fields with no default](#fields-with-no-default-rust)). A fieldless type takes a builder and fieldless overrides, and no corruptions or invalidator, because it has no rendering to corrupt. An invalidator whose rendering passes through a collaborator, such as a point encoded by the pairing, takes that collaborator's instance as a leading parameter ahead of `corruptions`.

```ts
export type MyObjectCorruptions = { [K in keyof MyObject]?: unknown };

export function invalidateMyObject(corruptions: MyObjectCorruptions): unknown {
  return { ...buildMyObject(), ...corruptions };
}
```

The Rust form: the corruptions struct is one `Option<serde_json::Value>` per field, and the invalidator serializes the built object and overwrites the corrupted keys, returning the untrusted type the guard consumes.

```rust
#[derive(Default)]
pub struct MyObjectCorruptions {
    pub foo: Option<serde_json::Value>,
    pub bar: Option<serde_json::Value>,
}

pub fn invalidate_my_object(corruptions: MyObjectCorruptions) -> serde_json::Value {
    let mut value = serde_json::to_value(build_my_object(Default::default())).expect("a built object serializes");
    let fields = value.as_object_mut().expect("a built object is an object");
    if let Some(foo) = corruptions.foo { fields.insert("foo".into(), foo); }
    if let Some(bar) = corruptions.bar { fields.insert("bar".into(), bar); }
    value
}
```

```ts
// valid — returnType preserved
const object = buildMyObject({ foo: someFoo });

// invalid — keys typo-checked, values unrestricted, no cast, guard takes unknown
assert(!isMyObject(invalidateMyObject({ foo: null })));
assert(!isMyObject(invalidateMyObject({ bar: 42 })));
```

Runtime type safety is never bypassed anywhere, **including the invalidator**. It returns `unknown` — the honest type for untrusted runtime data — and only the runtime guard classifies it. Builders always produce valid objects; corruption lives only in invalidators. Do not create generic or shared invalidators (`invalidate<T>`); each is per-type, in this file.

## Function mocks — the production function, nothing else

`mockFunctionName` **is** an implementation of `FunctionName`: identical signature, identical return type, zero extra parameters. It returns built defaults; where its return carries a consumer's type, it returns the built success return around the consumer's output (see [A return that carries the consumer's type](#a-return-that-carries-the-consumers-type-rust)). A family method's function mock computes the contract's outcomes from its inputs instead (see [Families — the TypeScript form](#families--the-typescript-form)).

```ts
export const mockFunctionName: FunctionName = async (deps, params, payload) => {
  return buildFunctionNameSuccessReturn();
};
```

```rust
pub fn mock_function_name(
    _deps: &FunctionNameDeps,
    _params: FunctionNameParams,
    _payload: FunctionNamePayload,
) -> FunctionNameReturn {
    Ok(build_function_name_success_return(Default::default()))
}
// it is the production function type and nothing else: `let f: FunctionNameFn = mock_function_name;`
```

A test needing different behavior does not configure the mock — it declares its own production-typed function inside the test, composed from builders:

```ts
const failingFn: FunctionName = async () => buildFunctionNameErrorReturn();
```

Forbidden — configuration surfaces in every form:

```ts
mockFunctionName(options?: { result?; handler? })   // options bag
createFunctionNameMock(...): { fn; calls }          // harness bundle
mockFunctionName(result: FunctionNameReturn)        // parameterized factory
```

No call-recording in mocks — no `calls` arrays, counters, captured args, `.mock` properties, or `reset()` methods. The test framework's spy facility wraps any function and records invocations; recording is applied by the test author at the call site, never baked into the mock.

### A return that carries the consumer's type (Rust)

A function whose return carries a type its caller's consumer chooses has no built default of that type, and no bound supplies one: the type is the caller's and nothing the mock owns constructs it. The function mock obtains it the way every implementation of the function does, by calling the consumer held in `deps` exactly once with built values, and wraps the consumer's output in the built success return, which takes the output as its leading parameter (see [Fields with no default](#fields-with-no-default-rust)). The function mock stays the production function type at every consumer, so a test supplies whichever consumer it needs.

The consumer is called with the family's mock concrete, which the function mock builds through the concrete's own builder: the function mock stands in for the factory, and the factory is the function that constructs a concrete. The output is relayed, never inspected or altered, so a test asserts what the subject did to it (see [tests](tests.md#audit)).

```rust
pub fn mock_my_function<C: IMyConsumer>(
    deps: &MyFunctionDeps<C>,
    _params: MyFunctionParams,
    _payload: MyFunctionPayload,
) -> MyFunctionReturn<C::Output> {
    let adapter = build_mock_i_my_adapter(Default::default());
    let output = deps.consumer.consume(
        build_consume_params(Default::default()),
        build_consume_payload(adapter, Default::default()),
    );
    Ok(build_my_function_success_return(output, Default::default()))
}
// `let f: MyFunctionFn<MyConsumer> = mock_my_function;` holds for every consumer
```

Forbidden here: a `Default`, `Arbitrary`, or `Dummy` bound on the consumer's output; a mock fixed to one consumer, which is narrower than the production function type; a returned error arm in place of the success; `panic!`, `unimplemented!`, `todo!`, or a diverging body; a configurable result.

## Classes — decompose, never mock the class

A class breaks all three mechanisms above. Spreading an instance returns a plain object with no prototype, so the builder's override spread destroys the very thing it was meant to produce; the invalidator's spread destroys it the same way; and a class carrying `private` or `protected` members is nominal, so no object literal can inhabit it without a cast, which [types](types.md) forbids.

So **there is no class mock and no constructor mock.** A class decomposes into symbols the rules above already cover. Ask one question: **who constructs it in production?**

### Injected at the composition root → mock the interface, never the class

Adapters, clients, and services are constructed at the application boundary and injected (see [dependency-injection](dependency-injection.md)). The dep's type is the interface the class implements — the class name never appears in a signature, so nothing about the class is ever mocked. That interface is an owned object type: it takes the ordinary builder and invalidator, and each method property defaults to this file's function mock for that method, exactly as a nested object property defaults to its own builder.

Each method's function type is **named in the interface**; an inline function type at a property is an inline type definition (see [types](types.md)).

```ts
export interface LoggerAdapter {
  warn: LoggerAdapterWarn;
  error: LoggerAdapterError;
}
```

```ts
export type LoggerAdapterOverrides = Partial<LoggerAdapter>;

export function buildLoggerAdapter(overrides?: LoggerAdapterOverrides): LoggerAdapter {
  const base: LoggerAdapter = {
    warn: mockLoggerAdapterWarn,
    error: mockLoggerAdapterError,
  };
  return overrides ? { ...base, ...overrides } : base;
}
```

An external class reaches this rule already resolved: DI mandates a repo-owned adapter interface for every external dependency, and external services are never mocked (see *Ownership* above). You mock the adapter interface, never the vendor's class.

The Rust form: a trait a factory selects concretes for takes the [family form](#families--the-mock-is-a-concrete-of-the-family-rust). Any other injected trait takes a struct implementing it, `MockLoggerAdapter` for `LoggerAdapter`, whose every method returns built defaults. No test implements a trait that concretes or mocks implement; a family's consumer trait is implemented only as the family form states.

A consumer trait a function holds in `deps` takes the same form, its `Output` the unit type and its method built from nothing:

```rust
pub struct MockIMyConsumer;

impl IMyConsumer for MockIMyConsumer {
    type Output = ();

    fn consume<K: IMyAdapter>(&self, _params: ConsumeParams, _payload: ConsumePayload<K>) {}
}
```

### Constructed by the code itself → build a real instance

Errors, value objects, and domain entities are constructed by the code under test, not injected. The mock returns a **real instance**, and the override surface moves from the instance to the constructor:

- the constructor takes exactly **one typed params object**, owned by the interface — the same discipline `deps` / `params` / `payload` imposes on functions (see [composition](composition.md));
- that params type is an ordinary owned object type and takes the symbols an owned object type takes;
- `buildClassName` accepts the params overrides, composes the params builder, and returns `new ClassName(...)` — prototype intact, private members real, `instanceof` true, no spread, no cast.

```ts
export interface CompressionKeyConstructorParams {
  bucket: string;
  documentKey: string;
}
```

```ts
export type CompressionKeyConstructorParamsOverrides =
  Partial<CompressionKeyConstructorParams>;

export function buildCompressionKeyConstructorParams(
  overrides?: CompressionKeyConstructorParamsOverrides,
): CompressionKeyConstructorParams {
  const base: CompressionKeyConstructorParams = {
    bucket: "documents",
    documentKey: "doc-1",
  };
  return overrides ? { ...base, ...overrides } : base;
}

export type CompressionKeyConstructorParamsCorruptions = {
  [K in keyof CompressionKeyConstructorParams]?: unknown;
};

export function invalidateCompressionKeyConstructorParams(
  corruptions: CompressionKeyConstructorParamsCorruptions,
): unknown {
  return { ...buildCompressionKeyConstructorParams(), ...corruptions };
}

export function buildCompressionKey(
  overrides?: CompressionKeyConstructorParamsOverrides,
): CompressionKey {
  return new CompressionKey(buildCompressionKeyConstructorParams(overrides));
}
```

**There is no `invalidateCompressionKey`.** Corrupt data cannot exist as an instance — the constructor either accepted the params or rejected them. Corruption belongs where untrusted data actually enters, which is the constructor params, and `invalidateCompressionKeyConstructorParams` is its invalidator.

**There is no `mockCompressionKey`.** If a call site must defer construction, the seam is a named factory function type declared in the interface — already a function, already covered above: `mockCreateCompressionKey` returns `buildCompressionKey()`. `new` then appears only in the adapter or the composition root.

The Rust form: `build_compression_key(overrides)` returns `CompressionKey::try_new(build_compression_key_constructor_params(overrides)).expect("built params are valid")`, a real instance with private fields intact; the constructor-params struct takes the symbols an owned object type takes, without an invalidator where it holds a handed value, and there is no `invalidate_compression_key` and no `mock_compression_key`.

### Naming — per owned class

`buildClassName`, plus the standard symbols on `ClassNameConstructorParams` (`ClassNameConstructorParamsOverrides`, `buildClassNameConstructorParams`, `ClassNameConstructorParamsCorruptions`, `invalidateClassNameConstructorParams`). Do not invent `ClassNameOverrides`, `invalidateClassName`, or `mockClassName`.

### Forbidden — class-specific

spreading a class instance in a builder or invalidator (`{ ...instance, ...overrides }` returns a prototype-less object, not the type it claims) · casting an object literal to a class type to satisfy `private` members · typing a dep by the class instead of the interface it implements · a constructor taking positional arguments instead of one typed params object · a builder that returns a hand-rolled object in place of a real instance.

## Families — the mock is a concrete of the family (Rust)

What a family is, what it owns, and how every caller reaches its concretes are owned by [families](families.md). A family's mock is a concrete of that family, and a test reaches it the way every caller reaches every concrete (see [families](families.md#the-rule)). A test names no concrete but its own subject. Configuration that names a failure mode, and the whole-error assertion of what that failure mode returns, name the failure mode, not the mock concrete.

The mock concrete, `MockI<Trait>` after the trait it implements, lives in the factory module's mock file. Under the `mocks` feature the family's selection and the factory's selection branch carry it beside the real concretes, and the error union of a method carries its error variant where a failure mode of that method returns the mock concrete's own error. The declared set holds the real concretes alone, so a consumer or an integration test that runs over the declared set never reaches it. Its type is crate-visible; the public surface carries the configuration that selects it.

A family whose selection's variants carry configuration that a constant cannot hold declares its set by identifier, and its factory module's mock file holds the family's **declared-selection builders**. The selection's builder takes the identifier of a member of the declared set as its leading parameter and a fieldless overrides struct, and returns the selection that names that concrete with the concrete's own configuration at its default, from the builder in the concrete's settings module, or with no configuration where the concrete has no settings module. A companion builder takes the same leading parameter and returns a family-level value the selected concrete's declaration determines, such as one configuration entry per kind the declaration names at default quantities.

Each declared-selection builder is an exhaustive `match` on the identifier, so a further concrete adds an arm, and they are the one mock location that names each real concrete. Their production counterpart is the family's selection admission (see [families](families.md#selecting-a-concrete-from-configuration)).

A declared-selection builder carries no override into a concrete's configuration: a test varies the family's configuration through the factory params' builder, and a concrete's own configuration only in that concrete's node (see [composition](composition.md#configuration-follows-ownership-rust), [integrationTest](integrationTest.md#configuration-over-the-declared-set-rust)).

It is self-contained. Its declaration, associated types, and error variant are its own; it never takes a concrete as a type parameter, wraps or delegates to a concrete, or borrows a concrete's declaration, associated types, or errors. A failure a contract entry states as the family's, reached by an input or by a failure mode, it returns as the family's flavor, as every concrete does (see [errors-and-returns](errors-and-returns.md#a-familys-errors)); its error variant carries only the errors of failure modes that stand for a concrete's own error.

Where the family owns a `<Family>CollaboratorSet` (see [composition](composition.md#collaborators-follow-ownership-rust-and-typescript)), the mock concrete declares `<Family>CollaboratorSet::None`, so `mock_create_<family>` and every consumer unit test pass `build_no_<family>_collaborators(Default::default())` without constructing an unrelated collaborator family; each bundle struct declared in `factory/interface.rs` gets its standard builder in `factory/mock.rs` (taking handed collaborator borrows as leading parameters per [Fields with no default](#fields-with-no-default-rust)).

It answers the family's contract. The factory module's private integration test runs every contract entry of the family's trait over the declared set and the mock concrete (see [integrationTest](integrationTest.md#integration-private)), so its methods compute from their inputs the outcomes the entries state: a working simplified implementation, never a constant an entry would reject. A consumer test that passes against the mock concrete holds for every concrete in the declared set.

A test reaches each outcome the way a caller reaches it from a real concrete. The mock concrete computes every arm the contract states from its inputs, as the real concretes do, so a test reaches an arm by passing the input that produces it.

An arm no input reaches, an outer-edge failure such as the operating system refusing a draw, is a failure mode: `MockI<Trait>FailureMode`, an enum the factory module's interface declares under the `mocks` feature with `Clone`, `Copy`, `Debug`, `PartialEq`, and `Eq` derived, since the selection's mock member carries it (see [families](families.md#what-a-family-owns)). The selecting configuration names the failure mode, and from the method that mode fails the mock concrete returns the family's flavor where the entry states the failure as the family's, and its own error variant where the failure stands for a concrete's own error. Each failure mode stands for an error arm that a contract entry states a concrete returns. A failure mode is a selecting param; configuration never carries a function, an outcome, or an override for the mock concrete.

A family that hands its concrete to a consumer generic over its traits delivers its types only inside that consumer's method, and Rust has no generic closure, so a test of a subject generic over that family's types receives them the way every caller does: by implementing the family's consumer trait. Where the subject's types come from more than one family, the test implements the subject's case consumer instead, and the subject's case runner composes the families (see [The case runner](#the-case-runner--composing-families-for-a-subject-rust)).

The test's consumer is the block's harness, not a test double. It implements the consumer trait and nothing else, holds only the block's arrangement, and its method makes the block's single call to the subject with the received types. Where the subject's return names no received type, the method returns it whole as its output and the block asserts on it; where it does, the method asserts on it in place and its output is `()`. The block calls the factory with configuration selecting the mock concrete in a unit test, or once per member of the declared set in an integration test. A test never implements a trait a family's concretes implement.

### The mock concrete's types and failures (Rust)

The mock concrete names its own associated types. An associated type the family's own trait declares is a concrete type the mock file owns and builds, so no generic value is left to fill. An associated type bounded by another family's trait is not the mock file's to own, since that family's types reach this crate only through its factory: the mock concrete is generic in it and names the parameter, such as `type Forms = F`, under the production bound. A trait generic in a type parameter is implemented by a mock concrete generic in that parameter. In either generic form, a value that depends on the parameter comes through the parameter's production bound, and a value that depends on none of it takes the independent form (see [Fields with no default](#fields-with-no-default-rust)).

```rust
// associated type — the mock concrete names it
pub struct MockIMyAdapter;

impl IMyAdapter for MockIMyAdapter {
    type Scalar = MockScalar;

    fn my_method(&self, _params: MyMethodParams, _payload: MyMethodPayload) -> MyMethodReturn<MockScalar> {
        Ok(build_my_method_success_return(build_mock_scalar(Default::default()), Default::default()))
    }
}

// trait parameter — the mock concrete is generic; the value comes through the production bound
pub struct MockIMyGenericAdapter<S> {
    scalar: PhantomData<S>,
}

impl<S: IMyScalar> IMyGenericAdapter<S> for MockIMyGenericAdapter<S> {
    fn my_method(&self, _params: MyMethodParams, _payload: MyMethodPayload) -> MyMethodReturn<S> {
        Ok(build_my_method_success_return(Default::default()))
    }
}
```

A failure mode returns the mock concrete's own variant. An input-reached failure returns the family's flavor, decided from the inputs. A conversion that cannot fail on a supported target uses `expect` and carries no variant (see [errors-and-returns](errors-and-returns.md#what-reaches-the-failure-decides-where-it-is-declared)).

```rust
fn my_method(&self, params: MyMethodParams, payload: MyMethodPayload<'_>) -> MyMethodReturn {
    match self.failure_mode {
        MockIMyAdapterFailureMode::LengthUnrepresentable => Err(MyMethodErrorReturn::Mock(
            MockIMyAdapterMyMethodErrorReturn::LengthUnrepresentable { length: payload.bytes.len() },
        )),
        MockIMyAdapterFailureMode::NoFailure => {
            let prefix = u64::try_from(payload.bytes.len()).expect("a usize fits a u64 on every supported target");
            if payload.bytes.len() < params.expected {
                return Err(MyMethodErrorReturn::Truncated { index: payload.bytes.len() });
            }
            Ok(build_my_method_success_return(build_my_bytes(prefix, &payload.bytes), Default::default()))
        }
    }
}
```

### The case runner — composing families for a subject (Rust)

A subject whose deps hold the types of more than one family is reached by nesting one factory's consumer inside another's: the outermost family's consumer calls the next family's factory, whose consumer calls the next, until the innermost level makes the subject's call. That chain is the same for every block of the subject's module, so it is a fixture, and the subject's module provides it once: the **case runner**. A block never writes the chain.

The trigger is read from the node's `deps` element when the node is authored: a subject whose deps hold the types of two or more families carries the case runner in its interface and mock elements. A subject whose types come from one family has none; that family's factory call is its runner.

**Its types are the subject's interface's.** Every type of the case runner is declared in the subject's `interface.rs`, under `#[cfg(any(test, feature = "mocks"))]`, and the mock file declares none of them:

- the case consumer trait, with one associated `Output` and one method `(&self, params: <Method>Params, payload: <Method>Payload<'a, …>) -> Self::Output`, generic in every type the chain receives, in the method form [composition](composition.md#methods-take-params-and-payload-never-positional-arguments-rust) states;
- the method's payload, holding as fields a borrow of every adapter and every produced value the runner hands the case consumer, generic in the method's type parameters with their bounds; and the method's params, holding the selections the method takes, fieldless when it takes none;
- the case deps, holding the case consumer as a handle typed by the case consumer trait through a generic bound;
- the case params, one field per family the chain composes, typed by that family's own factory params, and the params of each source the chain constructs;
- the case payload, holding what a block hands the chain that no level determines, such as a borrow whose referent the block owns;
- the success return, generic over the output and holding it; the error return; the return alias; and the runner's function type, in the four-slot form ([composition](composition.md#the-signature), [composition](composition.md#a-return-that-carries-the-callers-type-rust)).

**Its errors surface unchanged.** The error return carries each factory's error intact, one variant per factory the chain calls, named by that factory's family noun, as [errors-and-returns](errors-and-returns.md#naming-a-variant-that-carries-a-callees-error) states. Each level's output is the runner's return, so an inner factory's error reaches the runner's return through the outer levels unchanged. The runner unpacks no factory result by `expect`, and a block asserts a factory's refusal through the runner like any other outcome.

**Every level is composed from builders.** The mock file holds:

- the builder of each object type above — the case deps' builder taking the case consumer as its leading parameter, the case params' builder defaulting each field to its family's params builder at its defaults, the case payload's builder taking its handed fields as leading parameters (see [Fields with no default](#fields-with-no-default-rust)) — and no invalidator, since none of them has an untrusted form;
- the innermost level builds the case consumer method's params and payload through their builders, the payload from every adapter and produced value the levels received, and calls the case consumer with them;
- one private level per family the chain composes, `CaseAtMyFamily`, a struct implementing that family's consumer trait, holding borrows of what the outer levels received and the selections of the inner levels; its method builds its family's factory deps, params, and payload through that family's builders, the params from the case params' selection and the deps from what the outer levels received, makes only that factory call, and returns its result as its output;
- the runner, typed by the runner's function type, which makes the outermost factory call.

Nothing at any level is assembled by hand, so every input at every level is reached through a builder and its overrides.

**A value a level determines is produced at that level.** A value whose correct value is fixed by what a level receives — a received type's declaration, a received adapter's scope — is produced in that level, through the received type's production bound or the received adapter's operations, and handed to the inner levels and to the case consumer. It is never a field of the case params or payload, and never computed in a test ([composition](composition.md#nested-calls-build-their-inputs-from-what-they-receive-rust)). A block whose entry hands the subject a value other than the produced one builds that value inside its case consumer through the value's own builder and hands it in place of the produced one. A value a factory reads for itself is varied only in that factory's family's node.

**It hands every block what it uses.** The case consumer receives the union, over every test element of the module, of the adapters and produced values a block uses: the subject's deps, and every adapter a block uses to build its expected values. The author derives the union from the interaction spec's branches and integration entries, so no block needs an adapter the runner does not hand.

**The block's side.** A block declares one consumer implementing the case consumer trait. It holds only the block's arrangement, and its method makes the block's single call to the subject; where the subject's return names no received type the method returns it whole as its output and the block asserts on it, and where it does the method asserts in place and its output is `()`. The block calls the runner over the case deps' builder with its consumer, the case params' builder, and the case payload's builder. A selection — a failure mode, a scope — varies only through the case params' overrides.

A block run over a declared set builds the case params for each member from the declared-selection builders and calls the runner once per member. Where members of a family's declared set declare different `<Family>CollaboratorSet`s (see [composition](composition.md#collaborators-follow-ownership-rust-and-typescript)), the factory module provides one case runner per non-empty `<Family>CollaboratorSet` composing only that bundle's families, and the block routes each member by reading `declaration.collaborators` through `lookup_<family>_declaration`, never by matching concrete names.

## Families — the TypeScript form

TypeScript has no compile-time feature that keeps a mock member out of a production type, and the family's interface type erases the concrete, so a TypeScript caller receives a concrete as the family's interface itself: the composition root calls the factory with configuration and injects the adapter it returns, typed by the family's interface (see [families](families.md#reading-a-declaration-before-construction)). A family's mock is therefore its interface, mocked as an injected interface (see [Injected at the composition root](#injected-at-the-composition-root--mock-the-interface-never-the-class)): the factory module's mock file holds the interface's builder, each method defaulting to that file's function mock for the method. The selection carries no mock member, and the declared set holds the real concretes alone.

- **It answers the family's contract.** A family method's function mock computes from its inputs the outcomes the factory's contract entries state, a working simplified implementation, and returns the family's flavor where an entry states the failure as the family's; it never returns a constant an entry would reject. A consumer test that passes against it holds for every member of the declared set.
- **An arm no input reaches.** An outer-edge failure is reached by the test overriding that method, through the interface builder's overrides, with its own production-typed function composed from builders (see [Function mocks](#function-mocks--the-production-function-nothing-else)), returning the error the contract entry states.
- **A subject that calls the factory.** The composition root receives the factory's function mock, which returns the built success return around the interface's builder at its defaults.
- **The declared set.** The factory module's mock file holds the family's declared-selection builder, named for the selection it returns and taking a member's identifier: an exhaustive `switch` returning the selection that names that member with its settings at their default, from the builder in the member's settings module, or with no settings where the member has none. It carries no override into a member's settings. A block run over the declared set takes each member's selection from it (see [integrationTest](integrationTest.md#configuration-over-the-declared-set-typescript)).
- **A test names no concrete but its own subject.** It receives a family's adapter only from the interface's builder or from the factory over the declared set.

```ts
// myFamily/factory/factory.mock.ts
export type IMyAdapterOverrides = Partial<IMyAdapter>;

export function buildIMyAdapter(overrides?: IMyAdapterOverrides): IMyAdapter {
  const base: IMyAdapter = {
    myMethod: mockIMyAdapterMyMethod,   // computes the contract's outcomes from its inputs
  };
  return overrides ? { ...base, ...overrides } : base;
}

export const mockCreateMyAdapter: CreateMyAdapterFn = (deps, params, payload) => {
  return buildCreateMyAdapterSuccessReturn({ adapter: buildIMyAdapter() });
};

export function buildMyFamilySelection(identifier: MyFamilyIdentifier): MyFamilySelection {
  switch (identifier) {
    case "myConcrete":
      return { identifier: "myConcrete", settings: buildMyConcreteSettings() };
    case "otherConcrete":
      return { identifier: "otherConcrete" };
  }
}
```

## The Solidity form

A Solidity suite's mock element is `[Contract]Mock.sol` in the suite's `test/` (see [workplan-structure](workplan-structure.md#element-files-by-language)). It holds file-level free functions and contracts that carry the production names [Naming](#naming--the-symbols-per-owned-object-type) states. A consumer imports each by name, `import {buildMyObject, MockIMyContract} from "./MyContractMock.sol";`. No library or contract wraps the free functions, so the file holds no name beyond the production names. A Solidity library has no mock element.

### Builders (Solidity)

A builder is a free `pure` function that returns the owned struct in `memory`. Every member is at a documented default, and each nested struct comes from its own builder. Solidity has no optional member, so a builder takes no overrides and the form declares no `ObjectNameOverrides`. A block overrides a member by assigning it on the value the builder just returned, before that value is used. It writes one assignment per member its objective depends on. A built value is never copied into a second fixture or passed back through a builder.

```solidity
function buildMyObject() pure returns (IMyContract.MyObject memory) {
    return IMyContract.MyObject({foo: bytes32(uint256(1)), bar: buildBar()});
}

// in a block
IMyContract.MyObject memory object = buildMyObject();
object.foo = bytes32(uint256(7));
```

### No untrusted form (Solidity)

The ABI decoder narrows external calldata, and every `abi.decode`, to the declared types before any statement of the contract runs, and it refuses what it can't narrow. So a Solidity struct has no untrusted form, and the form declares no `ObjectNameCorruptions` and no invalidator. What a contract's revert paths refuse is the content of a typed value. A block reaches a refusal by assigning the member a value its type admits and its invariant refuses, as an override above, stated as an independent literal.

### Interface mocks (Solidity)

A contract another contract reaches through its interface is injected, so the interface is mocked and the contract never is (see [Injected at the composition root](#injected-at-the-composition-root--mock-the-interface-never-the-class)). The interface mock is `MockI<Interface>`, named after the interface it implements, as `MockIMyContract is IMyContract`. Its functions are the mocks of the interface's owned functions, so the form declares no separate `mockFunctionName`.

- A `view` or `pure` function returns built defaults from this file's builders.
- A state-changing function returns its built default, or nothing, without effect.
- It has no constructor parameter, no setter, no state, and no revert.

A block that needs another response substitutes it at the call site with `vm.mockCall` or `vm.mockCallRevert` on the mock's address, the return data encoded from builders and literals. A block that needs to observe a call uses `vm.expectCall`. Neither is ever written into the mock.

```solidity
contract MockIMyContract is IMyContract {
    function myObject(bytes32) external pure returns (MyObject memory) {
        return buildMyObject();
    }

    function register(bytes32, bytes calldata) external {}
}
```

### What takes no mock (Solidity)

These are used directly by their production values:

- custom errors
- events
- enums
- constants
- the selectors of functions, events, and errors

A contract a block deploys as its subject is the real instance from `new`, and is never mocked.

## Litmus

Every export in the mock file is typed by a name from the interface file — builders return production object types, invalidators return `unknown`, function mocks are production function types. Any export whose type had to be invented is not a mock of this interface; it is new machinery, and new machinery is forbidden.

## Precedence

This topic outranks the workplan. If a node step instructs a null/undefined-accepting builder, a `Default` bound on a type parameter, a configurable mock factory, a call-recording mock, a `createXMock` bundle, test blocks that nest family consumers in place of the subject's case runner, or a case runner whose types are declared in the mock file, the step is defective — build the compliant symbols and report the discrepancy in your final report. Do not implement the defective step; do not silently ignore it.

## Residual limitation — exactOptionalPropertyTypes

`Partial<T>` overrides admit explicit `undefined`: `buildMyObject({ foo: undefined })` type-checks and clobbers a required field. Full enforcement requires `exactOptionalPropertyTypes`, deferred repo-wide. Interim convention: callers omit properties rather than pass `undefined`. Enabling EOPT makes the violation a compile error. The Rust form has no such residual: an omitted override is `None`.

## Forbidden (summary)

- modify or widen production types
- invent shapes or type names
- `as`
- `satisfies`
- overloads
- type aliases that weaken checking
- generic merge helpers
- specialized mock variants instead of overrides
- wrap one mock with another
- duplicate builders
- mock imported symbols / databases / repositories / external services
- generic or shared invalidators
- spread a class instance
- cast an object literal to a class type
- type a dep by a class instead of the interface it implements
- a positional-argument constructor
- a class instance invalidator or a constructor mock
- a mock parameterized by, wrapping, or borrowing from a concrete
- a test naming a concrete other than its subject
- a test-local implementation of a trait a family's concretes implement
- a test's consumer that does anything beyond the subject's single call
- a function, outcome, or override carried in configuration for a mock concrete
- a `Default`, `Arbitrary`, or `Dummy` bound to manufacture a value
- `#[derive(Default)]` over a struct generic in a type parameter
- a function mock fixed to one consumer
- a function mock that panics or diverges
- a mock concrete's own variant for an arm an input reaches
- a dead error branch in the mock's no-failure path
- a type chosen for a type parameter only to reach a value that depends on none of it
- a type parameter on an item whose output does not carry it
- a value that depends on no type parameter repeated as literals in a second item
- an overrides struct whose fields are test instructions rather than the production type's fields
- a declared-selection builder that overrides a concrete's configuration
- a block run over a declared set that varies a concrete's own configuration
- a test block that nests family consumers where the subject composes more than one family
- a case runner's type declared in the mock file
- a case runner level assembled by hand rather than from its family's builders
- a case runner that unpacks a factory result by `expect` or alters a factory's error
- a case runner that hands fewer adapters or produced values than some block of the module uses
- a value a level determines carried in the case params or payload, or computed in a test.

## Architecture

```
production interface
        │
        ▼
 typed builder ──► valid object
        │
        ▼
 invalidate(...) ──► malformed runtime object (unknown)
        │
        ▼
 runtime type guard
```


