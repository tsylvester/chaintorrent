# Classes — decompose, never mock the class

Part of [Mocks](../mocks.md).

Spreading a TypeScript class instance strips its prototype and private fields, and casting a plain object to a class is prohibited by [types](../../code/types.md). Decompose every class by who constructs it:

## Injected collaborator → mock the port interface or use the family's port substitute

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

## Constructed by the code itself → build a real instance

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
