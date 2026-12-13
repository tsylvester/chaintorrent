# Signatures name every type (Rust)

Part of [Types](../types.md).

Every signature — an exported function, a trait method, a private function in `mod.rs` — names each of its parameter and return types. A tuple, a `Result` written over composed generics, and a nested generic written in the signature are inline types. A grouped value is a named struct with named fields. Family calls, port trait methods, family acceptance functions, and the orchestrator return either their output object or their typed error directly (`Result<MyOutput, MyFamilyError>`, or a named `type` alias over that `Result` in `interface.rs`), with **no per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper** around the output or error. Standalone non-family functions that originate discrete success or error flavors declare named `<Fn>SuccessReturn` and `<Fn>ErrorReturn` types and `<Fn>Return` in the owning `interface.rs`.

Mechanical resolution, applied when `clippy::type_complexity` fires, and applied when authoring a signature so it never fires:

- Identify the composed type in the signature: the tuple, the `Result<…>`, or the nested generic.
- For a tuple, declare a named struct in the owning `interface.rs` whose fields are the tuple's members, each named by its role, carrying the type parameters and bounds the members depend on.
- For a `Result<…>` on a family call, port method, acceptance function, or orchestrator entry, declare the named alias `Result<<Output>, <Error>>` directly in the owning `interface.rs` without adding a per-function return wrapper struct; for any other fallible function, declare `<Fn>SuccessReturn`, `<Fn>ErrorReturn` (unless the error arm is already a named type), and `<Fn>Return<…> = Result<<Fn>SuccessReturn<…>, <Fn>ErrorReturn>` in the owning `interface.rs`.
- For any other nested generic, declare a named struct or alias for it in the owning `interface.rs`, generic in exactly the parameters it depends on.
- Change the signature to the named type, and change every construction site to build the named struct and every use site to read its named fields in place of tuple positions.
- Never add `#[allow(clippy::type_complexity)]`, and never declare a local `type` alias in `mod.rs` or a test module; the named type lives only in the owning `interface.rs`.
