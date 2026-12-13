# Errors are typed

Part of [Errors and Returns](../errors-and-returns.md).

- Errors are explicitly typed. You know which errors a function can produce — do not guess the error kind with a ternary.
- Each error is a single, specific failure explaining what went wrong and where.
- Family calls, port methods, family acceptance functions, and the orchestrator return either their output object or their typed error directly (`Result<MyOutput, MyFamilyError>` in Rust; `MyOutput | MyFamilyError` in TypeScript), with **no per-function return wrapper**.
