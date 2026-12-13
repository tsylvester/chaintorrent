# Function mocks — the production function, nothing else

Part of [Mocks](../mocks.md).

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
