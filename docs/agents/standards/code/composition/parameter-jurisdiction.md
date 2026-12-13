# Parameter jurisdiction — what is trusted vs. proven

Part of [Composition](../composition.md).

The three parameters differ by where their values come from, which decides how they are typed:

- **`deps`** — constructed in trusted TypeScript by the composition root, never serialized. Typed strong, never `unknown`, never guarded at entry. Typing deps `unknown` would blind the compiler where it is competent and break DI. See [dependency-injection](../dependency-injection.md).
- **`params`** — assembled by the caller in-TS from already-narrowed values. Typed strong. A field that provably originates from outside the type system is payload-natured and belongs in `payload`.
- **`payload`** — the data the function operates on. When it arrives from a runtime boundary (configuration document, wire JSON, inbound message) and the function validates it, the parameter is typed `unknown` and guarded on the first line. See [guards](../guards/guard-on-entry.md).

The rule the agent cannot fumble: **does this value arrive as data from outside the type system?** Yes → `unknown` + guard. No → strong type, trust it.

## The validating form — what changes, what does not

`payload: unknown` is the entry annotation only, and only for the one function that validates untrusted input. Four things follow; none is optional.

- **The payload type is not retired — it is the guard's target.** `MyFunctionPayload` is still defined in the interface, guarded by `isMyFunctionPayload`, built by the mock, and exercised by the guard test. The first line narrows `unknown` back to `MyFunctionPayload` and the whole body runs on the strong type. `unknown` never means "no payload type" — it means the type is proven at entry instead of assumed.
- **Guard once, at the boundary; downstream trusts.** Only the validating function takes `unknown`. Every function it calls receives the already-narrowed `MyFunctionPayload` in the trusted form. The same payload is `unknown` in the boundary signature and `MyFunctionPayload` everywhere downstream — do not spread `unknown` inward, and do not re-guard what the boundary already proved.
- **A failed guard returns the error arm — it never throws.** `if (!isMyFunctionPayload(payload)) return <MyFunctionErrorReturn>`. This is why the return is always the union (a validating function structurally always has a failure arm) and why the boundary is pulled inside the function: the error becomes a handled return value, not an exception leaked to a caller who cannot catch it. See [errors-and-returns](../errors-and-returns.md).
- **The payload contract is proven by the unit and guard tests, not the interface test.** `Parameters<MyFunctionFn>[payload]` is `unknown`, so an interface-test assignment to it proves nothing — everything is assignable to `unknown`. "Rejects an invalid payload with an error return" is a unit test over an `invalidate`d payload, backed by the guard test. See [tests](../../testing/tests.md).

Deps and params never take this form. A params field that originates outside the type system is payload-natured and moves to payload; params itself is never `unknown`.
