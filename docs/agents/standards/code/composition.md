# Composition

Every exported function has a defined signature built from typed input objects and a two-arm outcome, and only data objects cross call boundaries. This topic owns the **shape** of standalone, family-call, port, acceptance, and class signatures across Rust and TypeScript.

Cited by: planning view (folder module-documentation contracts) and implementation view (interface and implementation steps). Governed by all Process topics.

## Members

- [Only objects cross](composition/only-objects-cross.md)
- [The standalone function signature](composition/standalone-signature.md)
- [Family call, port, and acceptance signatures (Rust and TypeScript)](composition/family-port-acceptance-signatures.md)
- [Methods take params and payload, never positional arguments (Rust)](composition/method-params-payload.md)
- [Type parameters follow dependency (Rust)](composition/type-parameters.md)
- [Nested calls build their inputs from what they receive](composition/nested-calls.md)
- [Classes — two admitted roles, and how the signature maps](composition/classes.md)
- [Everything constructed or emitted is fully typed and composable](composition/typed-construction.md)
- [Parameter jurisdiction — what is trusted vs. proven](composition/parameter-jurisdiction.md)

## Precedence

This topic outranks the statement of work. Any contract or step that returns a concrete, adapter, or callback to a caller, wraps a family/port/acceptance/orchestrator return in a per-function wrapper, makes a family port trait non-`dyn`-compatible, puts deps inside params, puts a handle in `deps` that no branch calls or hands on, blobs params and payload, returns only the success arm on a fallible operation, types an untrusted TypeScript payload strong instead of `unknown` + guard, or throws on an invalid payload instead of returning the error arm is defective — comply with this topic and report the discrepancy.
