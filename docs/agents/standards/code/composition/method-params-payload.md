# Methods take params and payload, never positional arguments (Rust)

Part of [Composition](../composition.md).

Every method of a repo-owned trait — a family port trait or an algebraic-capability trait — takes `&self`, one `params` struct, and one `payload` struct, and returns its named return type. No method takes a collaborator, a borrow, or a data value as an extra positional argument. Control and plan parameters live on `params`; borrows and data values live on `payload`. A method with no control parameters still takes a fieldless `<Method>Params`, and a method with no data values takes a fieldless `<Method>Payload`. Method arity is therefore fixed at three, and `clippy::too_many_arguments` cannot fire on it.

Mechanical resolution, applied when `clippy::too_many_arguments` fires outside `mock.rs`, and applied when authoring a trait method so it never fires:

- List every argument other than `&self` and classify each into `params` (selections and fixed parameters) or `payload` (borrows, execution context, and input data).
- Declare `<Method>Params` and `<Method>Payload` in the owning `interface.rs`.
- Re-declare the method as `(&self, params: <Method>Params, payload: <Method>Payload) -> <Return>`.
- In the owning `mock.rs`, add `build_<method>_params` and `build_<method>_payload` (taking handed fields as leading parameters; see [mocks](../../testing/mocks/builders.md)).
- Update implementers and callers to pass the typed structs (via builders in tests and struct literals in production code).
- Never add `#[allow(clippy::too_many_arguments)]` outside `mock.rs`, never group arguments into an unnamed tuple, and never drop a required field.
