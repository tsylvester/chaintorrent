# Ownership, thread safety, and secret safety

Part of [Errors and Returns](../errors-and-returns.md).

- **Unique ownership and thread safety.** Every error type — member errors, family errors, and the orchestrator error — owns its data, is never reference-shared (`Arc` and `Rc` are prohibited), and can always cross threads (`Send + Sync + 'static` in Rust). Where a concrete or adapter encounters a vendor error handle that cannot cross threads, it confines that handle locally and captures its owned, thread-safe facts in the member error.
- **Secret safety.** Raw secret bytes never enter an error. Where pre-effect recovery returns an unconsumed secret-bearing input inside an error, it stays inside its secret wrapper, which renders only its form descriptor in `Debug`/`Display` (Rust) and `toString`/`toJSON`/inspect (TypeScript) so the error can reach instrumentation safely (see [types](../../families/secret-and-single-use-products.md)).
