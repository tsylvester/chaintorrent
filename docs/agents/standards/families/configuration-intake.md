# Configuration intake

Part of [Families](../families.md).

The plan and every member's operational settings arrive as a configuration document:

- **Plan intake.** The application's plan intake admits the document (narrowing untrusted `serde_json::Value` in Rust or `unknown` via guards in TypeScript; see [guards](../code/guards.md)), maps each member name to its family's identifier by that identifier's spelling (see [types](../code/types/identifiers.md)), and refuses any name matching no identifier.
- **Cycle check.** Before the fold, the composition root walks the declaration graph from the plan's selected members through each member's declared inner selections, refusing any cycle in that graph as a **composition refusal**.
- **Member settings admission.** Each concrete or adapter package exports a settings admission (and in TypeScript, the settings-document guard narrowing `unknown` before settings admission) that applies its declared bounds and defaults and refuses values outside them (or refuses extra settings when the member declares none).
- **Distinct refusal class.** The composition root runs plan intake and settings admission for every member in the declaration graph before the fold; their refusals are **configuration refusals**, distinct from **composition refusals**, **service-declaration refusals**, and runtime **value refusals** (see [errors-and-returns](../code/errors-and-returns/orchestrator-error-and-recovery.md)).
- **Versioned document.** The configuration document carries its schema version; plan intake admits each version it declares and refuses any other as a configuration refusal.
