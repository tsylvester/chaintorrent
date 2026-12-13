# Repo-owned traits are cohesive

Part of [Families](../families.md).

- **Repo-owned traits are cohesive.** A repo-owned trait — a port or an algebraic-capability trait — declares one capability that every implementer provides whole. An operation only some implementers can provide, or that serves a concern the trait's other operations do not, is its own trait; no implementer leaves an operation unimplemented or refusing by construction.
