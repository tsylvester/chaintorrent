# Repo-owned traits are cohesive

Part of [Families](../families.md).

- **Repo-owned traits are cohesive.** A repo-owned trait — a port or an algebraic-capability trait — declares one capability that every implementer provides whole. An operation only some implementers can provide, or that serves a concern the trait's other operations do not, is its own trait; no implementer leaves an operation unimplemented or refusing by construction.
- **Consumers decide what one capability is.** Where a trait's operations divide into sets, and no consumer calls operations from more than one set, each set is its own trait. One outside service, vendor, or connection behind the operations is no reason to join them. The division is read from the consumers the planning documents name, for every story, before the port is planned, because dividing a built port changes every member and consumer of it.
