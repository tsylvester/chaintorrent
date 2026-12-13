# Canary and halt triggers

Part of [Families](../families.md).

- **Isolation canary.** Any concrete or adapter package imported by production code outside a composition root (or concrete test target wiring its declared inner concrete), any algebraic value crossing a family boundary outside a product encoding, any concrete variant added to a family error type, or any non-`dyn`-compatible item on a family port interface invalidates the folder (see [traceability](../../process/turn/traceability.md)).
- **Halt triggers.** Report a discovery and halt (see [discovery-halt](../../process/turn/discovery-halt.md)) whenever: a required form property cannot be computed from plan parameters and declarations alone; a stage needs a concrete's private type or vocabulary across a family boundary; an irreversible stage lacks a store port, cipher port (where secrets exist), finality declaration, or required compensation/finalizer wiring; or a declaration/package/folder cycle appears.
