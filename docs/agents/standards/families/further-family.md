# A further family is one package and its wiring

Part of [Families](../families.md).

- **Shared equipment: generic frameworks vs. application catalogs.** Equipment shared across stories splits strictly into two distinct roles that must never be merged into one package across layers:
  - **Generic orchestration frameworks** — reusable plan-execution equipment parameterized at compile time over a `FamilyCatalog` trait and its own need-edge ports. Generic frameworks hold **only need edges**, carry **zero wiring edges** to domain or product families, obey [conceptual directionality](../structure/boundaries/directionality.md), and are **never edited** when a further family or dependent is added.
  - **Application catalog and composition root** — owned per deployable target, daemon, extension, service, or product repository. Each application defines its own closed, non-`#[non_exhaustive]` family, stage, and settings enums (optionally composed from reusable sub-catalogs via static coproduct combinators such as `CombinedCatalog<A, B>`), implements `FamilyCatalog`, and holds all wiring edges for the families and members that application selects.
- **Need edges and wiring edges.** A **wiring edge** is a dependency of an application catalog or composition root on a family, concrete, or adapter that exists only so that a plan or configuration in that application can select it. Every other dependency is a **need edge**: the package cannot do its own work without it, whichever plan runs. A generic plan engine needs its clock, idempotency store, at-rest cipher, and neutral escalation port, and carries zero family wiring edges; each application catalog wires its own stages. A concrete's or adapter's dependency on its own family, and on each port it calls, is a need edge.
- **A further family is one package and its wiring.** Adding a family adds its own family package and, **solely in each consuming application's catalog and composition root (never in a generic plan engine, base host framework, or lower-layer core package)**, only:
  - its dependency in that application's catalog or composition root;
  - its variant and the mapping of its member names to its typed identifiers in that catalog's plan intake;
  - its declaration variant where declarations are collected before the fold;
  - its acceptance arm in that catalog's fold dispatch;
  - its execution arm where the plan runs, and its reconciliation arm where it is irreversible;
  - its members' arms and settings admissions, as [further member](further-member.md) states.

  No generic framework, lower-layer package, or other family's arm, path, or outcome changes. A design in which a further family edits a generic orchestrator or lower-layer host/core package, or changes another family, is defective.
- **Only what is wired is accepted.** Within each application catalog, every match stays exhaustive without wildcard (`_ =>`) arms over that catalog's wired closed set ([closed-set matches](../code/types/closed-set-matches.md)), and plan intake or settings admission refuses the name of any unwired or unknown family or member as a `ConfigurationRefusal` ([configuration intake](configuration-intake.md)).
- **Obligations are stated by family.** A requirement or branch of generic framework equipment holds for every conforming `FamilyCatalog` and names no domain family or member. In an application catalog or composition root, each obligation either holds for whatever is wired or belongs to one family or member under an identifier of its own; none lists the wired families or members. An addition then adds identifiers and versions none, and a removal retires identifiers and versions none.
- **A port is not widened this way.** Its operations are one capability that every member provides whole, so a story never adds the operations it is the first to use. A port that seems to need that holds more than one capability ([cohesive traits](cohesive-traits.md)).
