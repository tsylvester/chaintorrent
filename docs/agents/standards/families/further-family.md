# A further family is one package and its wiring

Part of [Families](../families.md).

- **Shared equipment.** Shared equipment is a package that several stories use in different parts because it wires what a plan selects: an orchestrator, a plan intake, a settings catalogue, or a composition root. It holds what the stories planned on it use. Each story adds the families, members, and settings it is the first to use.
- **Need edges and wiring edges.** A **wiring edge** is a dependency of shared equipment on a family, concrete, or adapter that is there only so that a plan can select it. Every other dependency is a **need edge**: the package cannot do its own work without it, whichever plan runs. An orchestrator needs its idempotency store and wires its stages. A concrete's or adapter's dependency on its own family, and on each port it calls, is a need edge.
- **A further family is one package and its wiring.** Adding a family adds its own package and, in the shared equipment, only:
  - its dependency;
  - the mapping of its member names to its identifiers in plan intake;
  - its declarations, where they are collected before the fold;
  - its acceptance call in the fold;
  - its arm where the plan runs, and its reconciliation arm where it is irreversible;
  - its members' arms and settings, as [further member](further-member.md) states.

  No other family's arm, path, or outcome changes. A design in which a further family changes anything else is defective.
- **Only what is wired is accepted.** Each match stays exhaustive over the wired families ([closed-set matches](../code/types/closed-set-matches.md)), and plan intake refuses the name of a family or member that is not wired as it refuses any unknown name ([configuration intake](configuration-intake.md)).
- **Obligations are stated by family.** A requirement or branch of shared equipment either holds for whatever is wired and names no family or member, or belongs to one family or member and has an identifier of its own. None lists the wired families or members. An addition then adds identifiers and versions none, and a removal retires identifiers and versions none.
- **A port is not widened this way.** Its operations are one capability that every member provides whole, so a story never adds the operations it is the first to use. A port that seems to need that holds more than one capability ([cohesive traits](cohesive-traits.md)).
