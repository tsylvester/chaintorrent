# Stale chain documents and held `technical-feasibility.md` finding from `lattice-capability/mlwe_envelope_pop` `bench.rs` planning correction

- **Kind:** stale chain document recorded in the build view; held finding against a chain document (`docs/planning/technical-feasibility.md`)
- **Source:** `pcorr-mlwe-envelope-pop-bench` (`80fa46e0`, `planning-correction`) and `vdoc-r2-mlwe-envelope-pop-bench` (`06d54102`, `validate-document`) in `.agent/worktrees/pcorr-mlwe-envelope-pop-bench`:

  > - **Chain documents edited:** `docs/planning/system-architecture.md`, `docs/planning/tech-stack.md`, `docs/planning/technical-requirements.md`, `docs/planning/master-plan.md`, `docs/planning/milestones.md`, and `docs/planning/dependency-map.md` (with `docs/planning/dependency-map/foundation-and-core-primitives.md`).
  > - **Conflict in an earlier chain document in the revision loop (`docs/planning/technical-feasibility.md`, read by `docs/planning/system-architecture.md`):** `docs/planning/technical-feasibility.md` lines 7, 194, and 259 still state `ten` peer subgroup files for `docs/planning/dependency-map/README.md`, conflicting with `docs/planning/dependency-map.md` and `docs/planning/dependency-map/README.md` (`21` declared peer subgroup files).
  >   - **Handoff (`docs/planning/technical-feasibility.md`):**
  >     1. Line 7 (`# Summary`): replace `"(with [dependency-map/README.md](dependency-map/README.md) and its ten declared role-named peer subgroup files, keeping"` with `"(with the peer subgroup files declared in [dependency-map/README.md](dependency-map/README.md), keeping"`.
  >     2. Line 194 (`# Sequencing`): replace `"Across the ten acyclic role-named peer subgroup files declared under `## Declared Subgroup Files` in [dependency-map/README.md](dependency-map/README.md)"` with `"Across the acyclic role-named peer subgroup files declared under `## Declared Subgroup Files` in [dependency-map/README.md](dependency-map/README.md)"`.
  >     3. Line 259 (`# Additional Content`): replace `"(with [dependency-map/README.md](dependency-map/README.md) and its ten declared role-named peer subgroup files) state"` with `"(with the peer subgroup files declared in [dependency-map/README.md](dependency-map/README.md)) state"`.

- **Blocks:** none in the build view (records upstream chain-document edits and held `docs/planning/technical-feasibility.md` loop-pass amendment for `orchestrate-planning`).
- **Status:** `open`
- **Resolution:** pending next `orchestrate-planning` walk.
