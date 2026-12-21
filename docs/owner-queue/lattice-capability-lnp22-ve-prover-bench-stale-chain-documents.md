# Stale chain documents and held revision-loop findings from `lattice-capability/lnp22_ve_prover` `bench.rs` and dependency-map planning correction

- **Kind:** stale chain document recorded in the build view; held finding against a chain document
- **Source:** `pcorr-lnp22-ve-prover-depmap` (`cd54eea6`, `planning-correction` routed from `val-impl-lnp22-ve-prover` `96285054` in `.agent/worktrees/pcorr-lnp22-ve-prover-depmap`):

  > Done (`val-impl-lnp22-ve-prover`, `96285054`).
  >
  > - **Documents edited:**
  >   - `docs/planning/dependency-map/foundation-and-core-primitives.md` (line 42) — chain document: yes (subgroup file of the regenerated `dependency_map` chain document).
  >   - `docs/planning/dependency-map.md` (line 108) — chain document: yes (macro hub of the regenerated `dependency_map` chain document).
  > - **Instances of the same defect in earlier revisable planning documents (all in the revision loop; repeats the missing `bench.rs` declaration on `lattice-capability/lnp22_ve_prover` from `validate` finding `val-impl-lnp22-ve-prover`, `96285054`):**
  >   - `docs/planning/system-architecture.md` (line 164, Ring 1 `lattice-capability` table row): lists `lnp22_ve_prover` without `(`bench.rs`)`.
  >   - `docs/planning/tech-stack.md` (line 157, Post-quantum `lattice-capability` table row): lists `lnp22_ve_prover` outside the `ntt_ring`, `discrete_gaussian`, `mp12_trapdoor`, `mlwe_envelope_pop` set declaring `bench.rs`.
  >   - `docs/planning/technical-requirements.md` (lines 65, 95, and 286): omits `` `bench.rs` `` on `lnp22_ve_prover` in the Ring 1 subsystem register row (line 65), omits `lnp22_ve_prover` from `lattice-capability/{ntt_ring,discrete_gaussian,mp12_trapdoor,mlwe_envelope_pop}` under `#### Microbenchmarks and downstream calibration ownership` (line 95), and omits `(+ bench.rs)` on `lnp22_ve_prover/` in the Ring 1 package layout (line 286).
  >   - `docs/planning/master-plan.md` (line 292, `# Component Mapping` `lattice-capability` row): lists `lnp22_ve_prover` without `` `bench.rs` ``.
  >   - `docs/planning/milestones.md` (line 146, `## Lattice algebraic capabilities` `Scope` bullet): lists `foundation-and-core-primitives` / `lattice-capability/lnp22_ve_prover` without `(`bench.rs`)`.

- **Blocks:** none in the build view (records upstream `dependency_map` edit and held earlier revision-loop instances for `orchestrate-planning`).
- **Status:** `open`
- **Resolution:** pending next `orchestrate-planning` walk.
