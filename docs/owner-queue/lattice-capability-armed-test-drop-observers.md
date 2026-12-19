# Proposed correction: gate `#[cfg(test)]` `Drop` observers behind thread-local `ARMED: std::cell::Cell<bool>` across `lattice-capability/{ntt_ring,discrete_gaussian,abdlop_commitment,mp12_trapdoor,mlwe_envelope_pop,lnp22_ve_prover}`

- **Kind:** proposed correction
- **Source:** `tf-r2-lattice-lnp22-ve-prover` (`test-failure` on `packages/lattice-capability/src/lnp22_ve_prover` in `.agent/worktrees/impl-lattice-lnp22_ve_prover`, incorporating the owner-supplied root-cause diagnosis) and `corr-propose-lattice-drop-observers` (`correction` on the discovery report):

  > ### Discovery (`tf-r2-lattice-lnp22-ve-prover` / owner-supplied diagnosis)
  >
  > - **Root cause:** In `cfg(test)` builds of `lattice-capability`, always-on `Drop` observers across built folders `ntt_ring`, `abdlop_commitment`, `discrete_gaussian`, `mp12_trapdoor`, and `mlwe_envelope_pop` (plus uncommitted `lnp22_ve_prover`) copy every dropped polynomial, residue slice, sampler buffer, and label into thread-local `Vec`s (`SCRUBBED_U64_SNAPSHOTS`, `SCRUBBED_I64_SNAPSHOTS`, `SCRUBBED_SLOT_SNAPSHOTS`, etc.) that are never cleared unless an explicit zeroization test calls `clear_*` or `take_*`. A single `lnp22_ve_prover` test thread (`conformance_runner_detects_zero_sample_count_and_counterfactual_law_violations`, even under `--test-threads=1`) executes hundreds of thousands of CRT polynomial operations and grows its thread-local `Drop`-observer vectors to ~15 GB before failing/termination.
  > - **Fix pattern:** Gate every listed folder's `#[cfg(test)]` `Drop` observers behind a thread-local `ARMED: std::cell::Cell<bool>` initialized to `false`: `clear_*` sets `ARMED` to `true` and clears the store; each `take_*` sets `ARMED` back to `false` and drains/returns the store; every `observe_*` returns immediately when `ARMED` is `false` so nothing is retained outside armed zeroization assertion windows.
  >
  > ### Proposed Planning Update (`corr-propose-lattice-drop-observers`)
  >
  > - **Planning-document edits (`docs/planning`), research-area changes (`docs/research`), `Cargo.toml`, and `src/lib.rs`:** None required.
  > - **Coupled revision set:** **No (independent revisions, zero `Coupled:` lines).** All `Drop` observer state (`ARMED: std::cell::Cell<bool>`, `observe_*`, `clear_*`, `take_*`) is strictly private `#[cfg(test)]` instrumentation inside each folder; zero `pub`, `pub(crate)`, or `test-support` types or signatures change across folders. Once the correction's documentation commit lands, the walk dispatches independent `revise` runs per built folder (`ntt_ring` -> `discrete_gaussian` -> `{mp12_trapdoor, abdlop_commitment}` -> `mlwe_envelope_pop`).
  > - **Per-folder module-documentation updates (five built folders):**
  >   1. **`packages/lattice-capability/src/ntt_ring/mod.rs`:**
  >      - `Requirements:`: version `CR-09` -> `CR-09@v2` (`CR-08`, `E93` unchanged).
  >      - Add declarative `#[cfg(test)]` observer contract under `Architectural surface and owned types` (`Zeroize-on-drop algebraic polynomial value objects`): thread-local `Drop` observers for `RingPolynomial`, `SignedPolynomial`, and `NttPolynomial` are gated by thread-local `ARMED: std::cell::Cell<bool>` (`false` by default), recording only between an arming `clear_*` call and the following `take_*` call (which resets `ARMED` to `false` and empties the store) and returning immediately when `ARMED` is `false`.
  >      - Branch contract: version `BRANCH-POLYNOMIAL-DROP-ZEROIZES-BUFFERS` -> `BRANCH-POLYNOMIAL-DROP-ZEROIZES-BUFFERS@v2` with the armed `ARMED: std::cell::Cell<bool>` `clear_*`..`take_*` non-retention `Decision` and `Outcome`.
  >   2. **`packages/lattice-capability/src/discrete_gaussian/mod.rs`:**
  >      - `Requirements:`: version `CR-07` -> `CR-07@v2` (`CR-08`, `E93`, `E94` unchanged).
  >      - Add declarative `#[cfg(test)]` observer contract under `Architectural surface and owned types` (`RationalCosetCenter`, `CosetScalarSample`, `CosetScalarSamples`).
  >      - Branch contract: version `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ` -> `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2` with the armed `ARMED: std::cell::Cell<bool>` `clear_*`..`take_*` non-retention `Decision` and `Outcome`.
  >   3. **`packages/lattice-capability/src/abdlop_commitment/mod.rs`:**
  >      - `Requirements:`: version `CR-09` -> `CR-09@v2` (`CR-11`, `X29`, `X31` unchanged).
  >      - Add declarative `#[cfg(test)]` observer contract under `Architectural surface and owned types` (`AbdlopRingElement`, `AbdlopSampledMasks`, `AbdlopCommitmentOpening`, `AbdlopMaskedRound`, `ExactNormSlackGadget`).
  >      - Branch contract: version `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ` -> `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2` with the armed `ARMED: std::cell::Cell<bool>` `clear_*`..`take_*` non-retention `Decision` and `Outcome`.
  >   4. **`packages/lattice-capability/src/mp12_trapdoor/mod.rs`:**
  >      - `Requirements:`: version `CR-07` -> `CR-07@v2` (`CR-08`, `E93`, `E94` unchanged).
  >      - Add declarative `#[cfg(test)]` observer contract under `Architectural surface and owned types` (`Mp12TrapdoorSecret`, `Mp12Perturbation`, transient `R_Z` / `z_{rand}` buffers).
  >      - Branch contract: version `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ` -> `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2` with the armed `ARMED: std::cell::Cell<bool>` `clear_*`..`take_*` non-retention `Decision` and `Outcome`.
  >   5. **`packages/lattice-capability/src/mlwe_envelope_pop/mod.rs`:**
  >      - `Requirements:`: version `CR-04` -> `CR-04@v2` (`LC-08` unchanged).
  >      - Add declarative `#[cfg(test)]` observer contract under `Architectural surface and owned types` (`MlweRecipientSecretKey`, `MlweSampledWrapCoins`, `MlweUnmaskedCredential`).
  >      - Branch contract: version `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ` -> `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2` with the armed `ARMED: std::cell::Cell<bool>` `clear_*`..`take_*` non-retention `Decision` and `Outcome`.
  > - **Matching unbuilt `packages/lattice-capability/src/lnp22_ve_prover/mod.rs` update:**
  >   - Add the matching declarative `#[cfg(test)]` `ARMED: std::cell::Cell<bool>` observer contract on `Lnp22VeDeliveryWitness` in `packages/lattice-capability/src/lnp22_ve_prover/mod.rs` without `@v2` tag versioning (`lnp22_ve_prover` is still plan-only on `main`, and `.agent/worktrees/impl-lattice-lnp22_ve_prover` already has `ARMED: Cell<bool>` applied in `lnp22_ve_prover/test.rs`).

- **Blocks:** `packages/lattice-capability/src/ntt_ring`, `packages/lattice-capability/src/discrete_gaussian`, `packages/lattice-capability/src/abdlop_commitment`, `packages/lattice-capability/src/mp12_trapdoor`, `packages/lattice-capability/src/mlwe_envelope_pop`, `packages/lattice-capability/src/lnp22_ve_prover`, `packages/lattice-capability/src/lnp22_ve_verifier`
- **Status:** `released`
- **Resolution:** approved and released by owner; awaiting `correction` -> `validate` -> `documentation:` commit.
