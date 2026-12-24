# Migrate `concrete-hashing-ct-merkle/{settings,declaration,tree_engine,concrete}` Tests to `telemetry-capture/capture`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `packages/concrete-hashing-ct-merkle/src/settings`, `packages/concrete-hashing-ct-merkle/src/declaration`, `packages/concrete-hashing-ct-merkle/src/tree_engine`, `packages/concrete-hashing-ct-merkle/src/concrete`, `docs/planning/dependency-map/cryptographic-and-process-concretes.md`
- **Held paths:** `packages/concrete-hashing-ct-merkle/src/settings`, `packages/concrete-hashing-ct-merkle/src/declaration`, `packages/concrete-hashing-ct-merkle/src/tree_engine`, `packages/concrete-hashing-ct-merkle/src/concrete`, `docs/planning/dependency-map/cryptographic-and-process-concretes.md`
- **Raised from:** `packages/concrete-hashing-ct-merkle` (Story 1 `US-DEV-SELF-HOST` Ring 3a `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, and `docs/planning/dependency-map/cryptographic-and-process-concretes.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md` (`### Import: telemetry-capture` lines 24–26 and Components table line 70) declares `telemetry-capture` (`test-support`) on `concrete-hashing-ct-merkle/concrete`, while omitting `telemetry-capture` (`test-support`) on built sibling folders `settings` (line 66), `declaration` (line 67), and `tree_engine` (line 69) even though all three emit direct workspace `tracing` spans and outcome events. All 5 folders of `packages/concrete-hashing-ct-merkle` (`settings`, `declaration`, `error`, `tree_engine`, `concrete`) are **built** on disk (`error` emits zero `tracing`), and `packages/concrete-hashing-ct-merkle/Cargo.toml` has zero unused crate dependencies and zero local subscriber.
- **Defects verified on disk:**
  1. `packages/concrete-hashing-ct-merkle/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `packages/concrete-hashing-ct-merkle/src/settings` (built): emits `"admit_ct_merkle_settings"` spans and outcome events across all 4 `admit_ct_merkle_settings` branches with zero `telemetry_capture::capture::arm` assertions, omits `#![cfg_attr(test, ...)]` cross-reference, and is omitted from `cryptographic-and-process-concretes.md` lines 25 and 66.
  3. `packages/concrete-hashing-ct-merkle/src/declaration` (built): emits `"declare_ct_merkle_member"` spans and outcome events across both `declare_ct_merkle_member` branches with zero `telemetry_capture::capture::arm` assertions, omits `#![cfg_attr(test, ...)]` cross-reference, and is omitted from `cryptographic-and-process-concretes.md` lines 25 and 67.
  4. `packages/concrete-hashing-ct-merkle/src/tree_engine` (built): emits `"execute_ct_merkle_tree_engine"` spans and outcome events across all 24 `execute_ct_merkle_tree_engine` branches with zero `telemetry_capture::capture::arm` assertions, omits `#![cfg_attr(test, ...)]` cross-reference, and is omitted from `cryptographic-and-process-concretes.md` lines 25 and 69.
  5. `packages/concrete-hashing-ct-merkle/src/concrete` (built): emits `"concrete_hashing_ct_merkle.invoke"` spans and outcome events across all 20 `IHashingPort::invoke` branches with zero `telemetry_capture::capture::arm` assertions and omits `#![cfg_attr(test, ...)]` cross-reference.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/cryptographic-and-process-concretes.md`:**
  1. Line 25 (`### Import: telemetry-capture`): replace `concrete-hashing-{ct-merkle,blake3-bao}/concrete` with `` `concrete-hashing-ct-merkle/{settings,declaration,tree_engine,concrete}`, `concrete-hashing-blake3-bao/concrete` ``.
  2. Lines 66, 67, and 69 (`concrete-hashing-ct-merkle/{settings,declaration,tree_engine}` rows): append ``, [telemetry-capture](#import-telemetry-capture) (`test-support`)`` to `Depends on`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/concrete-hashing-ct-merkle/Cargo.toml`:** Add strictly under `[dev-dependencies]` (alphabetically after `protocol-products`; leave `[dependencies]`, `[features]`, `[[bench]]`, `fuzz/Cargo.toml`, and `src/lib.rs` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`settings`, `declaration`, `tree_engine`, `concrete`)

1. **`packages/concrete-hashing-ct-merkle/src/settings/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification targeting `"concrete_hashing_ct_merkle::settings"`, bump `CR-02` -> `CR-02@v2`, and bump all 4 `admit_ct_merkle_settings` branches to `@v2`: `BRANCH-ADMIT-SETTINGS-MEMBER-MISMATCH@v2`, `BRANCH-ADMIT-SETTINGS-NON-OBJECT-REFUSAL@v2`, `BRANCH-ADMIT-SETTINGS-EXTRA-KEYS-REFUSAL@v2`, `BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT-SUCCESS@v2`.

2. **`packages/concrete-hashing-ct-merkle/src/declaration/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification targeting `"concrete_hashing_ct_merkle::declaration"`, bump `CR-02@v2`, `CR-11@v2`, and bump both `declare_ct_merkle_member` branches to `@v2`: `BRANCH-DECLARE-MEMBER-IDENTIFIER-MISMATCH@v2`, `BRANCH-DECLARE-MEMBER-SUCCESS@v2`.

3. **`packages/concrete-hashing-ct-merkle/src/tree_engine/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification targeting `"concrete_hashing_ct_merkle::tree_engine"`, bump `CR-02@v2`, `CR-11@v2`, `EC-02@v2`, `SW-04@v2`, and bump all 24 `execute_ct_merkle_tree_engine` branches to `@v2` (`BRANCH-TREE-COMPRESSION-ABSENT-FORBIDDEN@v2` .. `BRANCH-EXPAND-XOF-SUCCESS@v2`).

4. **`packages/concrete-hashing-ct-merkle/src/concrete/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` verification targeting `"concrete_hashing_ct_merkle::concrete"`, bump `CR-02@v2`, `CR-11@v2`, `EC-02@v2`, `SW-04@v2`, and bump all 20 `IHashingPort::invoke` branches to `@v2` (`BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2` .. `BRANCH-EXPAND-XOF-SINGLE-USE-COMMIT-SUCCESS@v2`).

5. **Follow-on `revise` obligations (`settings` → `declaration` → `tree_engine` → `concrete`):**
   - Add `telemetry_capture::capture::arm` assertions across all `@v2` branches in `settings/`, `declaration/`, `tree_engine/`, and `concrete/`, and synchronize out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/concrete-hashing-ct-merkle/src/{settings,declaration,tree_engine,concrete}`.
- **Unaffected sibling and downstream folders:** `packages/concrete-hashing-ct-merkle/src/error` (zero `tracing`), `packages/concrete-hashing-ct-merkle/fuzz/Cargo.toml`, and `[dev-dependencies]` consumers (`concrete-kem-c12-mp-cat5`, `concrete-envelope-elgamal-bls12-381-arkworks`, `concrete-kem-bb1-bls12-381-arkworks`, `concrete-proof-schnorr-bls12-381-arkworks`, `concrete-envelope-mlwe-cat5`).
- **Coupled revision set:** None (add no `Coupled:` line).
