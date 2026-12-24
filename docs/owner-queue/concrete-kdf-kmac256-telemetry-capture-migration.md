# Add `telemetry-capture` and Migrate `concrete-kdf-kmac256/{settings,declaration,concrete}` Telemetry Assertions, Doc Edges, and Dependency Map

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md`, `packages/concrete-kdf-kmac256/Cargo.toml`, `packages/concrete-kdf-kmac256/src/settings`, `packages/concrete-kdf-kmac256/src/declaration`, `packages/concrete-kdf-kmac256/src/concrete`
- **Held paths:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md`, `packages/concrete-kdf-kmac256/src/settings`, `packages/concrete-kdf-kmac256/src/declaration`, `packages/concrete-kdf-kmac256/src/concrete`
- **Raised from:** `packages/concrete-kdf-kmac256` (Story 1 `US-DEV-SELF-HOST` Ring 3a `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/cryptographic-and-process-concretes.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/cryptographic-and-process-concretes.md` (`### Import: telemetry-capture` line 26 and `concrete-kdf-kmac256/concrete` row line 78) declares `telemetry-capture` (`test-support`) on `concrete-kdf-kmac256/concrete`, but omits it on `concrete-kdf-kmac256/{settings,declaration}` (lines 26, 75, 76), even though both folders emit `tracing` spans and events. Zero unused crate dependencies and zero local subscriber across `packages/concrete-kdf-kmac256`. Built sibling folder `src/error` emits zero `tracing`.
- **Defects verified on disk:**
  1. `packages/concrete-kdf-kmac256/Cargo.toml` omits `telemetry-capture` from `[dev-dependencies]`.
  2. `packages/concrete-kdf-kmac256/src/settings` (built): emits `"admit_kmac256_settings"` spans and `DEBUG`/`WARN` events across all 4 `admit_kmac256_settings` branches with zero `telemetry_capture::capture::arm` assertions, and omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  3. `packages/concrete-kdf-kmac256/src/declaration` (built): emits `"kmac256_declaration"` spans and `DEBUG`/`WARN` events across all 3 `kmac256_declaration` branches with zero `telemetry_capture::capture::arm` assertions, and omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  4. `packages/concrete-kdf-kmac256/src/concrete` (built): emits `try_new` events and `"concrete_kdf_kmac256.derive"` spans + outcome events across 7 constructor/`derive` branches with zero `telemetry_capture::capture::arm` assertions, and omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/cryptographic-and-process-concretes.md`:**
  1. Line 26 (`### Import: telemetry-capture`): expand `concrete-kdf-{kmac256,blake3-keyed}/concrete` to `concrete-kdf-kmac256/{settings,declaration,concrete}`, `concrete-kdf-blake3-keyed/concrete`.
  2. Lines 75 and 76 (`concrete-kdf-kmac256/settings` and `concrete-kdf-kmac256/declaration` rows): append `, [telemetry-capture](#import-telemetry-capture) (\`test-support\`)` to `Depends on`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/concrete-kdf-kmac256/Cargo.toml`:** Add under `[dev-dependencies]` (alphabetically after `protocol-products`; leave `[dependencies]`, `[features]`, `[[bench]]`, `src/lib.rs`, and `fuzz/Cargo.toml` unchanged):
  ```toml
  telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }
  ```

## Module-Documentation Updates for Built Folders (`settings`, `declaration`, `concrete`)

1. **`packages/concrete-kdf-kmac256/src/settings/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` `telemetry_capture::capture::arm` verification targeting `"concrete_kdf_kmac256::settings"` (`CR-05@v2`).
   - Version `CR-05` -> `CR-05@v2` and all 4 `admit_kmac256_settings` branches to `@v2`: `BRANCH-ADMIT-SETTINGS-NON-OBJECT@v2`, `BRANCH-ADMIT-SETTINGS-EXTRA-KEYS@v2`, `BRANCH-ADMIT-SETTINGS-MEMBER-MISMATCH@v2`, `BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT@v2`.

2. **`packages/concrete-kdf-kmac256/src/declaration/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` `telemetry_capture::capture::arm` verification targeting `"concrete_kdf_kmac256::declaration"` (`CR-05@v2`).
   - Version `CR-05` -> `CR-05@v2` and all 3 `kmac256_declaration` branches to `@v2`: `BRANCH-DECLARATION-MEMBER-MISMATCH@v2`, `BRANCH-DECLARATION-COLLECT-PRE-SETTINGS@v2`, `BRANCH-DECLARATION-COLLECT-WITH-ADMITTED-SETTINGS@v2`.

3. **`packages/concrete-kdf-kmac256/src/concrete/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` `telemetry_capture::capture::arm` verification targeting `"concrete_kdf_kmac256::concrete"` (`CR-05@v2`).
   - Version `CR-05` -> `CR-05@v2` and the 7 constructor/`derive` branches to `@v2`: `BRANCH-CONSTRUCTOR-MEMBER-MISMATCH@v2`, `BRANCH-CONSTRUCTOR-ADMITTED@v2`, `BRANCH-DERIVE-RESUME-BY-KEY-REFUSED@v2`, `BRANCH-DERIVE-PRE-DECODE-ACCEPTANCE-REFUSAL@v2`, `BRANCH-DERIVE-KEY-INPUT-RECEIPT-DECODE-REFUSAL@v2`, `BRANCH-DERIVE-SINGLE-KEY-DOMAIN-SEPARATED-SUCCESS@v2`, `BRANCH-DERIVE-DUAL-PRF-COMBINE-SUCCESS@v2`.

4. **Follow-on `revise` obligations (`settings` → `declaration` → `concrete`):**
   - Add `telemetry_capture::capture::arm` assertions across all `@v2` branches in `settings/`, `declaration/`, and `concrete/`, and synchronize out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/concrete-kdf-kmac256/src/{settings,declaration,concrete}`.
- **Unaffected sibling and downstream folders:** `packages/concrete-kdf-kmac256/src/error` (zero `tracing`), `packages/concrete-kdf-kmac256/fuzz/Cargo.toml`, and `[dev-dependencies]` consumers (`concrete-kem-c12-mp-cat5`, `concrete-kem-bb1-bls12-381-arkworks`, `concrete-envelope-mlwe-cat5`, `concrete-proof-schnorr-bls12-381-arkworks`).
- **Coupled revision set:** None (add no `Coupled:` line).
