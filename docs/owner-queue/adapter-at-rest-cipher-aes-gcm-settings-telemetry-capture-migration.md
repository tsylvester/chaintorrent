# Add `telemetry-capture/capture` Verification to `adapter-at-rest-cipher-aes-gcm/settings`

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-at-rest-cipher-aes-gcm/src/settings`
- **Held paths:** `docs/planning/dependency-map/process-and-custody-adapters.md`, `packages/adapter-at-rest-cipher-aes-gcm/src/settings`
- **Raised from:** `packages/adapter-at-rest-cipher-aes-gcm` (Story 1 `US-DEV-SELF-HOST` Ring 3a adapter `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/process-and-custody-adapters.md`)

## Discovery Finding (Verified on Disk)

- **Governing planning sources:** `docs/planning/dependency-map/process-and-custody-adapters.md` (`### Import: telemetry-capture`, line 22, and Components table row line 69) already declares `[telemetry-capture](#import-telemetry-capture) (`test-support`)` on `adapter-at-rest-cipher-aes-gcm/adapter`, while omitting it on `adapter-at-rest-cipher-aes-gcm/settings` (line 66). All 4 folders of `packages/adapter-at-rest-cipher-aes-gcm` are **built** on disk (`declaration`, `error`, and `adapter` are already 100% compliant, and `Cargo.toml` already declares `telemetry-capture` in `[dev-dependencies]` with zero unused crate dependencies).
- **Defect verified in `packages/adapter-at-rest-cipher-aes-gcm`:**
  1. **`packages/adapter-at-rest-cipher-aes-gcm/src/settings` (built):** Emits 7 secret-free setting-named bound-refusal `tracing::warn!` events (`src/settings/intake.rs:22,52,107`, `src/settings/mod.rs:380,411,439,460`) with zero `#![cfg_attr(test, ...)]` cross-reference, zero `telemetry_capture::capture::arm` assertions, and missing `telemetry-capture` (`test-support`) in `docs/planning/dependency-map/process-and-custody-adapters.md` lines 22 and 66.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/process-and-custody-adapters.md`:**
  1. Under `### Import: telemetry-capture` (line 22), expand `adapter-at-rest-cipher-aes-gcm/adapter` to `adapter-at-rest-cipher-aes-gcm/{settings,adapter}`.
  2. In the `Components` table row for `adapter-at-rest-cipher-aes-gcm/settings` (line 66), append `, [telemetry-capture](#import-telemetry-capture) (`test-support`)` to `Depends on`.
- **`docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/adapter-at-rest-cipher-aes-gcm/Cargo.toml`, `fuzz/Cargo.toml`, and `src/lib.rs`:** None required.

## Module-Documentation Updates for Built Folder `packages/adapter-at-rest-cipher-aes-gcm/src/settings`

Apply to `packages/adapter-at-rest-cipher-aes-gcm/src/settings/mod.rs`:

1. Directly beneath `//! Cross-references [`at_rest_cipher_port::declaration`].` (line 3), add:
   ```rust
   #![cfg_attr(
       test,
       doc = "",
       doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
   )]
   ```
2. Document that all 7 secret-free bound-refusal `tracing::warn!` events emitted by `admit_aes_256_gcm_at_rest_settings` are verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_at_rest_cipher_aes_gcm::settings"` with bounded `max_records` and zero local subscriber/harness/lock/warm-up.
3. Version `Requirements:` tags `CR-07@v2`, `IW-05@v2`.
4. Version the 3 telemetry-emitting branches to `@v2`: `BRANCH-ADMIT-REFUSE-TOO-MANY-OR-UNKNOWN-KEYS@v2`, `BRANCH-ADMIT-REFUSE-INVALID-SCHEMA-OR-IDENTIFIER@v2`, `BRANCH-ADMIT-REFUSE-OUT-OF-BOUNDS-OPERATIONAL-SETTING@v2`.
5. **Follow-on `revise` obligations (`settings`):** Add `telemetry_capture::capture::arm` assertions proving all 7 `tracing::warn!` bound-refusal events across the 3 `@v2` branches, and update out-of-date `Covers:` headers in `src/settings/` unit tests and doctests.

## Reach and Coupled Revision Set

- **Affected built folder (sole):** `packages/adapter-at-rest-cipher-aes-gcm/src/settings`.
- **Sibling folders entering post-commit cross-reference `validate` (zero edits):** `packages/adapter-at-rest-cipher-aes-gcm/src/declaration` and `packages/adapter-at-rest-cipher-aes-gcm/src/adapter` (both built; cross-reference `[`crate::settings`]`).
- **Unaffected sibling & downstream folders:** `packages/adapter-at-rest-cipher-aes-gcm/src/error` (built; cross-references `crate::declaration` only). Zero downstream workspace packages on disk depend on or cross-reference `adapter-at-rest-cipher-aes-gcm`.
- **Coupled revision set:** None (add no `Coupled:` line).
