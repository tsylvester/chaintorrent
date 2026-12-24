# Remove Unused `zeroize` Dependency and Align `concrete-signature-secp256k1/{settings,concrete}` Telemetry Capture, Doc Edges, and Dependency Map

- **Kind:** `correction`
- **Status:** `open`
- **Created by:** `correction`
- **Target role:** `correction`
- **Target selection:** `docs/planning/dependency-map/signature-and-chain-forms-concretes.md`, `packages/concrete-signature-secp256k1/Cargo.toml`, `packages/concrete-signature-secp256k1/src/settings`, `packages/concrete-signature-secp256k1/src/concrete`
- **Held paths:** `docs/planning/dependency-map/signature-and-chain-forms-concretes.md`, `packages/concrete-signature-secp256k1/src/settings`, `packages/concrete-signature-secp256k1/src/concrete`
- **Raised from:** `packages/concrete-signature-secp256k1` (Story 1 `US-DEV-SELF-HOST` Ring 3a `-D unused-crate-dependencies` and `telemetry-capture` audit per `docs/agents/standards/testing/tests/telemetry-capture.md`, `docs/agents/standards/code/instrumentation/required-instrumentation.md`, `docs/agents/standards/structure/workplan-structure/edges.md`, and `docs/planning/dependency-map/signature-and-chain-forms-concretes.md`)

## Discovery Finding (Verified on Disk)

- **Defects verified on disk in `packages/concrete-signature-secp256k1`:**
  1. **Unused `zeroize` crate dependency (`packages/concrete-signature-secp256k1/Cargo.toml` line 28):** `[dependencies]` declares `zeroize = { workspace = true, features = ["derive"] }`, while zero `.rs` files in `packages/concrete-signature-secp256k1/src/` or `fuzz/` import or reference `zeroize`, failing `-D unused-crate-dependencies`.
  2. `docs/planning/dependency-map/signature-and-chain-forms-concretes.md` (`### Import: telemetry-capture` line 26 and `concrete-signature-secp256k1/settings` row line 62) omits `telemetry-capture` (`test-support`) on `concrete-signature-secp256k1/settings` even though `src/settings/mod.rs` emits `tracing` events.
  3. `packages/concrete-signature-secp256k1/src/settings` (built): emits `DEBUG` and `WARN` events across both `admit_secp256k1_settings` branches with zero `telemetry_capture::capture::arm` assertions, and `src/settings/mod.rs` omits `#![cfg_attr(test, ...)]` cross-reference to `[`telemetry_capture::capture`]`.
  4. `packages/concrete-signature-secp256k1/src/concrete` (built): already asserts spans and events directly via `telemetry_capture::capture::arm`, but `src/concrete/mod.rs` omits `#![cfg_attr(test, ...)]` intra-doc cross-reference to `[`telemetry_capture::capture`]` and line 71 cites `` (`SecretWrapper` / `zeroize`) `` even though `zeroize` is not imported directly.
  - Built sibling folders `packages/concrete-signature-secp256k1/src/{declaration,error}` emit zero `tracing` and reference zero `zeroize`.

## Planning-Document and Research-Area Edits Required

- **`docs/planning/dependency-map/signature-and-chain-forms-concretes.md`:**
  1. Line 26 (`### Import: telemetry-capture`): expand `secp256k1` out of the `/concrete`-only group to `concrete-signature-{ml-dsa-65,composite-mldsa87-p384,composite-mldsa65-p384,ed25519,p256,p384}/concrete`, `concrete-signature-secp256k1/{settings,concrete}`.
  2. Line 62 (`concrete-signature-secp256k1/settings` row): append `, [telemetry-capture](#import-telemetry-capture) (\`test-support\`)` to `Depends on`.
- **Other `docs/planning` documents and `docs/research`:** None required.

## Package Build-Manifest and Package-Root Updates Required

- **`packages/concrete-signature-secp256k1/Cargo.toml`:** Remove unused `zeroize = { workspace = true, features = ["derive"] }` from `[dependencies]` (line 28). Leave all remaining entries, `src/lib.rs`, and `fuzz/Cargo.toml` unchanged.

## Module-Documentation Updates for Built Folders (`settings`, `concrete`)

1. **`packages/concrete-signature-secp256k1/src/settings/mod.rs`:**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - Specify `#[cfg(test)]` `telemetry_capture::capture::arm` verification targeting `"concrete_signature_secp256k1::settings"` (`CR-03@v2`).
   - Version `CR-03` -> `CR-03@v2` and both `admit_secp256k1_settings` branches to `@v2`: `BRANCH-ADMIT-SECP256K1-SETTINGS-SUCCESS@v2`, `BRANCH-ADMIT-SECP256K1-SETTINGS-CONFIGURATION-REFUSAL@v2`.

2. **`packages/concrete-signature-secp256k1/src/concrete/mod.rs` (doc-edge and prose-accuracy edit only; zero tag bump or `revise` needed):**
   - Add `#![cfg_attr(test, doc = "", doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`).")]`.
   - On line 71 (`BRANCH-SIGN-INVALID-SCALAR-OR-KEY-COMMITMENT-MISMATCH`), replace `` (`SecretWrapper` / `zeroize`) `` with `` (`SecretWrapper` and `k256::ecdsa::SigningKey` drop zeroization) ``.

3. **Follow-on `revise` obligations (`settings` only; zero `revise` on `concrete`):**
   - Add `telemetry_capture::capture::arm` assertions in `src/settings/test.rs` across both `@v2` branches and synchronize out-of-date `Covers:` headers.

## Reach and Coupled Revision Set

- **Affected built folders:** `packages/concrete-signature-secp256k1/src/{settings,concrete}`.
- **Unaffected sibling and downstream folders:** `packages/concrete-signature-secp256k1/src/{declaration,error}`, `packages/concrete-signature-secp256k1/fuzz/Cargo.toml`; zero workspace packages depend on `concrete-signature-secp256k1`.
- **Coupled revision set:** None (add no `Coupled:` line).
