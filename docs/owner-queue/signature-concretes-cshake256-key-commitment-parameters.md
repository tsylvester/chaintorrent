# `CT-KEY-COMMIT-V1` `cSHAKE256-512` Parameters and `tiny-keccak` Admission on `concrete-signature-*` Packages

- **Kind:** discovery report
- **Source:** `generate` run `9ad0f288-5d31-4baf-8c3b-389dc53767a9` (`gen-secp256k1-concrete` on `packages/concrete-signature-secp256k1/src/concrete` in `.agent/worktrees/gen-redb-adapter`):

> ### Discovery
>
> 1. **Conflict / missing `cSHAKE256-512` capability and unpinned `cSHAKE256` customization parameter for `key_commitment` verification (`SigningKeyCommitmentMismatch`, `VerifyingKeyCommitmentMismatch`)**
>    - Committed `packages/concrete-signature-secp256k1/src/error/mod.rs` (`2f7d938c`, cross-referenced by `concrete-signature-secp256k1/concrete`) requires `concrete-signature-secp256k1/concrete` to verify public-key commitments and raise:
>      - `Secp256k1SignReason::SigningKeyCommitmentMismatch` — public key derived from the `k256` signing scalar disagrees with `SigningKeyView::public_key_commitment` (`CR-03`);
>      - `Secp256k1VerifyReason::VerifyingKeyCommitmentMismatch` — decoded `VerifyingKeyView::public_key_bytes` disagrees with `VerifyingKeyView::key_commitment` (`CR-03`).
>    - Committed `packages/protocol-products/src/key_commitment/mod.rs` (lines 18, 31, 109), `docs/research/cryptography.md` (lines 232, 344, 461), and `docs/planning/technical-requirements.md` (line 208) define public-key commitments as `key_commitment = H_512("CT-KEY-COMMIT-V1" || u16be(scheme_id) || u32be(|pk|) || pk)` where `H_512` is `cSHAKE256-512` (`Option H1`, `NIST SP 800-185`, `S42`), and `SignatureSchemeId::frame_commitment_preimage` returns only the raw preimage `Vec<u8>` (with `protocol-products/key_commitment` declaring zero vendor cryptographic runtime dependencies).
>    - No dependency in `packages/concrete-signature-secp256k1/Cargo.toml` provides unkeyed `cSHAKE256-512`:
>      - `[dependencies]` declares only `boundary-wrappers`, `k256` (`features = ["ecdsa", "sha256"]`), optional `proptest`, `protocol-products`, `serde_json`, `signature-port`, `tracing`, and `zeroize`.
>      - `boundary_wrappers::secret_wrapper::SecretWrapper::keyed_digest` implements `KMAC256` with a mandatory non-empty `digest_key` (`SecretWrapperError::EmptyDigestKey` on empty key, `N = "KMAC"`), not `cSHAKE256-512`.
>      - `SignatureCollaboratorSet::None` in `packages/signature-port/src/declaration/mod.rs` and `packages/concrete-signature-secp256k1/src/declaration/mod.rs` forbids any inner family collaborator (such as `hashing-port`) in narrow `deps`.
>    - `docs/planning/tech-stack.md` (line 150) and `docs/planning/technical-requirements.md` (line 504) restrict `tiny-keccak` (`cshake`, `kmac`, `shake`, `keccak`) to `boundary-wrappers/secret_wrapper`, `lattice-capability`, `hash-to-scalar-capability/{cshake256_scalar,keccak256_scalar}`, `concrete-hashing-ct-merkle`, and `concrete-kdf-kmac256`, omitting `concrete-signature-secp256k1` (and all other `concrete-signature-*` packages). Hand-rolling `Keccak-f[1600]` violates `docs/agents/standards/families/third-party-capabilities.md` and `docs/planning/tech-stack.md`; substituting `SHA-256` or `KMAC256` conflicts with `docs/research/cryptography.md` (`S42`, `X32`); omitting commitment verification contradicts committed `packages/concrete-signature-secp256k1/src/error/mod.rs` and breaks `CR-03`/`LC-13` signer commitment integrity.
>    - In addition, searching `docs/planning` and `docs/research` for `CT-KEY-COMMIT-V1`, `H_512|CT-KEY-COMMIT|cSHAKE256-512`, and `packages/protocol-products/src/key_commitment/mod.rs` / `packages/signature-port/src/declaration/mod.rs` yields no specification of the `NIST SP 800-185` `cSHAKE256` customization string `S` (and function name `N`) applied to the preimage returned by `SignatureSchemeId::frame_commitment_preimage` (where `N = ""` and `S = ""` collapses `cSHAKE256` to `SHAKE256`, whereas a non-empty `S` applies `bytepad` framing). Because on-chain verifiers, identity bindings, and all eight `concrete-signature-*` packages must compute bit-for-bit identical `bytes64` `key_commitment` digests, that customization parameter cannot be invented per concrete.
>
> 2. **Build-manifest omission of `telemetry-capture` in `packages/concrete-signature-secp256k1/Cargo.toml`**
>    - `docs/planning/dependency-map/signature-and-chain-forms-concretes.md` (`82888f34`) declares `telemetry-capture` (`dev-dependencies` / `test-support`) for `concrete-signature-secp256k1/concrete`, while `packages/concrete-signature-secp256k1/Cargo.toml` omits `telemetry-capture = { path = "../telemetry-capture", features = ["test-support"] }`.
>
> ### Proposed planning update
>
> 1. **Freeze `CT-KEY-COMMIT-V1` `cSHAKE256-512` parameters `(N, S)` and admit `tiny-keccak` (`cshake`) on `concrete-signature-*` concretes (or expose one canonical `CT-KEY-COMMIT-V1` digest helper in `protocol-products/key_commitment` or `boundary-wrappers`):**
>    - Record the normative `NIST SP 800-185` `cSHAKE256-512` parameters `(N, S)` applied to `SignatureSchemeId::frame_commitment_preimage(public_key_bytes)` for `CT-KEY-COMMIT-V1` `key_commitment` digests in `docs/planning/technical-requirements.md` (and `docs/planning/technical-requirements/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md`) so every `concrete-signature-*` package and chain verifier computes identical `bytes64` commitments.
>    - Update `docs/planning/tech-stack.md` and `docs/planning/technical-requirements.md` to admit lockfile-pinned `tiny-keccak` (`features = ["cshake"]`) for `CT-KEY-COMMIT-V1` `key_commitment` computation/verification (and add `tiny-keccak` + `telemetry-capture` to `packages/concrete-signature-*/Cargo.toml`).

- **Blocks:** `packages/concrete-signature-secp256k1/src/concrete` and `packages/concrete-signature-p256/src/concrete` (`settings`, `declaration`, and `error` folders of `concrete-signature-*` remain unblocked).
- **Status:** `released`
- **Owner answer:** `"accepted, released."`
- **Resolution:** owner accepted and released the proposed planning and build-manifest update; resolves once applied and committed.
