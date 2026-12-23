# Upstream Chain-Document Changes: `CT-KEY-COMMIT-V1` `cSHAKE256-512` Parameters and `tiny-keccak` Admission

- **Kind:** stale chain document recorded in the build view
- **Source:** `correction` run `6f2bdc32-a9c1-4dac-a442-5b2358127d42` (`corr-sig-cshake256` applying released correction `docs/owner-queue/signature-concretes-cshake256-key-commitment-parameters.md` in `.agent/worktrees/wt-12`):

> Edited chain documents:
> - `docs/planning/tech-stack.md` (`tech_stack`) — admitted private lockfile-pinned `tiny-keccak` (`features = ["cshake"]`) on all eight `concrete-signature-*` packages for `CT-KEY-COMMIT-V1` `NIST SP 800-185` `cSHAKE256-512` (`N = b""`, `S = b"CT-KEY-COMMIT-V1"`) `key_commitment` computation and verification.
> - `docs/planning/technical-requirements.md` (`technical_requirements`, plus moved-and-linked entry `docs/planning/technical-requirements/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md`) — froze normative `NIST SP 800-185` `cSHAKE256(X, L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` parameters over `SignatureSchemeId::frame_commitment_preimage(public_key_bytes)`.

- **Blocks:** none in the build view (`orchestrate-planning` upstream chain-document reconciliation).
- **Status:** `open`
- **Resolution:** pending `orchestrate-planning` review.
