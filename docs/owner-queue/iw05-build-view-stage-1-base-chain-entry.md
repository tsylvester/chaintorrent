# `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW` note in `stage-1-base-chain-adapter.md`

- **Kind:** finding against a build-view entry
- **Status:** `open` (for `planning-correction` in an `orchestrate` session; deferred additive seam outside `custody-port` and Milestone `#16a`)
- **Source:** `author-document` (amend mode) on `docs/planning/technical-requirements.md` (`a35d60e4-6731-48ea-8109-ce7ca4d35460`), driven by `docs/research/root-custody-recovery-ux-deferred-requirements.md`.
- **Blocks:** `docs/planning/technical-requirements/stage-1-base-chain-adapter.md`, `docs/planning/dependency-map/ledger-and-swarm-ports.md` (refined `chain-port` rows), and `docs/planning/dependency-map/host-custody-and-submission-adapters.md` (refined `adapter-chain-base` rows).
- **Required update:** Record deferred additive seam `D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`: until `chain-port` + `adapter-chain-base` implement `AccountBindingLookupOutcome::{Bound(Box<ChainAccountStateView>), Unbound { account_principal: PrincipalId }}` on `ReadAccountAndEnvelopeKeysOutput`, Stage-1 `Base` pre-binding `S4B` fresh-profile `Root` restore stays fail-closed rather than guessing on `InsufficientReachableAgreement` (`Chain_PQ` proves non-existence natively via `CtJmtStateProofPacket { is_inclusion: false }`).
- **Resolution:** (pending `planning-correction` in `orchestrate`)
