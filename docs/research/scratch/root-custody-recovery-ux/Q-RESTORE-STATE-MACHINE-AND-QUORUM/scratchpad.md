# Scratchpad: `Q-RESTORE-STATE-MACHINE-AND-QUORUM` (Step 5)

- **Research area:** `root-custody-recovery-ux`
- **Question ID:** `Q-RESTORE-STATE-MACHINE-AND-QUORUM`
- **Step bridged:** Step 5 — Fail-closed fresh-profile restore and commitment-verification state machine
- **Requirements checked:** `R-PORT-COMPAT`, `R-NO-SILENT-FORK`, `R-NO-CENTRAL-SERVER`, `R-CROSS-OS-SURFACE-A11Y`, `R-ONBOARDING-CACHE-ONLY`, `R-SECRET-HYGIENE-PQ`, `P-HOLDER-LIABILITY`, `P-TREAT-DRAFT-AS-LEAD`
- **Open interpretation addressed:** `I-PRE-BINDING-AND-OFFLINE`
- **Date:** 2026-12-26

---

## 1. Epistemic Separation: Sourced Claims vs. Deductions vs. Proposed Compositions

To enforce `docs/agents/standards/planning/research/evidence.md`, this scratchpad separates:
1. **Sourced claims (Section 2):** Exact types, constants, branches, and requirements verified directly in committed ChainTorrent repository sources (`reviewed`) and external standards summaries (`abstract`).
2. **Area deductions & contract-gap findings (Section 3):** Logical consequences, threats, and one concrete committed `chain-port` seam gap (`D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`) deduced directly from those contracts, plus five gaps identified when critically testing the unverified prior draft (`docs/research/Root Custody Recovery UX.md`, `P-TREAT-DRAFT-AS-LEAD`).
3. **Proposed compositions (Sections 4–8):** The candidate state-machine and recovery-workflow compositions (`C-`), exclusions (`X-`), settled rules (`S-`), and evidence entries (`E-`) proposed to close Step 5 and `I-PRE-BINDING-AND-OFFLINE`.

---

## 2. Primary Sources Examined and Captured

All local ChainTorrent contract extracts are captured verbatim in `docs/research/papers/` with prefix `rcr-fsm-`. External standards summaries are strictly marked **abstract** and carry no sole normative weight.

| Proposed ID | Exact Source Identity & Version | Passages Examined | Capture File | Evidence Level |
| --- | --- | --- | --- | --- |
| `E-RCR-FSM-CUSTODY-PORT` | Local committed workspace: `packages/custody-port/src/{declaration,port,error,acceptance,call,reconcile,port_substitute}/mod.rs`, `port/interface_requests.rs`, `port/project_input_form.rs`, `port_substitute/invoke_recovery_purge.rs` | `DeviceRole`, `CustodyRecoveryMode`, `CustodyOperationKind`, `RecoverRootFromHolderSeedRequest/Response`, `MAX_CUSTODY_RECOVERY_ENVELOPES = 256`, `PersistEntitlementEnvelope`, `PurgeRevokedDeviceCustody`, `CustodyRefusalDetail`, `reconcile_custody`, `RootRecoveryReconcileExpectation` | [rcr-fsm-custody-and-identity-stage-contracts.md](../../../papers/rcr-fsm-custody-and-identity-stage-contracts.md) | **reviewed** |
| `E-RCR-FSM-KEY-COMMITMENT` | Local committed workspace: `packages/protocol-products/src/key_commitment/mod.rs` | `SignatureSchemeId::has_pq_rotation_and_migration_authority`, `CT-KEY-COMMIT-V1`, `PqKeyCommitmentFormDescriptor::{InitialMlDsa87Anchor, RotationGuardedMlDsa87}`, `RotationGuardedPqKeyCommitmentView` (`7_553` B, `explicit_rotation_nonce >= 1`) | [rcr-fsm-custody-and-identity-stage-contracts.md](../../../papers/rcr-fsm-custody-and-identity-stage-contracts.md) | **reviewed** |
| `E-RCR-FSM-IDENTITY-STAGE` | Local committed workspace: `packages/identity-stage-port/src/{declaration,port,error}/mod.rs`, `declaration/interface_runtime_and_error.rs` | `IdentityStageOperationKind`, `IdentityRecoveryMode::{PreservePrincipalFromRootSeed, ExplicitBindingRotation, ChainHistoryEnvelopeRecovery}`, `IdentityDeviceRole`, `IdentityDevicePermission::ControlBranch`, `RevokeDevice`, `PurgeRevokedDeviceLocalState`, `RotatePqKeyCommitment` | [rcr-fsm-custody-and-identity-stage-contracts.md](../../../papers/rcr-fsm-custody-and-identity-stage-contracts.md) | **reviewed** |
| `E-RCR-FSM-CHAIN-QUORUM` | Local committed workspace: `packages/chain-port/src/{ledger_views,error,port,quorum_view,port_substitute}/mod.rs`, `quorum_view/{fanout_head.rs, fanout.rs}`, `port_substitute/{port_impl_auth_and_catalog.rs, port_impl_extended.rs}` | `MIN_QUORUM_ENDPOINT_COUNT = 3`, `REQUIRED_QUORUM_AGREEMENT_COUNT = 2`, `QuorumEndpointDisposition`, `ChainQuorumFailureKind`, `ChainSafeRecoveryAction`, `ChainAccountStateView`, `AccountDeviceSignerEntry`, `CtJmtStateProofPacket`, `RecoveredArchiveEnvelope`, `fanout.rs:306-368`, `port_impl_extended.rs:317-326` | [rcr-fsm-chain-port-quorum-and-account-contracts.md](../../../papers/rcr-fsm-chain-port-quorum-and-account-contracts.md) | **reviewed** |
| `E-RCR-FSM-MVP-SPECS` | Local committed workspace: `docs/research/MVP Application Requirements.md`, `MVP Execution Trace.md`, `blockchain.md`, `cryptography.md`, `docs/planning/technical-requirements/core-custody-publisher-authority-identity-and-sponsored-submission-adapters.md` | `SI-11`, `SI-14`, `SI-15`, `SI-19`, `SI-20`, `ST-04`, `ST-05`, `ST-08`, `EC-04`, `EC-08`, `LC-01`, `LC-04`, `LC-13`, `IW-01`–`IW-07`, `CR-07`, `CD-04`, `XA-01`–`XA-06`, `XA-10`, `B_freeze`, Milestone `#16a` boundary | Local committed docs (no duplicate copy needed) | **reviewed** |
| `E-RCR-FSM-NIST-800-57-R5` | NIST SP 800-57 Part 1, Rev. 5 (*Recommendation for Key Management: Part 1 – General*, May 2020) | Key lifecycle separation of compromise, revocation, replacement, and backup recovery | [rcr-fsm-external-standards-notes.md](../../../papers/rcr-fsm-external-standards-notes.md) | **abstract** |
| `E-RCR-FSM-COMETBFT-LC` | CometBFT Light Client Verification & Attack Detection Specification (`cometbft/cometbft` specs) | Primary vs. witness cross-checking, conflicting-header fork detection, fail-closed halt under ambiguity or trusting-period expiry | [rcr-fsm-external-standards-notes.md](../../../papers/rcr-fsm-external-standards-notes.md) | **abstract** |

---

## 3. Area Deductions & Contract Verification Findings

### 3.1 Zero `custody-port` and Milestone `#16a` Churn Verified (`R-PORT-COMPAT`)
Inspecting `E-RCR-FSM-CUSTODY-PORT` proves that `ICustodyPort::invoke` (`RecoverRootFromHolderSeed`, `PersistEntitlementEnvelope`, `PurgeRevokedDeviceCustody`, `ProvisionDeviceAndEnvelopeSecrets`) and `reconcile_custody` ALREADY provide every primitive needed by the fresh-profile restore state machine with **zero changes to `custody-port` or Milestone `#16a` (`adapter-custody-keyring`)**:
- `RecoverRootFromHolderSeed` accepts `holder_seed`, optional `publisher_derivation_seed`, `CustodyRecoveryMode::{PreserveBindings, ExplicitRotation}`, expected `(principal, handshake_commitment, pq_anchor_commitment)`, `target_envelope_algebras`, and up to `MAX_CUSTODY_RECOVERY_ENVELOPES = 256` archive envelopes.
- `RecoverRootFromHolderSeed` is already `DeviceRole::Root`-only and `Compensable` (`MayFollowProvisionalEffect`), with built-in `reconcile_custody` (`ResumeByKey` + `RootRecoveryReconcileExpectation`) and `RootRecoveryBindingMismatch` refusal on active conflicting `Root` custody.
- `PersistEntitlementEnvelope` already persists additional recipient-delivery `EnvelopeProduct` records one by one after `RecoverRootFromHolderSeed` succeeds, cleanly handling `> 256` entitlement accounts without enlarging `MAX_CUSTODY_RECOVERY_ENVELOPES`.

### 3.2 Code-Verified `chain-port` Seam Finding: Unbound Account Representation on `Base` (`D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`)
Inspecting `E-RCR-FSM-CHAIN-QUORUM` reveals an exact committed-code asymmetry between `Chain_PQ` and `Base` for **pre-binding backups** (`I-PRE-BINDING-AND-OFFLINE`):
1. `ChainAccountStateView` (`packages/chain-port/src/ledger_views/mod.rs`) requires non-empty `device_signers` (`1..=64`), mandatory `pq_key_commitment`, and mandatory `did_document_anchor` — it can only represent an **already-bound** account.
2. When an account is **unbound** (no `BindIdentity` tx has ever settled on-chain):
   - **On `Chain_PQ`:** `read_quorum_view` over `QuorumReadQuery::StateAndEventProofs` (`ct_getProof`) returns `Ok(VerifyStateAndEventProofsOutput)` containing `CtJmtStateProofPacket { is_inclusion: false, proved_leaf_value_64b: None, ... }` (`< 4 KiB`), which achieves **positive 2-of-3 quorum agreement on cryptographic non-existence** with zero `chain-port` changes.
   - **On `Base`:** `IChainPort::read_account_and_envelope_keys` returns `Err(ChainError)` (`ValueRefusal` + `UnseededLedgerResource`, `port_impl_extended.rs:317-326`). Inside `packages/chain-port/src/quorum_view/fanout.rs:344-368`, when all 3 endpoints return `ValueRefusal` (`ok_views.is_empty()`), `read_quorum_view` falls through to `InsufficientReachableAgreement { highest_agreement_count: 0 }` — **making "2-of-3 quorum positively confirms account is unbound on `Base`" indistinguishable from "2-of-3 quorum was unreachable or lagging"!**
3. **Deduction & Non-Blocking Architectural Consequence:**
   - Under `R-NO-SILENT-FORK`, a restore ceremony MUST NEVER guess that `InsufficientReachableAgreement` means "pre-binding backup" — doing so would let a network outage or eclipse attack silently bypass quorum verification!
   - Therefore, distinguishing **Quorum-Confirmed Unbound** from **Unreachable Quorum** on `Base` requires a small **additive** extension to `chain-port` (NOT `custody-port` and NOT Milestone `#16a`, so `R-PORT-COMPAT` holds intact): either an additive closed enum `AccountBindingLookupOutcome::{Bound(Box<ChainAccountStateView>), Unbound { account_principal: PrincipalId }}` inside `ReadAccountAndEnvelopeKeysOutput` (preferred — clean, uniform across `Base` and `Chain_PQ`, and directly comparable inside `fanout.rs` so mixed `Bound` vs. `Unbound` triggers `DivergentStateAtReference` automatically!), or a dedicated `AccountNotFound` quorum agreement path in `chain-port/quorum_view`.
   - Until that additive `Base` lookup arm lands in `chain-port` / `adapter-chain-base`, pre-binding restore on `Base` MUST fail closed (blocking rather than guessing), while `Chain_PQ` already supports quorum-confirmed non-existence via `CtJmtStateProofPacket { is_inclusion: false }`.

### 3.3 Critical Re-Testing of Unverified Draft (`P-TREAT-DRAFT-AS-LEAD`)
Auditing `docs/research/Root Custody Recovery UX.md` against `E-RCR-FSM-CUSTODY-PORT`, `E-RCR-FSM-KEY-COMMITMENT`, `E-RCR-FSM-IDENTITY-STAGE`, and `E-RCR-FSM-CHAIN-QUORUM` exposes **five concrete gaps** in the draft that this state machine closes:
1. **Unbound vs. unreachable quorum conflation:** The draft assumed `"No on-chain binding found yet"` is trivially observable without noting the `Base` `fanout.rs` `InsufficientReachableAgreement` collapse or the mandatory `Chain_PQ` `< 4 KiB` `is_inclusion == false` proof.
2. **Missing `> 256` envelope overflow handling:** The draft cited `MAX_CUSTODY_RECOVERY_ENVELOPES = 256` but proposed no mechanism for accounts holding `> 256` entitlements.
3. **Underspecified `ExplicitRotation` authority guard:** The draft suggested presenting `ExplicitRotation` as a generic mismatch choice, without verifying that (a) the recovered `holder_seed` MUST still derive the currently active on-chain `ML-DSA-87` `previous_commitment` to produce a valid `RotationGuardedMlDsa87` self-signature, and (b) stale backups whose `ML-DSA-87` anchor was ALREADY rotated away on-chain cannot legally execute `ExplicitRotation` and must fail closed.
4. **Omitted crash-recovery reconciliation (`XA-03`, `SI-15`):** `RecoverRootFromHolderSeed` is `Compensable` (`MayFollowProvisionalEffect`); the draft omitted resuming an interrupted recovery via `reconcile_custody` (`ResumeByKey` + `RootRecoveryReconcileExpectation`).
5. **Omitted `LC-13` self-lockout guard & stolen-root-seed boundary:** Post-recovery device revocation must refuse revoking the last active `ControlBranch` signer (`ChainAccountStateView` invariant) and must honestly disclose `PCN-KEY-CUSTODY` limits if a stolen old `Root` device could have leaked `holder_seed`.

---

## 4. Complete Fail-Closed Fresh-Profile Restore State Machine

### 4.1 State-Transition Diagram

```mermaid
stateDiagram-v2
    [*] --> S0_PROFILE_GATE
    S0_PROFILE_GATE --> S_CACHE_ONLY_BYPASS: "cache_only_mode == true (SI-20)"
    S0_PROFILE_GATE --> S_ACTIVE_BOOT: "existing Root custody healthy (SI-14)"
    S0_PROFILE_GATE --> S9_RECONCILE_CRASH: "unsettled RecoverRoot lease (SI-15, XA-03)"
    S0_PROFILE_GATE --> S_ERR_READER_REFUSED: "DeviceRole == Reader + Root restore (IW-04, IW-05)"
    S0_PROFILE_GATE --> S1_TWO_BRANCH_GATE: "fresh Root profile (zero custody blobs)"

    S1_TWO_BRANCH_GATE --> S_CREATE_NEW_ROOT: "user selects Create new identity"
    S1_TWO_BRANCH_GATE --> S2_ARTIFACT_INTAKE: "user selects Restore existing identity"

    S2_ARTIFACT_INTAKE --> S_ERR_ARTIFACT_INVALID: "malformed/oversized/unknown version (XA-01)"
    S2_ARTIFACT_INTAKE --> S_ERR_DECRYPT_FAILED: "wrong passphrase / AEAD auth failure"
    S2_ARTIFACT_INTAKE --> S3_DERIVE_CHECK_AAD: "holder_seed materialized into SecretWrapper"

    S3_DERIVE_CHECK_AAD --> S_ERR_METADATA_MISMATCH: "derived triple != AAD or wrong CAIP-2 network"
    S3_DERIVE_CHECK_AAD --> S4_QUORUM_PREFLIGHT: "AAD match (or verified checksummed offline kit)"

    S4_QUORUM_PREFLIGHT --> S_ERR_QUORUM_UNREACHABLE: "<3 endpoints or <2 agreeing (XA-06)"
    S4_QUORUM_PREFLIGHT --> S_ERR_QUORUM_DIVERGENT: "divergent state / header fork / invalid Chain_PQ proof"
    S4_QUORUM_PREFLIGHT --> S_ERR_QUORUM_STALE_CLOCK: "age > tau_soft or backward clock regression"
    S4_QUORUM_PREFLIGHT --> S_ERR_QUORUM_REORG: "reorg persists past XA-10 retry ceiling"
    S4_QUORUM_PREFLIGHT --> S_ERR_ONCHAIN_MISMATCH: "on-chain account exists, bindings diverge"
    S4_QUORUM_PREFLIGHT --> S4B_PRE_BINDING_GATE: "2-of-3 fresh quorum confirms Unbound"
    S4_QUORUM_PREFLIGHT --> S5_MODE_PRESENCE_GATE: "2-of-3 fresh quorum confirms exact active match"

    S4B_PRE_BINDING_GATE --> S_ERR_BOUND_MISSING_ONCHAIN: "AAD says BoundAtExport -> hard refusal"
    S4B_PRE_BINDING_GATE --> S5_MODE_PRESENCE_GATE: "UnboundAtExport + explicit high-friction confirm"
    S4B_PRE_BINDING_GATE --> S_ABORTED_CLEAN: "user aborts / checks network"

    S_ERR_ONCHAIN_MISMATCH --> S5B_EXPLICIT_ROTATION: "derived ML-DSA-87 == on-chain pq_anchor + user opts Rotate"
    S_ERR_ONCHAIN_MISMATCH --> S_ABORTED_CLEAN: "on-chain pq_anchor already rotated away or user aborts"

    S5_MODE_PRESENCE_GATE --> S_ABORTED_CLEAN: "XA-02 local presence denied or cancelled"
    S5_MODE_PRESENCE_GATE --> S5B_EXPLICIT_ROTATION: "XA-02 confirmed + ExplicitRotation selected"
    S5_MODE_PRESENCE_GATE --> S6_FETCH_ENVELOPES: "XA-02 confirmed + PreserveBindings selected"

    S5B_EXPLICIT_ROTATION --> S_ERR_ROTATION_REFUSED: "non-ML-DSA-87, non-RotationGuarded, or tx failed"
    S5B_EXPLICIT_ROTATION --> S6_FETCH_ENVELOPES: "RotatePqKeyCommitment settled on 2-of-3 quorum"

    S6_FETCH_ENVELOPES --> S7_COMMIT_ROOT_RECOVERY: "envelopes[0..min(N,256)] verified, overflow queued"
    S7_COMMIT_ROOT_RECOVERY --> S_ERR_CUSTODY_REFUSED: "ValueRefusal / PreEffectFailure (unconsumed moved back)"
    S7_COMMIT_ROOT_RECOVERY --> S9_RECONCILE_CRASH: "AmbiguousInFlightFailure / crash mid-write"
    S7_COMMIT_ROOT_RECOVERY --> S8_POST_RECOVERY: "RecoverRootFromHolderSeed Ok (seed copy zeroized)"

    S9_RECONCILE_CRASH --> S8_POST_RECOVERY: "reconcile_custody ReconciledCommit / AlreadySettledReplay"
    S9_RECONCILE_CRASH --> S_ERR_ESCALATE_OPERATOR: "UnresolvableInFlight / PrincipalOrAnchorMismatch"

    S8_POST_RECOVERY --> S_RECOVERED_READY: "backfill >256 queued, re-backup if rotated, LC-13 audit done"
```

### 4.2 Exhaustive Fail-Closed State-Transition Table

| State | Event / Trigger | Preconditions & Guards | Next State | Custody / Chain / Memory Effects | User-Facing Action & Invariant Enforced |
| --- | --- | --- | --- | --- | --- |
| `S0_PROFILE_GATE` | Startup / `identity restore` | `cache_only_mode == true` (`SI-20`) | `S_CACHE_ONLY_BYPASS` | Zero identity, zero custody, zero network | Show zero recovery UX (`R-ONBOARDING-CACHE-ONLY`) |
| `S0_PROFILE_GATE` | Startup / `identity restore` | `device_role == DeviceRole::Reader` and `Root` restore requested | `S_ERR_READER_REFUSED` | Zero prompt, zero decrypt, zero writes | Hard refuse before passphrase; direct to `Q17g` pairing or `ChainHistoryEnvelopeRecovery` (`IW-04`, `IW-05`) |
| `S0_PROFILE_GATE` | Startup | Active healthy `Root` custody blobs present (`SI-14`) | `S_ACTIVE_BOOT` | Preserve existing blobs untouched | Normal boot; explicit restore requires deliberate re-verify / purge flow (`RootRecoveryBindingMismatch` guard) |
| `S0_PROFILE_GATE` | Startup / resume | Unsettled `RecoverRootFromHolderSeed` idempotency lease in `idempotency-store-port` | `S9_RECONCILE_CRASH` | Reclaim lease via `FencingToken` (`XA-03`) | Resume without duplicating identity (`SI-15`, `XA-03`) |
| `S0_PROFILE_GATE` | Startup (default mode) | Clean fresh `Root` profile (zero custody blobs) | `S1_TWO_BRANCH_GATE` | Zero keys generated yet | Explicit two-branch choice: *Create new identity* vs. *Restore existing identity* (`R-NO-SILENT-FORK`) |
| `S1_TWO_BRANCH_GATE` | User clicks *Create* or *Restore* | Explicit user selection (no silent fallback from Restore to Create) | `S_CREATE_NEW_ROOT` or `S2_ARTIFACT_INTAKE` | Zero side effects on branch choice | Prevents accidental silent new-principal creation on wiped profiles (`IW-05`) |
| `S2_ARTIFACT_INTAKE` | Recovery file / kit submitted | Bounded untrusted parse (`XA-01`); `XA-02` hidden-echo passphrase prompt (never CLI arg `CR-07`) | `S3_DERIVE_CHECK_AAD` (ok) or `S_ERR_ARTIFACT_INVALID` / `S_ERR_DECRYPT_FAILED` | Materialize `holder_seed` (+ optional `publisher_derivation_seed`) in `SecretWrapper`; zeroize on error | Reject malformed/oversized/unknown-version bundles or wrong passphrase with retry/abort only (never auto-create) |
| `S3_DERIVE_CHECK_AAD` | Local deterministic derivation | Derive `(principal_id, handshake_commitment, pq_anchor_commitment)` + expected envelope PKs via `CT-KEY-COMMIT-V1`; compare against bundle AAD (`principal_id`, `handshake_commitment`, `pq_anchor_commitment`, `signing_scheme`, `caip2_chain_id`, allowing `B_freeze` `Base -> Chain_PQ` `pq_anchor_commitment` mapping) | `S4_QUORUM_PREFLIGHT` (match or verified-checksum metadata-less kit) or `S_ERR_METADATA_MISMATCH` | Pure in-memory derivation; zero custody writes; zeroize secrets on mismatch | Fail closed naming mismatched field(s) with zero secret bytes (`R-NO-SILENT-FORK`, `CR-07`, `XA-04`) |
| `S4_QUORUM_PREFLIGHT` | `read_quorum_view` (`XA-06`) | `>= 3` configured endpoints; `>= 2` agree at common canonical `SettlementReference` (`Hard` on `Chain_PQ`, `Soft`/`Hard` on `Base`); `age <= τ_soft` via `clock-port`; non-regressing clock; `< 4 KiB` `CT-JMT-512` + `receipts_root_64B` proofs on `Chain_PQ` | `S5_MODE_PRESENCE_GATE` (active exact match) / `S4B_PRE_BINDING_GATE` (quorum-confirmed unbound) / `S_ERR_ONCHAIN_MISMATCH` / `S_ERR_QUORUM_*` | Read-only quorum query; zero custody writes; zero chain mutations; zeroize secrets on terminal abort | Tolerate 1 unreachable or lagging node (`XA-06`); fail closed on `< 2` agreeing, divergence, invalid proof, `> τ_soft`, clock regression, or persistent reorg |
| `S4B_PRE_BINDING_GATE` | Quorum confirms account `Unbound` | Check bundle AAD `binding_status_at_backup` and `caip2_chain_id`: reject `BoundAtExport` unconditionally; for `UnboundAtExport` (or metadata-less kit with extra network confirm), require high-friction explicit confirmation (default = Abort) + `XA-02` presence | `S5_MODE_PRESENCE_GATE` (`PendingInitialBind`) or `S_ERR_BOUND_MISSING_ONCHAIN` or `S_ABORTED_CLEAN` | Zero custody writes until explicit confirm; zeroize on abort/refusal | Prevents wrong-network or typo silent fork while allowing legitimate pre-binding restore (`I-PRE-BINDING-AND-OFFLINE`, `R-NO-SILENT-FORK`) |
| `S5_MODE_PRESENCE_GATE` | Mode selection & `XA-02` confirm | Display verified summary (`principal_id`, signer count, envelope suites, entitlement count, `Root` OS keystore warning); require daemon-owned `XA-02` local presence | `S6_FETCH_ENVELOPES` (`PreserveBindings`) or `S5B_EXPLICIT_ROTATION` (`ExplicitRotation`) or `S_ABORTED_CLEAN` | Zero custody writes until `XA-02` granted | Blocks same-user IPC or npm lifecycle scripts from triggering restore (`ST-05`, `XA-02`, `XA-09`) |
| `S5B_EXPLICIT_ROTATION` | User opts intentional rotation | Enforce `signing_scheme == MlDsa87` (`has_pq_rotation_and_migration_authority()`) AND `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`; verify derived `ML-DSA-87` key matches active on-chain `previous_commitment`; fetch `explicit_rotation_nonce >= 1`; submit `IIdentityStagePort::RotatePqKeyCommitment` and await 2-of-3 quorum settlement | `S6_FETCH_ENVELOPES` (settled) or `S_ERR_ROTATION_REFUSED` (failed / non-`ML-DSA-87` / stale backup) | On-chain rotation settles BEFORE local custody write; zero local custody write if on-chain tx fails; deterministic `derivation_generation + 1` ensures crash safety | Enforces `LC-01`, `IW-05`, `X33` (`RotationCounter`, zero `secp256k1` authority) without local/on-chain split brain |
| `S6_FETCH_ENVELOPES` | Archive `E_n` retrieval | Enumerate active entitlements at verified quorum reference; fetch `E[0..min(N,256)]` via `read_quorum_view(ArchiveEnvelopeRecovery)` (verifying `recorded_envelope_digest`, `Chain_PQ` `< 4 KiB` `tx_envelope_inclusion_proof_bytes`, recipient-delivery-only algebras covered by `target_envelope_algebras`); enqueue `E[256..N]` into durable Phase 2 backfill queue | `S7_COMMIT_ROOT_RECOVERY` | Read-only archive reads; zero `Q17g` pairwise envelopes admitted | Satisfies `MAX_CUSTODY_RECOVERY_ENVELOPES = 256` with zero `custody-port` churn (`R-PORT-COMPAT`, `CD-04`) |
| `S7_COMMIT_ROOT_RECOVERY` | `ICustodyPort::invoke` (`RecoverRootFromHolderSeed`) | `DeviceRole::Root`, `Compensable` (`MayFollowProvisionalEffect`), `ExecutionStageIdempotencyKey`, wired finalizer + compensation, `chain_recovered_envelopes.len() <= 256` | `S8_POST_RECOVERY` (Ok) / `S_ERR_CUSTODY_REFUSED` (`ValueRefusal`/`PreEffectFailure`) / `S9_RECONCILE_CRASH` (`AmbiguousInFlightFailure`) | Rebuilds `Root` blobs + first `<= 256` envelopes atomically; recovers unconsumed `SecretWrapper`s by move on pre-effect refusal; zeroizes workflow copy of `holder_seed` immediately on completion (`CR-07`) | Exact compliance with committed `custody-port` contract (`R-PORT-COMPAT`, `IW-05`) |
| `S9_RECONCILE_CRASH` | `reconcile_custody` (`ResumeByKey`) | Reclaim lapsed lease with monotonic `FencingToken`; verify `RootRecoveryReconcileExpectation` against output before settling `OutputProducts` | `S8_POST_RECOVERY` (`ReconciledCommit` / `AlreadySettledReplay`) or `S_ERR_ESCALATE_OPERATOR` (`UnresolvableInFlight`) | Never duplicates identity or accepts drifted principal/anchor (`RecoveryPrincipalOrAnchorMismatch`) | Idempotent crash recovery (`SI-15`, `XA-03`) |
| `S8_POST_RECOVERY` | Post-commit orchestration | (a) Start durable `PersistEntitlementEnvelope` backfill for `E[256..N]` (+ `CD-04` lazy fallback); (b) if `ExplicitRotation`, prompt updated bundle export; (c) audit active `ChainAccountStateView::device_signers` for stale/lost devices (`LC-13` revocation with last-`ControlBranch` self-lockout guard); (d) if `PendingInitialBind`, queue `IW-03` `BindIdentity` + `RegisterEnvelopeKeys` | `S_RECOVERED_READY` | Persists overflow envelopes; submits optional `XA-02`-gated `RevokeDevice` signed intents (`IntentNonce`, `X33`) | Closes `> 256` entitlements, post-rotation backup freshness, and lost-device revocation (`LC-13`, `EC-04`, `CD-04`) |

---

## 5. Deep Specification of the Eight Required Dimensions

### 5.1 Two-Branch Fresh-Profile Gate & Lifecycle Isolation
- **`PCN-CACHE-ONLY-MODE` (`SI-20`):** Checked first in `S0_PROFILE_GATE`. Creates zero chain identity, zero custody records, and displays zero create/restore prompts.
- **Populated-profile preservation (`SI-14`):** Reinstalls over existing healthy `Root` custody bypass `S1_TWO_BRANCH_GATE` completely. If a user intentionally invokes restore on an already-populated `Root` profile, `ICustodyPort` (`PreserveBindings`) enforces `CustodyRefusalDetail::RootRecoveryBindingMismatch` whenever `expected_principal` or `holder_seed_fingerprint` conflicts (`E-RCR-FSM-CUSTODY-PORT`), forcing an explicit `XA-02`-gated wipe/purge (`PurgeRevokedDeviceCustody`) before restoring a different identity.
- **Fresh `Root` profile two-branch gate (`S1_TWO_BRANCH_GATE`):** Presents two co-equal, plain-language choices (*"Create new local identity"* vs. *"Restore existing identity"*). Critically, aborting or failing anywhere inside `S2`–`S7` MUST return strictly to `S1_TWO_BRANCH_GATE` (or exit cleanly) and MUST NEVER auto-transition to `S_CREATE_NEW_ROOT`.

### 5.2 Derived Commitments vs. Bundle AAD Metadata Mismatch (`S3`)
- Before any quorum RPC or custody write, the workflow computes in memory from the decrypted `holder_seed`:
  1. `derived_principal`: chain-form-matched `PrincipalId` (`EvmBytes20` on `Base`; `ProtocolBytes64` on `Chain_PQ`, `LC04`).
  2. `derived_handshake_commitment`: `cSHAKE256-512` over `b"CT-KEY-COMMIT-V1" || u16be(scheme_id) || u32be(|pk|) || pk` (`E-RCR-FSM-KEY-COMMITMENT`).
  3. `derived_pq_anchor_commitment`: `ML-DSA-87` `CT-KEY-COMMIT-V1` commitment (`InitialMlDsa87Anchor`, or active generation commitment).
  4. Expected recipient envelope public keys for each algebra in `target_envelope_algebras`.
- **Authenticated bundle AAD checks (primary bundle from Step 3):**
  - Verifies exact byte equality across `principal_id`, `principal_id_form`, `signing_scheme`, `handshake_commitment`, `pq_anchor_commitment`, and `caip2_chain_id`.
  - **Stage-1 `Base` -> Stage-2 `Chain_PQ` `B_freeze` continuity exception:** When restoring a Stage-1 `Base` bundle (`eip155:8453`, `EvmBytes20`) onto a post-cutover Stage-2 `Chain_PQ` profile (`chainpq:<id>`, `ProtocolBytes64`), the workflow verifies that `derived_base_principal == bundle.principal_id` AND `derived_pq_anchor_commitment == bundle.pq_anchor_commitment`, then derives the `Chain_PQ` 64-byte principal from `derived_pq_anchor_commitment` (`BFreezeContinuityPosture::ImportedHardBFreezeSnapshot`, `LC09`, `S43`) and verifies that `Chain_PQ` account via 2-of-3 quorum!
  - Any disagreement halts immediately in `S_ERR_METADATA_MISMATCH`, zeroizes `holder_seed` in memory, and emits secret-free field-mismatch diagnostics (`CR-07`, `XA-04`).
- **Metadata-less offline kit edge case (cross-referenced with Step 4):** If an optional checksummed offline kit carries only raw `holder_seed` without authenticated `(principal_id, pq_anchor_commitment, caip2_chain_id)` metadata, `S3` cannot perform AAD cross-checking and sets `has_aad_metadata = false`, making `S4_QUORUM_PREFLIGHT` + heightened `S4B_PRE_BINDING_GATE` network confirmation mandatory.

### 5.3 Complete 2-of-3 `chain-port` Quorum Decision Matrix (`XA-06`)

Grounded directly in `E-RCR-FSM-CHAIN-QUORUM` (`packages/chain-port/src/quorum_view/{mod.rs, fanout_head.rs, fanout.rs}` and `error/mod.rs`):

| Quorum Scenario | `chain-port/quorum_view` Outcome & Error Kind | Restore State-Machine Decision | Custody Writes | User Action / Recovery (`XA-04`) |
| --- | --- | --- | --- | --- |
| **Q1a. Active exact match** (`>= 2` of `>= 3` agree at common ref, `age <= τ_soft`, valid `< 4 KiB` `Chain_PQ` proofs; on-chain `(principal, handshake_key, pq_anchor)` == derived) | `Ok(ReadQuorumViewSuccessReturn)` (`agreeing_ordinals.len() >= 2`) | **PROCEED** -> `S5_MODE_PRESENCE_GATE` | Permitted only after `XA-02` presence | Show verified principal, signer count, suites, entitlement count; default `PreserveBindings` (optional `ExplicitRotation`) |
| **Q1b. Active account exists, commitments diverge** (same `principal_id`, differing `primary_handshake_key` or `pq_key_commitment`) | `Ok(ReadQuorumViewSuccessReturn)` with field diff | **FAIL CLOSED** -> `S_ERR_ONCHAIN_MISMATCH` | **Zero** | Show exact non-secret commitment diff. If derived `ML-DSA-87` key still equals on-chain `pq_key_commitment` (only handshake key drifted), permit user-opted `ExplicitRotation` or abort; if on-chain `pq_key_commitment` already rotated away, **HARD REFUSAL** (stale backup — cannot sign `RotationGuardedMlDsa87`) |
| **Q2. 1-of-3 timeout/unreachable OR 1-of-3 stale/lagging** (`2` endpoints agree identically at common ref within `τ_soft` + valid proofs; 3rd is `TransportUnreachable` or `LaggingBehindReference`) | `Ok(ReadQuorumViewSuccessReturn)` (3rd endpoint recorded in `endpoint_observations`) | **PROCEED** identically to Q1a/Q1b/Q7 (`XA-06`) | Permitted only after `XA-02` presence | Surface non-blocking degraded-node notice in diagnostics (`RO-05`); never deny restore for 1 lagging/unreachable node |
| **Q3. Unreachable quorum** (`< 3` configured endpoints, OR `0` or `1` reachable, OR `2+` lagging leaving `< 2` agreeing) | `Err(QuorumViewError::Chain)` -> `ChainQuorumFailureKind::InsufficientReachableAgreement` (`PreEffectFailure` or `ValueRefusal`) | **FAIL CLOSED** -> `S_ERR_QUORUM_UNREACHABLE` | **Zero** | Block restore (zero offline silent restore under `R-NO-SILENT-FORK`); retry with bounded `XA-10` backoff or repair RPC endpoints (`RefreshHealthyQuorumEndpoints`) |
| **Q4. Divergent state at same reference / header fork / mixed `Ok`+refusal / invalid `Chain_PQ` `< 4 KiB` proof** | `Err(QuorumViewError::Chain)` -> `DivergentStateAtReference` or `InvalidProofAgainstHeader` (fails closed even if 2 agree and 1 dissents!) | **HARD SECURITY HALT** -> `S_ERR_QUORUM_DIVERGENT` | **Zero** | Alert on equivocating/unproved RPC endpoints (`EscalateDivergentOrUnprovedQuorum`); zero "pick majority" bypass (`XA-04`, `XA-06`) |
| **Q5. View older than `τ_soft` OR backward wall-clock regression** | `Err(QuorumViewError::Chain)` -> `StaleBeyondTauSoft` (sub-second overruns rounded up) OR `QuorumViewError::BackwardClockRegression` | **FAIL CLOSED** -> `S_ERR_QUORUM_STALE_CLOCK` | **Zero** | Refuse stale ledger state during sequencer/RPC stall (`XA-06`, `ST-08`); instruct user to sync system clock / refresh endpoints (`RefreshHealthyQuorumEndpoints`) |
| **Q6. Reorganization supersession OR insufficient settlement tier** | `Err(QuorumViewError::Chain)` -> `ReferenceSupersededByReorg` or `InsufficientSettlementTier` | **BOUNDED RETRY** with fresh `DiscoverCommonHead` up to `XA-10` ceiling -> else **FAIL CLOSED** -> `S_ERR_QUORUM_REORG` | **Zero** | Target `Hard` on `Chain_PQ` (`~1.5–2.0 s`), `Soft`/`Hard` on `Base`; surface `RefreshHealthyQuorumEndpoints` / `AwaitRequiredSettlementFinality` if persistent |
| **Q7. Quorum-confirmed `Unbound`** (`>= 2` of `>= 3` fresh nodes agree account has no on-chain binding: `Chain_PQ` `CtJmtStateProofPacket { is_inclusion: false }`; `Base` via additive `Unbound` arm per Section 3.2) | `Ok(...)` proving non-existence at fresh canonical `SettlementReference` | **GATE** -> `S4B_PRE_BINDING_GATE` | **Zero** until `S4B` + `XA-02` pass | Apply pre-binding verification matrix (Section 5.4); reject `BoundAtExport` bundles unconditionally |

### 5.4 Pre-Binding Backup & Unreachable-Quorum Rules (`I-PRE-BINDING-AND-OFFLINE`)
Resolving `I-PRE-BINDING-AND-OFFLINE` strictly under `R-NO-SILENT-FORK`:
1. **Unreachable Quorum = Hard Block (Never Confused with Pre-Binding):**
   - Because `R-NO-SILENT-FORK` normatively requires verifying derived commitments against expected metadata **and** 2-of-3 quorum ledger state before custody writes (`IW-05`, `XA-06`), an unreachable, stale, or divergent quorum MUST **always fail closed** with zero custody writes and zero "skip quorum / restore offline" button (`ST-08`, `XA-04`).
   - Any future air-gapped cold-restore override would weaken `R-NO-SILENT-FORK` and is therefore excluded unless the owner explicitly amends `R-NO-SILENT-FORK` (recorded as `X-RCR-FSM-OFFLINE-BYPASS`).
2. **Pre-Binding Backup Verification Matrix (Only After Quorum-Confirmed `Unbound` in Q7):**
   - Primary `.ctrecovery.json` bundles MUST bind two additional cleartext fields into AEAD AAD (informing Step 3): `caip2_chain_id` (e.g., `eip155:8453` or `chainpq:<id>`) and `binding_status_at_backup` (`"unbound_at_export"` vs. `"bound_at_export"`).
   - **Case P1 (`caip2_chain_id` mismatch, excluding valid `B_freeze` `Base -> Chain_PQ` cutover):** **HARD REFUSAL** (`S_ERR_METADATA_MISMATCH`) before quorum — zero custody writes.
   - **Case P2 (AAD says `bound_at_export`, quorum confirms `Unbound`):** **HARD REFUSAL** (`S_ERR_BOUND_MISSING_ONCHAIN`) — an identity that was already bound on `<caip2_chain_id>` cannot legitimately disappear from that chain's canonical state; indicates wrong RPC network, testnet/mainnet mix-up, or chain reset. Zero custody writes.
   - **Case P3 (AAD says `unbound_at_export` + matching `caip2_chain_id` + quorum confirms `Unbound`):** Present explicit **high-friction confirmation screen** (default focus on **Cancel / Check Network**): display derived `principal_id` + `pq_anchor_commitment` fingerprint, active `caip2_chain_id`, verified quorum block height, and explicit warning that zero on-chain bindings or entitlements exist on this network. Require explicit affirmative confirmation + `XA-02` daemon local presence, then invoke `RecoverRootFromHolderSeed(PreserveBindings, chain_recovered_envelopes: [])` and mark `PendingInitialBind`.
   - **Case P4 (Metadata-less checksummed offline kit + quorum confirms `Unbound`):** Same as P3 **plus** mandatory typed confirmation of the target network name (`caip2_chain_id`) and explicit acknowledgment that zero entitlements were found, because no AAD guards against wrong-network restore.

### 5.5 `PreserveBindings` vs. `ExplicitRotation` (`ML-DSA-87`, `LC-01`, `IW-05`)
Grounded in `E-RCR-FSM-CUSTODY-PORT`, `E-RCR-FSM-KEY-COMMITMENT`, and `E-RCR-FSM-IDENTITY-STAGE`:
- **`CustodyRecoveryMode::PreserveBindings`:**
  - Default mode for normal device migration/reinstall when derived keys match on-chain `ChainAccountStateView` (or confirmed pre-binding).
  - Keeps `PrincipalId`, `HandshakeKeyCommitment`, and `PqKeyCommitment` unchanged; re-derives recipient envelope keys (`target_envelope_algebras`) and restores `E_n` envelopes.
- **`CustodyRecoveryMode::ExplicitRotation`:**
  - Strictly opt-in (for suspected old-device compromise or intentional PQ key rotation); NEVER triggered automatically on mismatch.
  - **Cryptographic & Contract Guards Enforced:**
    1. `signing_scheme == SignatureSchemeId::MlDsa87` (`has_pq_rotation_and_migration_authority() == true`; zero `secp256k1`, `Ed25519`, or `ML-DSA-65` rotation authority, `X33`).
    2. `expected_pq_anchor_commitment.form_descriptor() == PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87` (`7_553` B encoded).
    3. Authority continuity check: the `ML-DSA-87` key derived from `holder_seed` MUST match the currently active on-chain `ChainAccountStateView::pq_key_commitment` (`previous_commitment`); otherwise fail closed (stale backup cannot authorize rotation).
    4. Fresh target key & monotonic counter: derive next-generation `ML-DSA-87` key (`new_commitment != previous_commitment`, deterministic `derivation_generation + 1` for crash resumability), read on-chain `explicit_rotation_nonce >= 1` (`ReplayKeyingModeIdentifier::RotationCounter`), and generate the `4_627` B `ML-DSA-87` self-signature (`2_592` B authorizing PK).
  - **Saga Ordering (`XA-03`):** Submit `IIdentityStagePort::RotatePqKeyCommitment` on-chain and verify settlement via 2-of-3 quorum BEFORE committing local `RecoverRootFromHolderSeed(ExplicitRotation)`. If on-chain rotation fails/expires, zero local custody is written; if the process crashes after on-chain settlement, `reconcile_custody` (`ResumeByKey` + `RootRecoveryReconcileExpectation`) or re-running recovery with the settled rotation receipt completes cleanly. Immediately after commit, prompt the user to export an updated recovery bundle reflecting the rotated `pq_key_commitment` / `derivation_generation`.
  - Preserves `PrincipalId` and all held bearer `Entitlement`s without re-delivery (`IW-05`, `IW-06`, `blockchain.md`).

### 5.6 Handling `chain_recovered_envelopes > MAX_CUSTODY_RECOVERY_ENVELOPES (256)`
Grounded in `E-RCR-FSM-CUSTODY-PORT` (`port/mod.rs`, `project_input_form.rs:440`):
- Calling `RecoverRootFromHolderSeed` with `> 256` envelopes fails closed with `CustodyRefusalDetail::ReceiptFormRefusal` (`Input(OnChainBindingExpectation)`).
- **Selected Zero-Churn Two-Phase Architecture (`R-PORT-COMPAT`):**
  1. **Phase 1 (Atomic Root Recovery — `0..min(N, 256)`):** Deterministically sort active archived envelopes (prioritizing any pinned/workspace project entitlements first, then ascending `(entitlement_contract, entitlement_id, interval_index)`). Verify each envelope's `recorded_envelope_digest`, `Chain_PQ` `< 4 KiB` `tx_envelope_inclusion_proof_bytes` (when on `Chain_PQ`), and non-pairwise `RecipientEnvelopeAlgebra` coverage inside `target_envelope_algebras`. Invoke `ICustodyPort::invoke(RecoverRootFromHolderSeed)` **exactly once** with `E[0..min(N, 256)]`. Immediately zeroize the workflow's transient copy of `holder_seed` upon `Ok(...)` (`CR-07`).
  2. **Phase 2 (Durable Overflow Backfill — `256..N`):** Enqueue remaining envelopes `E[256..N]` into a checkpointed, restartable `plan-orchestrator` job that fetches each envelope via `read_quorum_view(ArchiveEnvelopeRecovery)` and persists it via `ICustodyPort::invoke(PersistEntitlementEnvelope)` under its own deterministic `ExecutionStageIdempotencyKey` (`Compensable`, `PreEffectOnly`). Progress (`"Restored K of N entitlement envelopes"`) is observable across CLI/Tauri/VS Code (`RO-05`).
  3. **Phase 3 (On-Demand Lazy Fallback — `CD-04`, `IW-05`):** Because `Root` custody and all `RecipientEnvelopeSecret` keys are already committed in Phase 1, the profile is immediately usable even while Phase 2 backfills or if the network drops mid-backfill. Accessing any not-yet-persisted entitlement yields `MissingCustodiedEntitlementEnvelope`, which automatically triggers `IdentityRecoveryMode::ChainHistoryEnvelopeRecovery` (`RecoverArchiveEnvelope` + `PersistEntitlementEnvelope`).
- **Why alternatives are rejected:** Enlarging `MAX_CUSTODY_RECOVERY_ENVELOPES` breaks `R-PORT-COMPAT` and still imposes an arbitrary fixed cap; calling `RecoverRootFromHolderSeed` in a loop keeps `holder_seed` live across batches and redundantly re-writes root key blobs (`X-RCR-FSM-LOOP-RECOVER-ROOT`).

### 5.7 Refusing `Root` Restore on a `DeviceRole::Reader` Profile (`IW-04`, `IW-05`)
Three independent fail-closed layers enforce strict role confinement:
1. **Layer 1 (Workflow / UI Pre-Gate in `S0_PROFILE_GATE`):** Detect `DeviceRole::Reader` before prompting for any passphrase or opening any recovery artifact. Fail closed immediately with secret-free actionable guidance (`XA-04`): explain that `holder_seed` is strictly confined to `Root` profiles and direct the user to either pair this `Reader` from an active `Root` device (`CoordinateQ17gPairing`) or create an explicitly separate `Root` profile. Never offer silent in-place `Reader -> Root` promotion.
2. **Layer 2 (`identity-stage-port` Admission):** `IdentityStagePlanParameters::try_new` rejects `RecoverIdentity` with `PreservePrincipalFromRootSeed` or `ExplicitBindingRotation` on `IdentityDeviceRole::Reader` (`IdentityStageDeclarationError::RootDeviceRoleRequired`).
3. **Layer 3 (`custody-port` Contract):** `CustodyStagePlanParams::try_new` rejects `Reader` + `RecoverRootFromHolderSeed` (`RootOnlyOperationRefusedOnReader`), and `CustodyFamilyInput::project_input_form` rejects `Reader` with `CustodyRefusalDetail::RoleConfinementViolation` (`ValueRefusal`, returning unconsumed `SecretWrapper`s by move for immediate zeroization).
- **Legitimate `Reader` Recovery Path:** A `Reader` missing local envelopes invokes `IdentityRecoveryMode::ChainHistoryEnvelopeRecovery` (`requires_root_device_role() == false`), recovering `E_n` using its synced `RecipientEnvelopeSecret`s without ever touching `holder_seed`.

### 5.8 Post-Recovery Stale / Lost Device Signer Revocation Prompt (`LC-13`)
Grounded in `E-RCR-FSM-CHAIN-QUORUM` (`ChainAccountStateView::device_signers`), `E-RCR-FSM-IDENTITY-STAGE` (`RevokeDevice`, `PurgeRevokedDeviceLocalState`), and `E-RCR-FSM-NIST-800-57-R5`:
1. **Audit Input:** Reuse the 2-of-3 quorum-verified `ChainAccountStateView::device_signers` (`1..=64` entries) obtained in `S4_QUORUM_PREFLIGHT`. Filter for `is_currently_active() == true` signers other than the newly recovered `Root` device's active signer.
2. **Guided Post-Recovery Prompt (`S8_POST_RECOVERY`):** If `>= 1` other active device signers exist, present an explicit audit table showing non-secret metadata per signer: role (`Root`/`Reader`), `scheme_id`, short `handshake_key_commitment` fingerprint, `admitted_at_unix_seconds`, and `ControlBranch` / `has_pq_rotation_authority` flags.
   - Distinguish two user intents: *"Adding a new Root device (keep existing devices)"* vs. *"Replacing a lost, wiped, or stolen device (revoke old signer(s))"*.
3. **Self-Lockout Guard (`ChainAccountStateView` Invariant):** Before permitting revocation of any `ControlBranch` signer, verify that this newly recovered `Root` device holds an active on-chain `ControlBranch` signer (executing `ProvisionDeviceAndEnvelopeSecrets` + `AdmitDevice` first if per-device signers are distinct). Hard-refuse any revocation selection that would reduce active `ControlBranch` signers below `1`.
4. **Execution & Conforming-Client Effect (`LC-13`, `EC-04`):** Each revocation requires `XA-02` daemon local-presence confirmation and submits `IIdentityStagePort::RevokeDevice` (`SignedIntentProduct` with explicit `IntentNonce`, `X33`) via `PaymasterSponsored`, `RelayerSubmitted`, or `SelfFunded`. Once settled, any revoked device's next `EC-04` attempt returns `AuthorizationDenialReason::HandshakeKeyNotAdmitted` and triggers `PurgeRevokedDeviceLocalState` (`PurgeRevokedDeviceCustody`, erasing `PersistedEnvelopes` and `RecipientEnvelopeSecrets`).
5. **Honest Compromise Boundary (`PCN-KEY-CUSTODY`, `P-HOLDER-LIABILITY`):** If the user indicates a **stolen/compromised `Root`** device (not just a `Reader` or wiped disk), explicitly warn that revoking its device signer blocks its future `EC-04` authorizations, **but** if the attacker extracted `holder_seed`, signer revocation alone cannot secure `holder_seed` — recommend immediate `ExplicitRotation` (`RotatePqKeyCommitment`) and migration to a fresh principal for high-value future assets.

---

## 6. Threat Model for Fresh-Profile `Root` Restore

| Threat ID | Adversary / Failure Scenario | Target Invariant | State-Machine Control | Residual / Honesty Bound |
| --- | --- | --- | --- | --- |
| `TM-01` | User clicks through fresh-profile install on wiped laptop and silently generates a new principal | `R-NO-SILENT-FORK`, `IW-05` | `S1_TWO_BRANCH_GATE` explicit choice; restore errors never fall back to `S_CREATE_NEW_ROOT`; `S3` AAD + `S4` quorum check before custody write | None (closed by construction) |
| `TM-02` | Tampered recovery bundle header pointing `principal_id` at victim or wrong account | `R-NO-SILENT-FORK`, `XA-01` | All identity/network metadata authenticated as AEAD AAD + re-derived in `S3_DERIVE_CHECK_AAD` (`CT-KEY-COMMIT-V1`) before quorum or custody write | Metadata-less offline kits rely on `S4` quorum + `S4B` extra network confirmation |
| `TM-03` | Wrong-network restore (e.g., `Base` mainnet bundle imported on `Base Sepolia` or vice versa) | `R-NO-SILENT-FORK`, `I-PRE-BINDING-AND-OFFLINE` | `S3` checks `bundle.caip2_chain_id` (allowing canonical `B_freeze` `Base -> Chain_PQ`); `S4B` hard-refuses `BoundAtExport` bundles when quorum reports `Unbound` | Metadata-less kits on `Unbound` require typed `caip2_chain_id` confirmation |
| `TM-04` | Malicious or equivocating RPC operator returns forged account state or omits binding | `XA-06`, `R-NO-SILENT-FORK` | `S4_QUORUM_PREFLIGHT` requires `>= 3` configured, `>= 2` agreeing, fails closed on any 1-node dissent (`DivergentStateAtReference`) or invalid `< 4 KiB` `Chain_PQ` `CT-JMT-512` proof | Sybil/colluding `>= 2` of `3` operator endpoints on `Base` (mitigated on `Chain_PQ` by `CT-JMT-512` header proofs + `validators_hash_64B`) |
| `TM-05` | Network eclipse / offline outage attempts to coerce client into offline restore or silent pre-binding fork | `XA-06`, `I-PRE-BINDING-AND-OFFLINE`, `R-NO-SILENT-FORK` | `Q3` `InsufficientReachableAgreement` hard-halts with zero custody writes; `Unbound` requires positive 2-of-3 quorum confirmation (and `Base` `chain-port` additive `Unbound` arm per Section 3.2) | Denial of availability while offline (explicit fail-closed trade-off) |
| `TM-06` | Prolonged sequencer/RPC stall or attacker replaying old ledger state before a key rotation | `XA-06`, `ST-08` | `Q5` `clock-port` `τ_soft` freshness check + backward-clock regression refusal (`StaleBeyondTauSoft`, `BackwardClockRegression`) | Bounded by deployment `τ_soft` |
| `TM-07` | Restoring an outdated backup after `ML-DSA-87` `pq_key_commitment` was already rotated on-chain | `IW-05`, `LC-01`, `X33` | `Q1b` detects on-chain `pq_key_commitment != derived`; `S5B` verifies authorizing `ML-DSA-87` key matches on-chain `previous_commitment`; stale backup hard-refused | User must locate current post-rotation backup (`P-HOLDER-LIABILITY`) |
| `TM-08` | Power loss / crash mid-`RecoverRootFromHolderSeed` or mid-`ExplicitRotation` | `SI-15`, `XA-03` | `S5B` settles on-chain `RotatePqKeyCommitment` before local write; `S7` uses `Compensable` `ExecutionStageIdempotencyKey` resumed in `S9_RECONCILE_CRASH` via `reconcile_custody` (`RootRecoveryReconcileExpectation`) | Unresolvable output drift halts cleanly for operator escalation (`XA-03`) |
| `TM-09` | Same-user malware or npm lifecycle script invokes restore, rotation, or `LC-13` device revocation over local IPC | `ST-05`, `XA-02`, `XA-09` | `S2` passphrase prompt, `S4B`, `S5`, and `S8` `RevokeDevice` all require daemon-owned `XA-02` interactive local presence unforgeable via IPC | Compromised OS kernel / full UI-automation malware is outside same-user IPC boundary (`XA-09`) |
| `TM-10` | Attempting `Root` restore onto a `DeviceRole::Reader` profile to exfiltrate or plant `holder_seed` | `IW-04`, `IW-05`, `R-SECRET-HYGIENE-PQ` | 3-layer hard refusal (`S0` pre-gate, `identity-stage-port` `RootDeviceRoleRequired`, `custody-port` `RoleConfinementViolation`) | None (enforced across all layers) |
| `TM-11` | Power user with `> 256` entitlements loses access or crashes restore on `MAX_CUSTODY_RECOVERY_ENVELOPES` | `R-PORT-COMPAT`, `CD-04` | Phase 1 restores `<= 256` in `RecoverRootFromHolderSeed`; Phase 2 durable backfill persists `256..N` via `PersistEntitlementEnvelope`; Phase 3 lazy `CD-04` recovery handles any gap | Background backfill bandwidth/time scales linearly with `N` |
| `TM-12` | Lost or stolen old device retains active on-chain signer post-recovery | `LC-13`, `EC-04` | `S8` displays all active `ChainAccountStateView::device_signers`, enforces self-lockout guard (`>= 1` active `ControlBranch` signer), and guides `XA-02`-gated `RevokeDevice` | Modified/non-conforming stolen device with extracted `holder_seed` requires `ExplicitRotation` / new principal (`P-HOLDER-LIABILITY`) |

---

## 7. Candidate Bridges and Exclusions

### Candidate `C-RCR-FSM-FAILCLOSED-TWO-PHASE` *(Recommended Bridge for Step 5)*
- **Source & version:** Composed directly from committed ChainTorrent contracts `E-RCR-FSM-CUSTODY-PORT`, `E-RCR-FSM-KEY-COMMITMENT`, `E-RCR-FSM-IDENTITY-STAGE`, `E-RCR-FSM-CHAIN-QUORUM`, and `E-RCR-FSM-MVP-SPECS` (2026-12-26), corroborated by `E-RCR-FSM-NIST-800-57-R5` and `E-RCR-FSM-COMETBFT-LC`.
- **Mechanism:** Full fail-closed state machine (`S0`–`S9` in Section 4) enforcing `PCN-CACHE-ONLY-MODE` isolation, `DeviceRole::Reader` pre-gate, two-branch fresh-profile gate, local in-memory derivation + AAD verification, 2-of-3 `chain-port/quorum_view` verification (with `< 4 KiB` `Chain_PQ` proofs and `clock-port` `τ_soft` freshness), high-friction quorum-confirmed pre-binding gate, `XA-02` daemon presence, on-chain-first `ML-DSA-87` `RotationGuardedMlDsa87` `ExplicitRotation`, single-call `RecoverRootFromHolderSeed` (`<= 256` envelopes) + durable `PersistEntitlementEnvelope` overflow backfill (`256..N`) + `CD-04` lazy fallback, `reconcile_custody` crash resumption, and post-recovery `LC-13` stale-device revocation with last-`ControlBranch` self-lockout guard.
- **Assumptions:**
  - `custody-port` and Milestone `#16a` (`adapter-custody-keyring`) remain unchanged (`R-PORT-COMPAT`).
  - Recovery bundles from Step 3 authenticate `(principal_id, principal_id_form, signing_scheme, handshake_commitment, pq_anchor_commitment, caip2_chain_id, binding_status_at_backup)` as AEAD AAD.
  - For pre-binding restore on Stage-1 `Base`, `chain-port`'s `ReadAccountAndEnvelopeKeysOutput` gains an additive `AccountBindingLookupOutcome::{Bound(Box<ChainAccountStateView>), Unbound { account_principal }}` arm (Section 3.2); on `Chain_PQ`, `CtJmtStateProofPacket { is_inclusion: false }` already works without changes.
  - `>= 3` independent RPC endpoints are configured per active chain (`XA-06`).
- **Participants — holdings and actions per lifecycle event:**
  - **User:** Holds recovery artifact + passphrase (or optional offline kit). Chooses *Restore existing identity* (`S1`), supplies passphrase via `XA-02` (`S2`), reviews verified on-chain summary or pre-binding warning (`S4B`/`S5`), confirms `XA-02` local presence (`S5`), optionally confirms `ExplicitRotation` (`S5B`) and `LC-13` stale-device revocation (`S8`).
  - **Local Daemon (`apps/daemon` + shared Rust recovery workflow):** Holds zero persistent secrets until `S7`. Executes `S0`–`S9`, zeroizes transient `holder_seed` buffers on every error/abort/completion (`CR-07`), runs `reconcile_custody` on crash restart (`S9`), drives durable `PersistEntitlementEnvelope` backfill (`S8`).
  - **`ICustodyPort` (`adapter-custody-keyring`):** Receives `holder_seed` `SecretWrapper` solely in `S7` (`RecoverRootFromHolderSeed`), enforces `DeviceRole::Root` confinement, `ExplicitRotation` `ML-DSA-87` guard, `<= 256` bound, and `RootRecoveryBindingMismatch` protection, and persists overflow envelopes via `PersistEntitlementEnvelope`.
  - **2-of-3 `chain-port` Quorum RPC Operators:** Hold read-only ledger state, `CT-JMT-512`/`receipts_root_64B` proofs (`Chain_PQ`), and archive `E_n` envelopes; hold zero private keys (`BS01`). Serve `CurrentSettlementReference`, `InspectReferenceTier`, `ReadAccountAndEnvelopeKeys`, `VerifyStateAndEventProofs`, and `RecoverArchiveEnvelope`.
  - **Control Surface (`apps/cli`, `apps/desktop`, `shells/vscode-extension`):** Thin host shell rendering state-machine prompts/warnings and forwarding daemon-owned `XA-02` confirmation; holds zero raw `holder_seed` bytes.
- **Costs:** One `read_quorum_view` pre-flight round-trip (3 concurrent RPC calls: head + inspect + account/proofs, `< 500 ms` typical) + `N` archive envelope fetches (`1..=256` blocking in Phase 1, `256..N` background in Phase 2); zero on-chain gas for `PreserveBindings` (1 `ML-DSA-87` tx only if user opts `ExplicitRotation` or `LC-13` `RevokeDevice`); zero `custody-port` API churn.
- **Cases examined:** All 12 threat scenarios (`TM-01`–`TM-12`), all 7 `XA-06` quorum matrix cases (`Q1a`–`Q7`), all 4 pre-binding cases (`P1`–`P4`), `N = 0`, `1 <= N <= 256`, and `N > 256` entitlements, `Base` + `Chain_PQ` + `B_freeze` cutover, `Root` vs. `Reader` profiles, and mid-flight crash recovery.

### Exclusions Proposed (`X-`)

| Proposed ID | Exact Failed Instance | Requirement Failed | Condition That Reopens It |
| --- | --- | --- | --- |
| `X-RCR-FSM-OFFLINE-BYPASS` | Allowing fresh-profile `Root` restore to write custody blobs while 2-of-3 `chain-port` quorum is unreachable, stale (`> τ_soft`), or divergent (including treating `InsufficientReachableAgreement` as "pre-binding") | `R-NO-SILENT-FORK`, `XA-06`, `ST-08`, `XA-04` | Owner explicitly amends `R-NO-SILENT-FORK` and `ST-08` to admit a strictly scoped V2 air-gapped cold-sign-only profile mode isolated from online entitlement/binding workflows. |
| `X-RCR-FSM-LOOP-RECOVER-ROOT` | Handling `> 256` recovered entitlement envelopes by invoking `ICustodyPort::invoke(RecoverRootFromHolderSeed)` repeatedly in a loop across chunks of 256 | `R-SECRET-HYGIENE-PQ` (`CR-07` minimizing `holder_seed` lifetime), `R-PORT-COMPAT` (redundant root-blob re-derivation / `PreserveBindings` conflict risk) | `ICustodyPort` introduces a separate stateless envelope-batch import operation (unnecessary given existing `PersistEntitlementEnvelope`). |
| `X-RCR-FSM-ENLARGE-PORT-LIMIT` | Increasing `MAX_CUSTODY_RECOVERY_ENVELOPES` above `256` inside `packages/custody-port/src/port/mod.rs` to avoid overflow batching | `R-PORT-COMPAT` (unnecessary `custody-port` API churn) and bounded-resource discipline (any fixed higher cap still breaks for large accounts) | Proven inability of `PersistEntitlementEnvelope` to restore overflow envelopes in `adapter-custody-keyring` (currently refuted by `E-RCR-FSM-CUSTODY-PORT`). |
| `X-RCR-FSM-AUTO-ROTATE-ON-MISMATCH` | Offering `ExplicitRotation` automatically whenever derived keys disagree with on-chain bindings, or permitting non-`ML-DSA-87` (`secp256k1`/`Ed25519`) rotation authority | `R-NO-SILENT-FORK`, `R-PORT-COMPAT`, `LC-01`, `IW-05`, `X33` | Never under ChainTorrent's post-quantum authority invariant (`SignatureSchemeId::has_pq_rotation_and_migration_authority()`); `ExplicitRotation` is valid only when recovered `holder_seed` controls the active on-chain `ML-DSA-87` `previous_commitment`. |
| `X-RCR-FSM-INPLACE-READER-PROMOTE` | Automatically promoting an existing `DeviceRole::Reader` profile to `DeviceRole::Root` during a `Root` restore attempt | `R-SECRET-HYGIENE-PQ`, `IW-04`, `IW-05` | Owner explicitly specifies an `XA-02`-gated full-purge + profile-reclassification workflow (still requiring full `PurgeRevokedDeviceCustody` and fresh `Root` profile initialization). |

---

## 8. Answer and Proposed Notebook Entries

### Concise Answer to `Q-RESTORE-STATE-MACHINE-AND-QUORUM`
Step 5 is bridged by `C-RCR-FSM-FAILCLOSED-TWO-PHASE` with **zero `custody-port` or Milestone `#16a` API churn (`R-PORT-COMPAT`)**:
1. **Fresh-profile gate (`S0`–`S1`):** Isolate `PCN-CACHE-ONLY-MODE` (`SI-20`), preserve populated `Root` profiles (`SI-14`), resume crashed recovery leases via `reconcile_custody` (`SI-15`, `XA-03`), hard-refuse `Root` restore on `DeviceRole::Reader` before passphrase prompting (`IW-04`, `IW-05`), and present an explicit two-branch gate (*Create new identity* vs. *Restore existing identity*) with zero error-path fallback to identity creation (`R-NO-SILENT-FORK`).
2. **Local pre-flight (`S2`–`S3`):** Parse under untrusted intake bounds (`XA-01`), prompt via `XA-02` hidden-echo input (never CLI args, `CR-07`), derive `(principal_id, handshake_commitment, pq_anchor_commitment)` via `CT-KEY-COMMIT-V1`, and fail closed on any mismatch against authenticated bundle AAD metadata or `caip2_chain_id` (supporting canonical `B_freeze` `Base -> Chain_PQ` `pq_anchor_commitment` continuity).
3. **2-of-3 quorum pre-flight (`S4`, `XA-06`):** Require `>= 3` configured endpoints and `>= 2` agreeing at a common canonical `SettlementReference` within `clock-port` `τ_soft` (plus `< 4 KiB` `CT-JMT-512` + `receipts_root_64B` proofs on `Chain_PQ`). Tolerate 1 unreachable or lagging node (`Q2`); fail closed with zero custody writes on `< 2` agreeing (`Q3`), same-reference divergence / header fork / mixed `Ok`+refusal / invalid proof (`Q4`), `> τ_soft` or backward clock regression (`Q5`), persistent reorg (`Q6`), or on-chain binding mismatch (`Q1b`).
4. **Pre-binding & offline rule (`S4B`, settles `I-PRE-BINDING-AND-OFFLINE`):** Unreachable quorum always hard-halts (`X-RCR-FSM-OFFLINE-BYPASS`). Only a **2-of-3 quorum-confirmed fresh `Unbound` proof** enters `S4B`: bundles whose AAD asserts `bound_at_export` are hard-refused; `unbound_at_export` bundles (matching `caip2_chain_id`) require a high-friction default-cancel confirmation + `XA-02` presence (metadata-less kits require additional typed network confirmation). **Code-verified `chain-port` seam note (`D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`):** `Chain_PQ` already proves non-existence via `CtJmtStateProofPacket { is_inclusion: false }`, whereas Stage-1 `Base` requires an additive `AccountBindingLookupOutcome::{Bound, Unbound}` arm on `chain-port`'s `ReadAccountAndEnvelopeKeysOutput` so `fanout.rs` does not collapse 3-of-3 unbound `ValueRefusal`s into `InsufficientReachableAgreement`.
5. **Recovery modes (`S5`–`S5B`):** Default `PreserveBindings` preserves principal and commitments; opt-in `ExplicitRotation` enforces `SignatureSchemeId::MlDsa87` + `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87` (`LC-01`, `IW-05`, `X33`), verifies derived `ML-DSA-87` key matches active on-chain `previous_commitment`, settles on-chain `RotatePqKeyCommitment` before local custody write, and prompts immediate re-backup.
6. **Overflow envelopes (`> 256`, `S6`–`S8`):** Pass `E[0..min(N, 256)]` in one atomic `RecoverRootFromHolderSeed` call (immediately zeroizing workflow `holder_seed` on commit), backfill `E[256..N]` via durable checkpointed `PersistEntitlementEnvelope` jobs, and fall back to `CD-04` `ChainHistoryEnvelopeRecovery` on demand.
7. **Post-recovery `LC-13` device audit (`S8`):** Surface all other active `ChainAccountStateView::device_signers`, enforce a self-lockout guard preserving `>= 1` active `ControlBranch` signer, guide `XA-02`-confirmed `RevokeDevice` intents (triggering `EC-04` purge on revoked devices), and honestly disclose `PCN-KEY-CUSTODY` bounds if a stolen `Root` device could have exposed `holder_seed`.

### Proposed Settled Entries (`S-`)
| Proposed ID | Conclusion | Limit of the Conclusion and Reopening Condition |
| --- | --- | --- |
| `S-RCR-FSM-FAILCLOSED-RESTORE` | Fresh-profile `Root` recovery follows the `S0`–`S9` fail-closed FSM (`C-RCR-FSM-FAILCLOSED-TWO-PHASE`): `SI-20` isolation, 3-layer `Reader` refusal, two-branch gate, `CT-KEY-COMMIT-V1` vs. AAD check, 2-of-3 `XA-06` quorum (`< 4 KiB` `Chain_PQ` proofs, `τ_soft`), `XA-02` presence, single `RecoverRootFromHolderSeed` (`<= 256`) + `PersistEntitlementEnvelope` backfill + `CD-04` fallback, `reconcile_custody` resume, and `LC-13` audit with last-`ControlBranch` guard — zero `custody-port` or `#16a` churn (`E-RCR-FSM-CUSTODY-PORT`, `E-RCR-FSM-CHAIN-QUORUM`, `E-RCR-FSM-IDENTITY-STAGE`). | `Base` pre-binding stays fail-closed until `chain-port` adds `Unbound` lookup (`Chain_PQ` uses `CtJmtStateProofPacket { is_inclusion: false }`). Reopen on port-contract change. |
| `S-RCR-FSM-PRE-BINDING-AND-OFFLINE` | Settles `I-PRE-BINDING-AND-OFFLINE`: unreachable, stale (`> τ_soft`), or divergent quorum ALWAYS fails closed with zero custody writes (`X-RCR-FSM-OFFLINE-BYPASS`). Pre-binding restore runs ONLY after a 2-of-3 fresh quorum confirms `Unbound`, rejecting `BoundAtExport` AAD bundles and requiring default-abort confirmation + `XA-02` presence for `UnboundAtExport` bundles (plus typed `caip2_chain_id` confirm for metadata-less kits) (`E-RCR-FSM-CHAIN-QUORUM`, `E-RCR-FSM-MVP-SPECS`). | Reopen only if owner amends `R-NO-SILENT-FORK` and `ST-08` to introduce a separate air-gapped cold-sign-only mode. |
| `S-RCR-FSM-EXPLICIT-ROTATION-GUARD` | `CustodyRecoveryMode::ExplicitRotation` is opt-in, enforces `MlDsa87` + `RotationGuardedMlDsa87` + `explicit_rotation_nonce >= 1` (`LC-01`, `IW-05`, `X33`), requires recovered `holder_seed` to derive the active on-chain `previous_commitment` (hard-refusing stale backups), settles on-chain `RotatePqKeyCommitment` before local custody write, and prompts immediate re-backup (`E-RCR-FSM-CUSTODY-PORT`, `E-RCR-FSM-KEY-COMMITMENT`, `E-RCR-FSM-IDENTITY-STAGE`). | Reopen only if `SignatureSchemeId::has_pq_rotation_and_migration_authority()` admits another PQ scheme. |

### Proposed Open / Deferred Downstream Note (`technical_requirements` Handoff)
- **`D-CHAIN-PORT-UNBOUND-ACCOUNT-VIEW`:** When authoring downstream `technical_requirements` for recovery workflows (outside Milestone `#16a` and `custody-port`), record the additive `chain-port` extension `AccountBindingLookupOutcome::{Bound(Box<ChainAccountStateView>), Unbound { account_principal: PrincipalId }}` on `ReadAccountAndEnvelopeKeysOutput` so Stage-1 `Base` pre-binding restore achieves the same 2-of-3 quorum non-existence clarity that Stage-2 `Chain_PQ` already provides via `CtJmtStateProofPacket { is_inclusion: false }`.
