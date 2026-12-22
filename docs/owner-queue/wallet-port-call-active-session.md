# Owner Queue Item: `wallet-port-call-active-session`

- **Kind:** proposed correction
- **Source:**
  - Discovery from `implement` (`372a3fa8-2e2b-4769-88f9-55090801c31c`) on `packages/wallet-port/src/port_substitute`: built `packages/wallet-port/src/call` (`run_wallet_producer_contract` and `run_wallet_consumer_contract`) draws fresh ChaCha-random `64`-byte `signer_key_commitment` values per seeded case across all accepted session forms without accepting an optional pinned `active_session: Option<WalletSessionBinding>`, conflicting with `WalletPortSubstitute`'s single live `active_session` and `BRANCH-SUBSTITUTE-INVOKE-ACTIVE-SESSION-CHAIN-OR-ACCOUNT-MISMATCH`.
  - Proposed correction from `correction` (`2cf72f3d-1047-4608-a96a-50983b7d7f63`) on `packages/wallet-port/src/call` (built) and `packages/wallet-port/src/port_substitute` (plan-only), quoted verbatim below:

````markdown
### Proposed Planning Update (for Owner Queue — Kind: `proposed correction`)

**Resolution summary.** Keep `WalletPortSubstitute`'s live active-session parity enforcement (`BRANCH-SUBSTITUTE-INVOKE-ACTIVE-SESSION-CHAIN-OR-ACCOUNT-MISMATCH`) intact so the substitute stays faithful to stateful single-session external wallet adapters (`adapter-wallet-eip1193`, `adapter-wallet-walletconnect`), and extend `packages/wallet-port/src/call` (built) and `packages/wallet-port/src/port_substitute` (plan-only, unbuilt) so the producer, consumer, and port contract runners accept the target port's live `active_session: WalletSessionBinding` and pin generated admitted cases to that live session binding.

---

### 1. Planning-Document and Research-Area Edits

- **`docs/planning`:** None required. `wallet-port/call` and `wallet-port/port_substitute` rows, edges, and `[IW-07, BS32]` requirement assignments in `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md`, `docs/planning/dependency-map/custody-and-identity-ports.md`, and `docs/planning/milestones/host-cas-custody-settlement-and-application-stage-family-ports.md` already match.
- **`docs/research`:** None required (`IW-07` and `BS32` remain unchanged).

---

### 2. Package Build Manifests and Package Roots

- **`packages/wallet-port/Cargo.toml`:** None required.
- **`packages/wallet-port/src/lib.rs`:** None required.

---

### 3. Per-Folder Module-Documentation Updates

#### A. Built Folder: `packages/wallet-port/src/call/mod.rs`

- **Cross-references:** Unchanged (`crate::declaration`, `crate::error`, `crate::port`, `crate::acceptance`, `boundary_wrappers::{secret_wrapper,single_use_wrapper,idempotency_primitives}`, `protocol_products::{deployment_identity,key_commitment,intent_and_voucher_forms}` already cover all items).
- **`Coupled:` line:** None.
- **`Requirements:` tags (versioned for amended built folder):**
  - `IW-07@v2`
  - `BS32@v2`
- **Owned-surface updates (`#[cfg(any(test, feature = "test-support"))]`, in place in `mod.rs`):**
  1. **`WalletProducerContractPayload`:** add `pub active_session: Option<WalletSessionBinding>` (`{ pub active_session: Option<WalletSessionBinding>, pub regression_cases: Vec<WalletProducerRegressionCase> }`).
     - Rationale: `Some(active_session)` pins generated seeded producer cases to the single live connected `WalletSessionBinding` held by a stateful `IWalletPort` (`WalletPortSubstitute`, `adapter-wallet-eip1193`, or `adapter-wallet-walletconnect`), while `None` synthesizes scoped sessions across every accepted session form, chain, account, and signing scheme in `registered.declaration` for stateless mock harnesses.
  2. **`WalletProducerContractError`:** add `InvalidActiveSession { reason: String }` (secret-free diagnostic text built from closed `<Identifier>::name` spellings, form descriptors, and `WalletDeclarationError` `Display` text alone, zero raw commitment or secret bytes; `std::error::Error::source` returns `None`).
  3. **`WalletConsumerContractPayload`:** add `pub active_session: Option<WalletSessionBinding>` (`{ pub active_session: Option<WalletSessionBinding>, pub regression_cases: Vec<WalletConsumerRegressionCase> }`), with the same rationale as `WalletProducerContractPayload`.
  4. **`WalletConsumerContractError`:** add `InvalidActiveSession { reason: String }` (same secret-free `Display` and `source() == None` contract).
  5. **Builders in `mock.rs`:**
     - `WalletProducerContractPayloadOverrides`: add `pub active_session: Option<Option<WalletSessionBinding>>`, with `build_wallet_producer_contract_payload` defaulting `active_session` to `None`.
     - `WalletConsumerContractPayloadOverrides`: add `pub active_session: Option<Option<WalletSessionBinding>>`, with `build_wallet_consumer_contract_payload` defaulting `active_session` to `None`.
- **Branch contract updates (only affected branches `@v2`-versioned; all `call_wallet`, ordering, spelling, debug-metadata, and violation branches remain unchanged):**
  - **`BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS-OR-MEMBER@v2`:**
    - Condition: `params.proptest_cases < MIN_WALLET_CONTRACT_PROPTEST_CASES` or `params.proptest_cases > MAX_WALLET_CONTRACT_PROPTEST_CASES`, `deps.call_deps.members.get(&params.identifier)` returns `None`, `registered.declaration.member_id() != params.identifier`, or `payload.active_session` is `Some(active_session)` violating any admission invariant against `registered.declaration` (`active_session.form_descriptor().wallet_identifier() != params.identifier`, `!registered.declaration.accepted_session_forms().contains(&active_session.form_descriptor())`, `active_session.decode_receipt(...)` fails, `!registered.declaration.access_scope().admits_chain(&active_view.active_chain_id)`, `!registered.declaration.access_scope().admits_account(&active_view.active_account)`, `!registered.declaration.supported_signing_schemes().contains(&active_view.signer_scheme)`, or zero `action_kind` in `registered.declaration.access_scope().allowed_actions()` satisfies `active_view.signing_protocol.admits_signer_scheme(active_view.signer_scheme, action_kind)`).
    - Decision: refuses zero or oversized `proptest_cases`, unregistered target member, miskeyed member declaration, or declaration-incompatible `payload.active_session` ahead of sample generation or `call_wallet` execution.
    - Dependency: `BTreeMap::get`, `BTreeSet::contains`, `WalletMemberDeclaration::{member_id, accepted_session_forms, access_scope, supported_signing_schemes}`, `WalletAccessScope::{admits_chain, admits_account, allowed_actions}`, `WalletSessionFormDescriptor::wallet_identifier`, `WalletSigningProtocol::admits_signer_scheme`, and `WalletSessionBinding::{form_descriptor, decode_receipt}` from [`crate::declaration`].
    - Outcome: returns `Err(WalletProducerContractError::InvalidProptestCaseCount { .. })`, `Err(WalletProducerContractError::UnregisteredTargetMember { .. })`, `Err(WalletProducerContractError::DeclarationKeyMismatch { .. })`, or `Err(WalletProducerContractError::InvalidActiveSession { reason })`.
  - **`BRANCH-PRODUCER-CONTRACT-PASS@v2`:**
    - Condition: `params`, `deps.call_deps`, and optional `payload.active_session` are valid, and every persisted `WalletProducerRegressionCase` in `payload.regression_cases` (replayed in sequence ahead of seeded generation) and every deterministic seeded `proptest` sample across `params.proptest_cases` succeeds through `call_wallet`, passes `WalletSessionBinding::decode_receipt` and optional `SignedIntentProduct::decode_receipt`, preserves every unsigned `WalletSigningRequestView` field and `SignedIntentView::encode_unsigned_frame()` byte-for-byte unchanged (`IW-07@v2`, `BS32@v2`), and emits matching `SingleUseCommitMode::OutputEmission` receipts.
    - Decision: materializes deterministic `proptest` samples synchronously ahead of `.await` points so the returned future remains `Send`, replays regression fixtures ahead of seeded cases, and counts verified cases via `u32::checked_add`. When `payload.active_session` is `Some(active_session)`, every seeded producer case pins `session_binding` to `active_session`, pins `plan_params` to `(active_session.form_descriptor(), active_view.active_chain_id, active_view.active_account, { active_view.signer_scheme })`, restricts `allowed_actions` to the `active_view.signing_protocol.admits_signer_scheme(active_view.signer_scheme, _)` subset of `declaration.access_scope().allowed_actions()` and `allowed_target_contracts` to the `active_view.signing_protocol.principal_form()` subset of `declaration.access_scope().allowed_contracts()`, pins `WalletSigningRequest` `expected_signer_scheme` and `expected_signer_key_commitment` to `active_view`, and constructs optional `HandshakeKeyCommitment` with `(active_view.signer_scheme, active_view.signer_key_commitment)` whenever an accepted commitment form admits `active_view.signer_scheme` (omitting `HandshakeKeyCommitment` when none does). When `payload.active_session` is `None`, seeded producer cases span all accepted `WalletOperationKind`, `WalletSessionFormDescriptor`, `WalletSigningRequestFormDescriptor`, `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, `PresenceConfirmationNonce`, and `VerificationSecret` combinations declared on `registered.declaration`.
    - Dependency: `call_wallet`, `WalletSessionBinding::decode_receipt`, `WalletAccessScope::{allowed_contracts, allowed_actions}`, `WalletSigningProtocol::{principal_form, admits_signer_scheme}`, `arb_wallet_session_binding_for_form`, and `arb_wallet_signing_request_for_form` from [`crate::declaration`], `HandshakeKeyCommitment::try_new`, `HandshakeKeyCommitmentFormDescriptor::admits_scheme`, `arb_handshake_key_commitment_for_form`, and `arb_pq_key_commitment_for_form` from [`protocol_products::key_commitment`], `SignedIntentProduct::decode_receipt` and `SignedIntentView::encode_unsigned_frame` from [`protocol_products::intent_and_voucher_forms`], and `u32::checked_add`.
    - Outcome: returns `Ok(WalletProducerContractSuccessReturn { cases_verified })`.
  - **`BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-MEMBER@v2`:**
    - Condition: `params.proptest_cases < MIN_WALLET_CONTRACT_PROPTEST_CASES` or `params.proptest_cases > MAX_WALLET_CONTRACT_PROPTEST_CASES`, `deps.call_deps.members.get(&params.identifier)` returns `None`, `registered.declaration.member_id() != params.identifier`, or `payload.active_session` is `Some(active_session)` violating the same declaration, receipt-decode, chain/account access-scope, supported-signing-scheme, or scheme-compatible allowed-action invariants as `BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS-OR-MEMBER@v2`.
    - Decision: refuses zero or oversized `proptest_cases`, unregistered target member, miskeyed member declaration, or declaration-incompatible `payload.active_session` ahead of consumer contract execution.
    - Dependency: `BTreeMap::get`, `BTreeSet::contains`, `WalletMemberDeclaration::{member_id, accepted_session_forms, access_scope, supported_signing_schemes}`, `WalletAccessScope::{admits_chain, admits_account, allowed_actions}`, `WalletSessionFormDescriptor::wallet_identifier`, `WalletSigningProtocol::admits_signer_scheme`, and `WalletSessionBinding::{form_descriptor, decode_receipt}` from [`crate::declaration`].
    - Outcome: returns `Err(WalletConsumerContractError::InvalidProptestCaseCount { .. })`, `Err(WalletConsumerContractError::UnregisteredTargetMember { .. })`, `Err(WalletConsumerContractError::DeclarationKeyMismatch { .. })`, or `Err(WalletConsumerContractError::InvalidActiveSession { reason })`.
  - **`BRANCH-CONSUMER-CONTRACT-PASS@v2`:**
    - Condition: `params`, `deps.call_deps`, and optional `payload.active_session` are valid, and across all persisted `WalletConsumerRegressionCase` fixtures (replayed in sequence ahead of seeded generation) and deterministic seeded cases: every accepted form combination and declared bound extreme succeeds through `call_wallet`, while every unaccepted closed descriptor variant (including `WalletConnectChainPqSignIntent` on `Eip1193` per `BS32@v2` and all forbidden secret and secret-backed single-use forms per `IW-07@v2`), inputs and plan parameters just outside declared bounds (`WalletCallBounds` ceilings, out-of-scope chains, accounts, target contracts, and actions, cross-slot chain/account mismatches, and non-`ML-DSA-87` `Chain_PQ` or rotation schemes), and malformed `WalletSessionBinding`, `WalletSigningRequest`, `HandshakeKeyCommitment`, and `PqKeyCommitment` encodings under accepted form descriptors fail with `WalletDisposition::ValueRefusal` while returning any inbound `SingleUseWrapper` `presence_ticket` unconsumed and byte-identical by move (`WalletError::into_unconsumed_presence_ticket`).
    - Decision: materializes deterministic seeded valid, unaccepted-descriptor, out-of-bounds, and malformed-encoding samples synchronously ahead of `.await` points and verifies acceptance, `ValueRefusal` disposition, and constant-time single-use ticket recovery across every case with `u32::checked_add` case counting. When `payload.active_session` is `Some(active_session)`, every seeded admitted boundary case (`AcceptedFormsAndBoundsSucceed`) pins `session_binding`, `plan_params` (`target_chain_id`, `expected_signer_account`, `expected_session_form`, `expected_signing_protocol`, `{ active_view.signer_scheme }`, scheme-compatible `allowed_actions`, width-matched `allowed_target_contracts`), `WalletSigningRequest` (`expected_signer_scheme`, `expected_signer_key_commitment`), and optional `HandshakeKeyCommitment` (`scheme_id`, `commitment` when an accepted form admits `active_view.signer_scheme`) to `active_session`, and non-session-mutating refusal cases ground their valid baseline `session_binding` on `active_session` so refusal gates exercise the targeted unaccepted-descriptor, bound-ceiling, cross-slot, and malformed-slot decoders rather than active-session mismatch. When `payload.active_session` is `None`, seeded admitted boundary cases span all `accepted_session_forms()` on `registered.declaration`.
    - Dependency: `call_wallet`, `WalletSessionBinding::decode_receipt`, `WalletAccessScope::{allowed_contracts, allowed_actions}`, `WalletSigningProtocol::{principal_form, admits_signer_scheme}`, `arb_malformed_wallet_session_binding_for_form`, and `arb_malformed_wallet_signing_request_for_form` from [`crate::declaration`], `HandshakeKeyCommitment::try_new`, `HandshakeKeyCommitmentFormDescriptor::admits_scheme`, `arb_malformed_handshake_key_commitment`, and `arb_malformed_pq_key_commitment` from [`protocol_products::key_commitment`], `WalletError::{disposition, into_unconsumed_presence_ticket}` from [`crate::error`], `SingleUseWrapper` test equality from [`boundary_wrappers::single_use_wrapper`], and `u32::checked_add`.
    - Outcome: returns `Ok(WalletConsumerContractSuccessReturn { cases_verified })`.
  - **`BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE@v2`:**
    - Condition: any `WalletProducerContractError` or `WalletConsumerContractError` variant (including `InvalidActiveSession { reason }`) is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
    - Decision: exhaustive `match` formats secret-free diagnostic text from `<ClosedSet>::name` spellings, `WalletIdentifier::name`, form descriptors, and secret-free reason text alone, and delegates `std::error::Error::source` exclusively on `VerifiedSessionConformanceFailed` (`Some(error.as_ref())`) and `SignedIntentConformanceFailed` (`Some(error.as_ref())`) while returning `None` on all local variants including `InvalidActiveSession`.
    - Dependency: `WalletProducerContractCheck::name`, `WalletConsumerContractCheck::name`, `WalletIdentifier::name` and `WalletDeclarationError` from [`crate::declaration`], `WalletDisposition::name` and `WalletFailedCapability::name` from [`crate::error`], and `IntentAndVoucherFormsError` from [`protocol_products::intent_and_voucher_forms`].
    - Outcome: writes secret-free `Display` output and returns the exact `Option<&(dyn std::error::Error + 'static)>`.

---

#### B. Plan-Only (Unbuilt) Folder: `packages/wallet-port/src/port_substitute/mod.rs`

Because `packages/wallet-port/src/port_substitute` is not yet built, update its module documentation in place (no `@vN` tag versioning):

- **Cross-references:** Unchanged.
- **`Coupled:` line:** None.
- **`Requirements:` tags:** Unchanged (`IW-07`, `BS32`).
- **Owned-surface updates (in place in `mod.rs`):**
  1. **`WalletPortContractPayload`:** add required `pub active_session: WalletSessionBinding` (`{ pub active_session: WalletSessionBinding, pub producer_regression_cases: Vec<WalletProducerRegressionCase>, pub consumer_regression_cases: Vec<WalletConsumerRegressionCase>, pub port_regression_cases: Vec<WalletPortRegressionCase> }`).
     - Rationale: `WalletPortContractDeps` holds opaque `WalletPortHandle` (`Arc<dyn IWalletPort>`) handles, so passing `ready_member`'s live `active_session` explicitly lets `run_wallet_port_contract` delegate `active_session: Some(payload.active_session.clone())` to `run_wallet_producer_contract` and `run_wallet_consumer_contract` and ground all direct port-contract checks identically across `WalletPortSubstitute`, `adapter-wallet-eip1193`, and `adapter-wallet-walletconnect`.
  2. **`WalletPortContractError`:** add setup variant `InvalidActiveSession { reason: String }` (secret-free `Display`, `std::error::Error::source` returning `None`).
  3. **`WalletPortContractPayloadOverrides` / `build_wallet_port_contract_payload`:** add `pub active_session: Option<WalletSessionBinding>`, defaulting to `build_wallet_session_binding(Default::default())` from [`crate::declaration`] so `build_wallet_port_contract_deps(Default::default())` and `build_wallet_port_contract_payload(Default::default())` match on the same default live session out of the box.
- **Branch contract updates (in place in `mod.rs`):**
  - **`BRANCH-PORT-CONTRACT-INVALID-PARAMS-OR-DECLARATION`:** extend Condition, Decision, Dependency, and Outcome to validate `payload.active_session` against `deps.ready_member.declaration` (member match, `accepted_session_forms`, `decode_receipt`, `access_scope` chain/account containment, `supported_signing_schemes`, and at least one scheme-compatible action in `access_scope.allowed_actions()`), returning `Err(WalletPortContractError::InvalidActiveSession { reason })` ahead of fixture generation, delegated contract runs, or port invocation.
  - **`BRANCH-PORT-CONTRACT-PASS`:** state that `run_wallet_port_contract` passes `active_session: Some(payload.active_session.clone())` to delegated `run_wallet_producer_contract` and `run_wallet_consumer_contract` and grounds direct `ActiveSessionInspection`, `ExplicitNonceIntentSigning`, `ChainOrAccountMismatch`, `UserPromptRejection`, and `PreEffectFaultTicketRecovery` checks (plus non-session-mutating refusal checks) on `payload.active_session` (covering `Base` `EIP-712` or `Chain_PQ` `ct_signIntent` according to `payload.active_session.form_descriptor()`, with dual-chain `WalletConnect` verification invoking `run_wallet_port_contract` once per connected namespace session).
  - **`BRANCH-ERROR-DISPLAY-SOURCE-AND-DEPS-DEBUG`:** include `WalletPortContractError::InvalidActiveSession` in the local variants returning `None` from `std::error::Error::source` and rendering secret-free `Display` text.

---

### 4. Coupled Revision Set

- **No coupled revision set.** Only one already-built folder (`packages/wallet-port/src/call`) is amended (`packages/wallet-port/src/port_substitute` is still plan-only, and zero other built packages or folders in the workspace depend on `packages/wallet-port/src/call`). Neither folder carries a `Coupled:` line. Once the owner releases this correction and the documentation commit for `packages/wallet-port/src/call/mod.rs` and `packages/wallet-port/src/port_substitute/mod.rs` passes `validate`, `revise` updates and commits `packages/wallet-port/src/call`, after which `implement` builds `packages/wallet-port/src/port_substitute`.

---

### Role Report

- **Proposed correction ready for owner queue** (kind: `proposed correction`; blocks: `packages/wallet-port/src/call`, `packages/wallet-port/src/port_substitute`; files written: none).
- **Route:** owner queue for review and release of the proposed correction above.
````

- **Blocks:**
  - `packages/wallet-port/src/call`
  - `packages/wallet-port/src/port_substitute`
- **Status:** `released`
- **Resolution:** Approved and released by owner; ready for `correction` to apply the proposed planning update to `packages/wallet-port/src/call/mod.rs` and `packages/wallet-port/src/port_substitute/mod.rs` -> `validate` -> `documentation` commit -> `revise` on `packages/wallet-port/src/call` -> `implement` on `packages/wallet-port/src/port_substitute`.
