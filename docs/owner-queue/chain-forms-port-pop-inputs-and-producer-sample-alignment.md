# Proposed Correction: `chain-forms-port-pop-inputs-and-producer-sample-alignment`

- **Kind:** proposed correction
- **Source:** `correction` run `25f40dba-13e8-4a69-bb72-fd71ad7938cb` on built folders `packages/chain-forms-port/src/port` and `packages/chain-forms-port/src/call` (from `implement` discovery report `36aa37ae-c870-4707-b224-e6c5fc0eef3e` on `packages/concrete-chain-forms-evm/src/concrete` at `3cd01a1d`), quoted verbatim below.
- **Blocks:**
  - `packages/concrete-chain-forms-evm/src/concrete` (`implement` / `node: concrete-chain-forms-evm/concrete`)
- **Status:** `released`
- **Resolution:** approved and released by owner; awaiting `correction` application and coupled `@v2` revision commit.

## Verbatim Report (`correction` `25f40dba-13e8-4a69-bb72-fd71ad7938cb`)

## Proposed Planning Update

**Kind:** Proposed correction (for owner review in `docs/owner-queue/`, arising from discovery report `36aa37ae` during `implement` on `packages/concrete-chain-forms-evm/src/concrete`).

### 1. Planning Documents (`docs/planning`) and Research Files (`docs/research`)
- `docs/planning`: No edits required. Source-unit rows and edges in `docs/planning/dependency-map/cryptographic-delivery-families.md` and `docs/planning/dependency-map/signature-and-chain-forms-concretes.md` remain unchanged.
- `docs/research`: No changes required.

### 2. Package Build Manifests and Package Roots
- No `Cargo.toml` dependency additions and no `src/lib.rs` package-root declaration changes are required in `packages/chain-forms-port` or `packages/concrete-chain-forms-evm`.
  - `PrincipalId` (`protocol_products::deployment_identity`), `PqKeyCommitment` (`protocol_products::key_commitment`), and `arb_admitted_release_and_hash_card_pair_for_form` (`protocol_products::compatibility_suite`, behind `test-support`) are already available through existing dependencies.

### 3. Coupled Revision Set
- **Yes — coupled revision set:** `packages/chain-forms-port/src/port` and `packages/chain-forms-port/src/call` form a coupled revision set whose public struct fields (`RecipientPopTranscriptInput` and `RecipientPopTranscriptInputOverrides`) and in-crate consumers (`inspect_slots.rs`, `mock_samples_statement.rs`, `mock_consumer_unaccepted.rs`, `mock_consumer_malformed.rs`, and `test_fixture_statement.rs`) must be revised and committed together.
  - `packages/chain-forms-port/src/port/mod.rs` carries `Coupled: [\`crate::call\`]` until `revise` removes it in the coupled revision commit.
  - `packages/chain-forms-port/src/call/mod.rs` carries `Coupled: [\`crate::port\`]` until `revise` removes it in the coupled revision commit.

### 4. Built Folder Updates

#### 4.1 `packages/chain-forms-port/src/port` (`packages/chain-forms-port/src/port/mod.rs`)
- **Cross-references:** Unchanged (`[`protocol_products::deployment_identity`]` and `[`protocol_products::key_commitment`]` are already cross-referenced).
- **`Coupled:` line:** Add `//! Coupled: [\`crate::call\`]`.
- **`Requirements:` tags:**
  - `CR-09` → `CR-09@v2`
  - `LC-13` (unchanged)
  - `BS32` (unchanged)
  - `BS33` → `BS33@v2`
- **Branch contract:** None (interface-only folder; proves `CR-09@v2` and `BS33@v2` via `///` executable documentation examples and tagged `#[cfg(test)]` unit tests).
- **Module-documentation specification updates:**
  - In the `EncodeStatementTranscript` (`interface_statement.rs`) architectural-surface entry for `RecipientPopTranscriptInput`: specify that `RecipientPopTranscriptInput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) holds:
    - `pub caip2_chain_id: Caip2ChainId` from `[`protocol_products::intent_and_voucher_forms`]`,
    - `pub compatibility_statement: CompatibilityStatementProduct` from `[`protocol_products::compatibility_suite`]`,
    - `pub registry_contract: PrincipalId` from `[`protocol_products::deployment_identity`]` (`20`-byte `EvmBytes20` on `evm` vs `64`-byte `ProtocolBytes64` on `pq` matching `RecipientPopInputForms::principal_form`),
    - `pub registrant_pq_key_commitment: PqKeyCommitment` from `[`protocol_products::key_commitment`]` (`InitialMlDsa87Anchor` matching `RecipientPopInputForms::pq_anchor_form`), and
    - `pub pop_statement: PopStatementProduct` from `[`protocol_products::envelope_and_pop_forms`]` (reusing the recipient envelope public-key digest and registrant principal bound inside `PopStatementProduct` so no duplicate public-key or registrant-principal input slot can drift).
  - In the `test-support` `mock_statement.rs` builder description for `RecipientPopTranscriptInputOverrides` / `build_recipient_pop_transcript_input`: include `pub registry_contract: Option<PrincipalId>` (defaulting to the principal width matching `caip2_chain_id.namespace()`, `EvmBytes20` on `Eip155` and `ProtocolBytes64` on `ChainPq`) and `pub registrant_pq_key_commitment: Option<PqKeyCommitment>` (defaulting to `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`).

#### 4.2 `packages/chain-forms-port/src/call` (`packages/chain-forms-port/src/call/mod.rs`)
- **Cross-references:** Unchanged.
- **`Coupled:` line:** Add `//! Coupled: [\`crate::port\`]`.
- **`Requirements:` tags:**
  - `CR-09` → `CR-09@v2`
  - `LC-13` → `LC-13@v2`
- **Branch contract tag updates (`BRANCH-ID@v2`):**
  - `BRANCH-CALL-OPERATION-OR-SLOT-DESCRIPTOR-MISMATCH` → `BRANCH-CALL-OPERATION-OR-SLOT-DESCRIPTOR-MISMATCH@v2`:
    - Condition/Decision: in addition to existing pre-decode checks, on `EncodeStatementTranscriptInput::RecipientPopRegistration(pop)` under `ChainStatementInputForms::RecipientPopRegistration(forms)`, verify `pop.registry_contract.form_descriptor() == forms.principal_form` (attributing `ChainFormsInputSlot::TargetContract` on mismatch) and `pop.registrant_pq_key_commitment.form_descriptor() == forms.pq_anchor_form` (attributing `ChainFormsInputSlot::PqKeyCommitment` on mismatch) by shared reference ahead of `accept_chain_forms` and payload decoding.
  - `BRANCH-CALL-DISPATCH-STATEMENT-TRANSCRIPT-SUCCESS` → `BRANCH-CALL-DISPATCH-STATEMENT-TRANSCRIPT-SUCCESS@v2`:
    - Condition/Decision: pre-decode slot-form verification covers `RecipientPopTranscriptInput`'s `registry_contract` (`forms.principal_form`) and `registrant_pq_key_commitment` (`forms.pq_anchor_form`) alongside `caip2_chain_id`, `compatibility_statement`, and `pop_statement`, and forwards them intact to `IChainFormsPort::encode_statement_transcript` (with `ReferenceTestChainFormsPort::encode_pop_transcript` receipt-decoding `pop.registry_contract` under `forms.principal_form` and `pop.registrant_pq_key_commitment` under `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` and embedding those verified inputs directly into `EvmRecipientPopTranscriptView` / `PqRecipientPopTranscriptView` and `RecipientPopTranscriptSummary`).
  - `BRANCH-PRODUCER-CONTRACT-ACCEPTED-INPUT-REFUSED` → `BRANCH-PRODUCER-CONTRACT-ACCEPTED-INPUT-REFUSED@v2`:
    - Condition/Decision: seeded `arb_*` producer sample generators produce cross-product-consistent accepted inputs across all five operations:
      1. `EncodeStatementTranscript` (`DeliverySettlement`): align `compatibility_statement` with `delivery_statement` on `chain_forms`, `suite_id`, `capability_choice`, `credential_form`, `identity_scope`, `verifier_form`, `statement_version`, `envelope_algebra`, `kem_construction`, `envelope_construction`, `proof_construction`, pairing-collaborator curve (`target_group_encoding` and `hash_to_scalar` when pairing-backed), and `commitment_scheme` matching `common.asset_root.scheme_id()` under `PlaintextKeyed` (enforcing `CommitmentSchemeId::CtMerkle512_4kV1` on `common.asset_root` whenever `identifier == ChainFormsIdentifier::Pq` or `stmt_form.capability_choice().uses_lattice_algebra()`).
      2. `EncodeStatementTranscript` (`RecipientPopRegistration`): sample `registry_contract` via `arb_principal_id_for_form(identifier.principal_form())` and `registrant_pq_key_commitment` via `arb_pq_key_commitment_for_form(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)`, and align `compatibility_statement` with `pop_statement` on `chain_forms`, `suite_id`, `capability_choice`, `envelope_algebra`, and algebra-consistent `credential_form`, `identity_scope`, `verifier_form`, `statement_version`, `kem_construction`, `envelope_construction`, `proof_construction`, and pairing collaborators.
      3. `EncodeUnsignedIntentTranscript` (`RegisterDeployment`): generate release-admitted `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pairs via `arb_admitted_release_and_hash_card_pair_for_form` (`DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder` on `Evm` with `plan_params.release_compatibility_form` matching `rel_set.form_descriptor()`, and `DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential` on `Pq` with a `ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly` `ReleaseCompatibilitySetProduct` admitting the hash card's `ChainPq` lattice `compatibility_statement`) so `DeploymentHashCardProduct::decode_receipt` succeeds under `admitted_release_set: Some(&rel_set)` (`IC-09`).
      4. `EncodeUnsignedIntentTranscript` (`ClaimEscrow`): align `ClaimVoucherView`'s `chain_id` (`BaseDualSigned` and `PqPureMlDsa87`) to `caip2_chain_id.chain_id()`.
  - `BRANCH-PRODUCER-CONTRACT-SUCCESS` → `BRANCH-PRODUCER-CONTRACT-SUCCESS@v2`:
    - Condition/Decision: every persisted regression fixture and cross-product-consistent seeded multi-sample input across all accepted form variants and multi-input combinations for `params.declaration.identifier` (including `RecipientPopRegistration` binding `registry_contract` and `registrant_pq_key_commitment`, aligned delivery statements, `IC-09`-admitted `RegisterDeployment` release-set/hash-card pairs, and chain-id-aligned `ClaimEscrow` vouchers) emits a receipt-valid, deterministic, single-use-preserving output matching `accept_chain_forms`.
  - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OR-OUT-OF-BOUND-ADMITTED` → `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OR-OUT-OF-BOUND-ADMITTED@v2`:
    - Condition/Decision: also exercises unaccepted `registry_contract` principal widths (`LC04`) and non-`InitialMlDsa87Anchor` `registrant_pq_key_commitment` forms on `RecipientPopRegistration`, while supplying valid `registry_contract` and `registrant_pq_key_commitment` on unaccepted-`PopStatementFormDescriptor` cases.
  - `BRANCH-CONSUMER-CONTRACT-MALFORMED-OR-RESUME-PASSED` → `BRANCH-CONSUMER-CONTRACT-MALFORMED-OR-RESUME-PASSED@v2`:
    - Condition/Decision: supplies valid chain-aligned `registry_contract` and `InitialMlDsa87Anchor` `registrant_pq_key_commitment` on malformed `PopStatementProduct` cases, and exercises `arb_malformed_pq_key_commitment` on `RecipientPopRegistration::registrant_pq_key_commitment`.
  - `BRANCH-CONSUMER-CONTRACT-SUCCESS` → `BRANCH-CONSUMER-CONTRACT-SUCCESS@v2`:
    - Condition/Decision: verifies all updated consumer-contract cases across unaccepted descriptors, exact bounds, malformed encodings, and stateless `ResumeByKey`.
  - All other branch tags in `packages/chain-forms-port/src/call/mod.rs` remain unchanged.

### 5. Accompanying Plan-Only Folder Update (Not Part of the Built Coupled Revision Set)

#### 5.1 `packages/concrete-chain-forms-evm/src/concrete` (`packages/concrete-chain-forms-evm/src/concrete/mod.rs`)
- Status: plan-only (`mod.rs` only; no `@v2` tags and no `Coupled:` line).
- Update `encode_statement_transcript` branch descriptions in place to reflect the two fields on `RecipientPopTranscriptInput`:
  - `BRANCH-ENCODE-STATEMENT-SLOT-OR-ACCEPTANCE-REFUSED`: note pre-decode descriptor checks on `RecipientPopTranscriptInput::registry_contract` (`PrincipalIdFormDescriptor::EvmBytes20`) and `RecipientPopTranscriptInput::registrant_pq_key_commitment` (`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`).
  - `BRANCH-ENCODE-STATEMENT-DECODE-OR-BINDING-REFUSED`: include receipt decoding of `registry_contract` (`PrincipalId::decode_receipt` under `PrincipalIdFormDescriptor::EvmBytes20`) and `registrant_pq_key_commitment` (`PqKeyCommitment::decode_receipt` under `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` / `PqKeyCommitmentView::InitialAnchor`), plus cross-product consistency checks on `RecipientPopRegistration` (`chain_forms != SuiteChainFormsIdentifier::Evm`, `suite_id` mismatch, `capability_choice` / `envelope_algebra` mismatch, non-`EvmBytes20` `recipient_principal` or `registry_contract`).
  - `BRANCH-ENCODE-STATEMENT-RECIPIENT-POP-SUCCESS`: bind `input.registry_contract` (`Bytes20`) and `input.registrant_pq_key_commitment` (`Bytes64`) into the `32`-byte-word-aligned canonical EVM ABI recipient PoP transcript frame, `EvmRecipientPopTranscriptView`, and `RecipientPopTranscriptSummary`.

### 6. Unaffected Built and Plan-Only Folders Verified
- `packages/chain-forms-port/src/declaration`: already declares `RecipientPopInputForms { ..., principal_form, pq_anchor_form }` and `EvmRecipientPopTranscriptView` / `PqRecipientPopTranscriptView { ..., registry_contract, recipient_principal, recipient_pq_key_commitment, ... }`.
- `packages/chain-forms-port/src/error`: already declares `ChainFormsInputSlot::TargetContract` and `ChainFormsInputSlot::PqKeyCommitment`.
- `packages/chain-forms-port/src/acceptance`: `accept_recipient_pop_statement` already checks `pop.principal_form == plan_params.expected_principal_form` and `pop.pq_anchor_form == PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
- `packages/chain-port/src/{ledger_views,declaration,acceptance}`, `packages/concrete-chain-forms-evm/src/{settings,declaration,error}`, and `packages/plan-orchestrator/src/*`: zero references to `RecipientPopTranscriptInput` or `run_chain_forms_producer_contract`; no changes required.

### 7. Routing
- Route this proposed planning update to the owner queue as an item of kind **proposed correction** for review and release.
