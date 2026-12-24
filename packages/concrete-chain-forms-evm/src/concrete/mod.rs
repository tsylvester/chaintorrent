//! Synchronous cohesive `IChainFormsPort` concrete implementation covering `bytes20` principal derivation, `256`-bit EVM ABI `ChainedSchnorr`, `UnchainedLnp22`, `AlternativeDConjunctive`, and recipient PoP statement transcripts, and `EIP-712` explicit-`IntentNonce` intents over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`canonical_codec::field_frame`], and [`canonical_codec::evm_abi`].
//! Operates on shared protocol products and `chain-forms-port` acceptance, port, error, and contract-runner surfaces over [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], [`protocol_products::compatibility_suite`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], and [`chain_forms_port::call`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This concrete folder implements the Stage-1 `Base` EVM member (`ChainFormsIdentifier::Evm`, `ChainWordLayout::EvmWords256` `32`-byte word alignment `BS33`, `20`-byte `EvmBytes20` principals, `32`-byte `EvmUint256` entitlements, and `CAIP-2` `eip155:<chain_id>` explicit-`IntentNonce` `EIP-712` intents `LC-13`, `X33`) for `IChainFormsPort` from [`chain_forms_port::port`] as a pure deterministic in-process product transform (`ChainFormsEffectPosture::PureStatelessTransform`, `ChainFormsCrashRepetition::PureDeterministicIdempotent`, `ChainFormsInnerSelections::None`), carrying zero `entropy-port`, zero signature-concrete, and zero algebraic-capability dependencies.
//! Private pure-data `alloy-primitives` and `alloy-sol-types` computations (`keccak256` hashing and `EIP-712` domain-separator and struct-hash framing) stay strictly encapsulated inside this folder with zero vendor types on any public signature or error; every cross-family boundary product enters and exits strictly through its owning product package's pre-decode form descriptor, `accept_chain_forms` acceptance check from [`chain_forms_port::acceptance`], receipt decoder (`decode_receipt`), and form encoder (`try_new`).
//! Move-only single-use products (`SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] and `ClaimVoucherProduct` / `SignedIntentProduct` from [`protocol_products::intent_and_voucher_forms`]) are borrow-inspected without consumption on `Ok` and recovered unchanged by move on every `ValueRefusal` via `EvmChainFormsError::into_family_error` from [`crate::error`], preserving `X33` single-nonce custody and secret-free form-descriptor-only diagnostics (`SecretWrapper` from [`boundary_wrappers::secret_wrapper`]).
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//! - `BS33`
//! - `S32`
//! - `X33`
//!
//! Architectural surface and owned types (with zero production `Default` derives, zero vendor types on the public surface, and zero interior lock guards):
//! - Stage-1 `Base` EVM domain-separation and `EIP-712` framing constants:
//!   - `EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG: &[u8]` (`b"CT-EVM-PRINCIPAL-V1"`, `19` bytes isolating `keccak256`-derived `20`-byte `EvmBytes20` account addresses from statement and intent transcripts).
//!   - `EVM_INTENT_ATTACHMENTS_DOMAIN_TAG: &[u8]` (`b"CT-EVM-INTENT-ATT-V1"`, `20` bytes isolating the `32`-byte `attachmentsDigest` folded from present protocol and borrow-inspected single-use intent attachments).
//!   - `EVM_UNSIGNED_TXID_DOMAIN_TAG: &[u8]` (`b"CT-EVM-UNSIGNED-TXID-V1"`, `23` bytes separating signature-byte-independent `unsigned_txid` from `eip712_signing_digest` so re-signing never mutates replay or deduplication keys per `X33`).
//!   - `EVM_EIP712_DOMAIN_NAME: &str` (`"ChainTorrentBaseIntent"`), `EVM_EIP712_DOMAIN_VERSION: &str` (`"1"`), `EVM_EIP712_DOMAIN_TYPEHASH_SIGNATURE: &str` (`"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"`), and `EVM_EIP712_INTENT_TYPEHASH_SIGNATURE: &str` (`"ChainTorrentIntent(bytes32 caip2ChainIdHash,address targetContract,address actingIdentity,uint8 actionKind,uint64 intentNonce,uint64 expiresAtUnixSeconds,bytes32 callPayloadHash,bytes32 attachmentsDigest)"`), pinning canonical `EIP-712` domain-separator and struct-hash framing computed over private pure-data `alloy-primitives` and `alloy-sol-types`.
//! - Typed constructor parameter struct and concrete member type:
//!   - `EvmChainFormsConcreteConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying `pub settings: EvmChainFormsSettings` from [`crate::settings`].
//!   - `EvmChainFormsConcrete` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`), holding private `declaration: EvmChainFormsDeclaration` from [`crate::declaration`] and private `codec: EvmAbiCodec` from [`canonical_codec::evm_abi`]:
//!     - Infallible constructor `EvmChainFormsConcrete::new(params: EvmChainFormsConcreteConstructorParams) -> Self` constructing `EvmChainFormsDeclaration::new` and `EvmAbiCodec::new` with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!     - Pure projections `const fn settings(&self) -> EvmChainFormsSettings`, `const fn declaration(&self) -> EvmChainFormsDeclaration`, `const fn port_declaration(&self) -> ChainFormsDeclaration` (`EVM_CHAIN_FORMS_MEMBER_DECLARATION`), and `const fn member_identifier(&self) -> ChainFormsIdentifier` (`ChainFormsIdentifier::Evm`).
//! - Cohesive synchronous `IChainFormsPort` implementation from [`chain_forms_port::port`] (zero boxed futures, `&self` shared-reference receiver, direct two-arm `Result<<Method>Output, ChainFormsError>` returns):
//!   - Implements all five operations whole (`derive_principal`, `encode_statement_transcript`, `encode_unsigned_intent_transcript`, `assemble_signed_intent`, and `extract_signed_intent_transcript`), attributing `ChainFormsErrorContext` with `ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)` and `ChainFormsStageKeyContext::Bound(payload.idempotency_key)` via [`crate::error`] and [`boundary_wrappers::idempotency_primitives`].
//!   - On `EncodeStatementTranscriptInput::RecipientPopRegistration(input)` over `RecipientPopTranscriptInput` from [`chain_forms_port::port`], pre-decode checks, receipt decoding, and canonical `EvmWords256` recipient PoP framing bind `input.registry_contract` (`PrincipalId` under `PrincipalIdFormDescriptor::EvmBytes20`) and `input.registrant_pq_key_commitment` (`PqKeyCommitment` under `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`) alongside `input.caip2_chain_id`, `input.compatibility_statement`, and `input.pop_statement` (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
//!   - Rationale for signature-free `canonical_unsigned_transcript_bytes` schema shared by `encode_unsigned_intent_transcript` and `extract_signed_intent_transcript`: `EvmSignedIntentView` in [`protocol_products::intent_and_voucher_forms`] persists `eip712_domain_separator` and `eip712_struct_hash` (which already commit to `attachmentsDigest`) alongside the unsigned call fields without storing `attachmentsDigest` separately.
//!     Framing `canonical_unsigned_transcript_bytes` strictly from `[CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG, chain_id, target_contract, acting_identity, action_kind, intent_nonce, expires_at_unix_seconds, eip712_domain_separator, eip712_struct_hash, eip712_signing_digest, call_payload]` (`480..=1_573_312` bytes, exact `32`-byte `EvmWords256` multiples within `MAX_INTENT_TRANSCRIPT_WIRE_BYTES = 1_573_504`) guarantees bit-for-bit identical `ChainIntentTranscriptProduct` and `unsigned_txid` across `encode_unsigned_intent_transcript`, `assemble_signed_intent`, and `extract_signed_intent_transcript` and across re-signing with distinct signature bytes (`BS33`, `X33`).
//!   - Direct secret-free workspace `tracing` instrumentation on every `IChainFormsPort` operation: enters an operation span carrying the run-key / `StageIdempotencyKey` correlation identifier summary, `stage = operation.name()`, and `member = ChainFormsIdentifier::Evm.name()`, and emits a structured outcome event carrying `duration_ns` plus, on refusal, `disposition` and closed `error_kind` or `refusal_detail` spellings (`name()`), never logging raw secret or single-use payload bytes.
//! - Test-support and contract-verification surface behind `#[cfg(any(test, feature = "test-support"))]` and `#[cfg(test)]`:
//!   - `#[derive(Default)]` `Option`-override builders `EvmChainFormsConcreteConstructorParamsOverrides`, `build_evm_chain_forms_concrete_constructor_params`, and `build_evm_chain_forms_concrete`.
//!   - `#[cfg(test)]` contract and instrumentation tests exercising `EvmChainFormsConcrete` through `call_chain_forms`, `run_chain_forms_producer_contract`, and `run_chain_forms_consumer_contract` from [`chain_forms_port::call`] with persisted regression replay, and proving direct `tracing` span/event emission exclusively through `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`, zero local `tracing::Subscriber` implementations or capture harnesses).
//!
//! Branches (`EvmChainFormsConcrete::new`, `settings`, `declaration`, `port_declaration`, and `member_identifier`):
//! - `BRANCH-CONCRETE-CONSTRUCT-AND-PROJECT`:
//!   Condition: `EvmChainFormsConcrete::new(EvmChainFormsConcreteConstructorParams { settings })` is called, or an admitted `EvmChainFormsConcrete` is queried via `settings(&self)`, `declaration(&self)`, `port_declaration(&self)`, or `member_identifier(&self)`.
//!   Decision: constructs `EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams { settings })` and `EvmAbiCodec::new(EvmAbiCodecConstructorParams {})` with zero runtime checks, `unwrap`, `expect`, or `panic!`, and projects the fixed Stage-1 `Base` EVM settings, static declaration, `EVM_CHAIN_FORMS_MEMBER_DECLARATION`, and `ChainFormsIdentifier::Evm`.
//!   Dependency: `EvmChainFormsSettings` from [`crate::settings`], `EvmChainFormsDeclaration::new` from [`crate::declaration`], `EvmAbiCodec::new` from [`canonical_codec::evm_abi`], and `ChainFormsDeclaration` / `ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   Outcome: returns `EvmChainFormsConcrete`, `EvmChainFormsSettings`, `EvmChainFormsDeclaration`, `ChainFormsDeclaration`, or `ChainFormsIdentifier::Evm`.
//!
//! Branches (`IChainFormsPort::derive_principal` on `EvmChainFormsConcrete`):
//! - `BRANCH-DERIVE-PRINCIPAL-RESUME-BY-KEY-REFUSED`:
//!   Condition: `payload.envelope` is `DerivePrincipalInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption fail-closed before descriptor inspection or decoding because `EvmChainFormsConcrete` declares `ChainFormsEffectPosture::PureStatelessTransform` with zero durable idempotency-store custody, and emits a secret-free direct `tracing` outcome event naming `ChainFormsOperationKind::DerivePrincipal.name()`, `ChainFormsDisposition::PreEffectFailure.name()`, and `KeyPayloadMismatch`.
//!   Dependency: `EvmChainFormsErrorContext::to_port_context` from [`crate::error`], `ChainFormsError::new` and `ChainFormsRefusalDetail::KeyPayloadMismatch` from [`chain_forms_port::error`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` carrying `ChainFormsDisposition::PreEffectFailure`, `ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)`, `ChainFormsStageKeyContext::Bound(payload.idempotency_key)`, `ChainFormsRefusalDetail::KeyPayloadMismatch`, and zero unconsumed single-use inputs.
//! - `BRANCH-DERIVE-PRINCIPAL-SLOT-OR-ACCEPTANCE-REFUSED`:
//!   Condition: `payload.envelope` is `DerivePrincipalInvocationEnvelope::Fresh(input)`, and `input` is `DerivePrincipalInput::PqNativePrincipal(_)` (disagreeing with `EvmBytes20`), `params.expected_identity_form != ChainIdentityFormDescriptor::EvmBytes20`, any received product's pre-decode `form_descriptor()` disagrees with `params.expected_compatibility_form` or `params.input_forms` (`ChainIdentityInputForms::EvmBytes20`), or `accept_chain_forms` returns `Err(composition_refusal)` or an output form disagreeing with `params.expected_identity_form`.
//!   Decision: inspects closed input variants and pre-decode form descriptors before decoding any payload bytes, delegates pre-decode acceptance to `accept_chain_forms` over `self.declaration.port_declaration()`, `params.plan_params`, `ChainFormsOperationInputForms::DerivePrincipal`, and `ChainFormsSingleUseInspection::FoldDeclarationOnly`, builds `EvmChainFormsError` (`ChainFormsDisposition::ValueRefusal`, `WithoutInputRecovery`, `ReceiptAcceptance` or `PrincipalDerivation`), emits a secret-free direct `tracing` outcome event, and converts via `into_family_error` (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `EvmChainFormsDeclaration::port_declaration` from [`crate::declaration`], `accept_chain_forms` from [`chain_forms_port::acceptance`], `EvmChainFormsError::new` and `EvmChainFormsError::into_family_error` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recoverable via `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-DERIVE-PRINCIPAL-DECODE-OR-SUITE-REFUSED`:
//!   Condition: pre-decode descriptor checks and `accept_chain_forms` succeed for `DerivePrincipalInput::EvmAccount(binding)`, and receipt decoding fails on `binding.compatibility_statement.decode_receipt`, `binding.handshake_key_commitment.decode_receipt`, `binding.pq_key_commitment.decode_receipt`, or `binding.did_document_anchor.decode_receipt`, or the decoded `CompatibilityStatementView` reports `chain_forms() != SuiteChainFormsIdentifier::Evm` or an unadmitted `capability_choice()`, or `pq_key_commitment` decodes outside `PqKeyCommitmentView::InitialAnchor`, or `EvmAbiCodec::encode_frame` / `PrincipalId::try_new` rejects an all-zero derived address.
//!   Decision: receipt-decodes all four boundary products strictly through their owning package decoders, enforces `SuiteChainFormsIdentifier::Evm` and mandatory Day-1 `InitialMlDsa87Anchor` invariants (`X33`), classifies any refusal into `EvmChainFormsError` (`ChainFormsDisposition::ValueRefusal`, `WithoutInputRecovery`, `PrincipalDerivation` or `PrivateCodec`), emits a secret-free direct `tracing` outcome event, and converts via `into_family_error` (`CR-09`, `LC-13`, `X33`).
//!   Dependency: `CompatibilityStatementProduct::decode_receipt` from [`protocol_products::compatibility_suite`], `HandshakeKeyCommitment::decode_receipt`, `PqKeyCommitment::decode_receipt`, and `DidDocumentAnchor::decode_receipt` from [`protocol_products::key_commitment`], `EvmChainFormsDeclaration::admits_capability_choice` from [`crate::declaration`], `EvmChainFormsError` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recoverable via `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-DERIVE-PRINCIPAL-EVM-BYTES20-SUCCESS`:
//!   Condition: pre-decode checks, `accept_chain_forms`, and all four receipt decoders succeed for `DerivePrincipalInput::EvmAccount(binding)` under `SuiteChainFormsIdentifier::Evm`, `InitialMlDsa87Anchor`, and `ChainIdentityFormDescriptor::EvmBytes20`.
//!   Decision: frames the canonical `32`-byte-word `EvmAbiCodec` principal-derivation preimage (`[Bytes(EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG), Bytes64(suite_id), Uint16(handshake.scheme_id.wire_code()), Bytes64(handshake.commitment), Uint16(pq.scheme_id.wire_code()), Bytes64(pq.commitment), Bytes64(did_jcs_anchor_digest)]`) via `EvmAbiCodec::encode_frame`, hashes it with private `alloy-primitives::keccak256`, extracts the trailing `20` bytes (`digest[12..32]`), constructs `PrincipalId::try_new` under `PrincipalIdFormDescriptor::EvmBytes20` (`EVM_PRINCIPAL_ID_BYTES = 20`), and emits a secret-free direct `tracing` outcome event (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `FieldFrameSchema::try_new` and `FieldFrame::try_new` from [`canonical_codec::field_frame`], `EvmAbiCodec::encode_frame` from [`canonical_codec::evm_abi`], `PrincipalId::try_new` from [`protocol_products::deployment_identity`], private `alloy-primitives::keccak256`, and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(DerivePrincipalOutput { identity_form: ChainIdentityFormDescriptor::EvmBytes20, word_layout: ChainWordLayout::EvmWords256, derived_principal, pq_key_commitment: binding.pq_key_commitment, did_document_anchor: binding.did_document_anchor })`.
//!
//! Branches (`IChainFormsPort::encode_statement_transcript` on `EvmChainFormsConcrete`):
//! - `BRANCH-ENCODE-STATEMENT-RESUME-BY-KEY-REFUSED`:
//!   Condition: `payload.envelope` is `EncodeStatementTranscriptInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption fail-closed before descriptor inspection or decoding because `EvmChainFormsConcrete` declares `ChainFormsEffectPosture::PureStatelessTransform`, and emits a secret-free direct `tracing` outcome event naming `ChainFormsOperationKind::EncodeStatementTranscript.name()`, `ChainFormsDisposition::PreEffectFailure.name()`, and `KeyPayloadMismatch`.
//!   Dependency: `EvmChainFormsErrorContext::to_port_context` from [`crate::error`], `ChainFormsError::new` and `ChainFormsRefusalDetail::KeyPayloadMismatch` from [`chain_forms_port::error`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` carrying `ChainFormsDisposition::PreEffectFailure`, `ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)`, `ChainFormsStageKeyContext::Bound(payload.idempotency_key)`, `ChainFormsRefusalDetail::KeyPayloadMismatch`, and zero unconsumed single-use inputs.
//! - `BRANCH-ENCODE-STATEMENT-SLOT-OR-ACCEPTANCE-REFUSED`:
//!   Condition: `payload.envelope` is `EncodeStatementTranscriptInvocationEnvelope::Fresh(input)`, and `input` (`DeliverySettlement` vs `RecipientPopRegistration`) disagrees with `params.input_forms`, `caip2_chain_id.namespace() != Caip2ChainNamespace::Eip155`, or any received product's pre-decode `form_descriptor()` disagrees with `params.expected_compatibility_form` or `params.input_forms` (including `RecipientPopTranscriptInput::registry_contract` disagreeing with `PrincipalIdFormDescriptor::EvmBytes20` / `forms.principal_form` or `RecipientPopTranscriptInput::registrant_pq_key_commitment` disagreeing with `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` / `forms.pq_anchor_form` on `RecipientPopRegistration`).
//!   Also selected when `params.expected_transcript_form` belongs to `ChainFormsIdentifier::Pq`, or `accept_chain_forms` returns `Err(composition_refusal)` (including off-chain `Q17g` pairwise PoPs, `Grant` on `IdentityScope::Entitlement`, or `PqWords512` / `ProtocolBytes64` mismatches) or a transcript descriptor disagreeing with `params.expected_transcript_form`.
//!   Decision: checks closed input arms and pre-decode form descriptors (including `input.registry_contract.form_descriptor()` against `PrincipalIdFormDescriptor::EvmBytes20` and `input.registrant_pq_key_commitment.form_descriptor()` against `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` on `RecipientPopRegistration`) before decoding any payload bytes, delegates pre-decode acceptance to `accept_chain_forms` under `ChainFormsSingleUseInspection::FoldDeclarationOnly`, classifies the refusal into `EvmChainFormsError` (`ChainFormsDisposition::ValueRefusal`, `WithoutInputRecovery`, `ReceiptAcceptance` / `Eip712Intent` / `DeliveryTranscript` / `PopTranscript`), emits a secret-free direct `tracing` outcome event, and converts via `into_family_error` (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
//!   Dependency: `EvmChainFormsDeclaration::port_declaration` from [`crate::declaration`], `accept_chain_forms` from [`chain_forms_port::acceptance`], `Caip2ChainId::namespace` from [`protocol_products::intent_and_voucher_forms`], `PrincipalId::form_descriptor` from [`protocol_products::deployment_identity`], `PqKeyCommitment::form_descriptor` from [`protocol_products::key_commitment`], `EvmChainFormsError` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recoverable via `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-ENCODE-STATEMENT-DECODE-OR-BINDING-REFUSED`:
//!   Condition: pre-decode checks and `accept_chain_forms` succeed, and receipt decoding fails on `compatibility_statement`, `delivery_statement`, `pop_statement`, `input.registry_contract` (`PrincipalId::decode_receipt` under `PrincipalIdFormDescriptor::EvmBytes20`), or `input.registrant_pq_key_commitment` (`PqKeyCommitment::decode_receipt` under `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` / `PqKeyCommitmentView::InitialAnchor`), or `EvmChainFormsDeclaration::resolve_delivery_transcript_family` / `resolve_pop_transcript_family` or `EvmAbiCodec::encode_frame` / `ChainStatementTranscriptProduct::try_new` returns `Err`.
//!   Also selected when decoded cross-product invariants disagree on `DeliverySettlement` (`chain_forms != SuiteChainFormsIdentifier::Evm`, `suite_id` mismatch, `caip2_chain_id.chain_id() != common.chain_id`, `capability_choice` / `credential_form` / `identity_scope` / `verifier_form` / `statement_version` / `envelope_algebra` mismatch, or non-`EvmBytes20` principal / non-`EvmUint256` entitlement width) or on `RecipientPopRegistration` (`chain_forms != SuiteChainFormsIdentifier::Evm`, `suite_id` mismatch, `capability_choice` / `envelope_algebra` mismatch, or non-`EvmBytes20` `recipient_principal` or `input.registry_contract`).
//!   Also selected when Option C1 commitment-scheme admission fails (`!self.declaration.admits_commitment_scheme` on `compatibility_statement.commitment_scheme()` or `common.asset_root.scheme_id()`, `common.asset_root.scheme_id()` disagrees with `params.input_forms`'s `asset_root_form.scheme_id()`, or `PlaintextKeyed` `common.asset_root.scheme_id()` disagrees with `compatibility_statement.commitment_scheme()`, while preserving universal `CtMerkle512_4kV1` decoupling on `PlaintextPublic`).
//!   Decision: receipt-decodes received products through their owning decoders (including `input.registry_contract` under `PrincipalIdFormDescriptor::EvmBytes20` and `input.registrant_pq_key_commitment` under `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` on `RecipientPopRegistration`), enforces cross-product Stage-1 `Base` EVM consistency and `resolve_delivery_transcript_family` / `resolve_pop_transcript_family` admission, classifies any refusal into `EvmChainFormsError` (`ChainFormsDisposition::ValueRefusal`, `WithoutInputRecovery`, `Declaration` / `PortDeclaration` / `DeliveryTranscript` / `PopTranscript` / `WordAlignment` / `WireLengthOutOfBounds` / `PrivateCodec`), emits a secret-free direct `tracing` outcome event, and converts via `into_family_error` (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
//!   Dependency: `CompatibilityStatementProduct::decode_receipt` from [`protocol_products::compatibility_suite`], `DeliveryStatementProduct::decode_receipt` from [`protocol_products::delivery_statements`], `PopStatementProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`], `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`], `EvmChainFormsDeclaration::resolve_delivery_transcript_family` and `resolve_pop_transcript_family` from [`crate::declaration`], `EvmChainFormsError` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recoverable via `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-ENCODE-STATEMENT-DELIVERY-CHAINED-SCHNORR-SUCCESS`:
//!   Condition: `Fresh(EncodeStatementTranscriptInput::DeliverySettlement(input))` passes pre-decode checks, `accept_chain_forms`, receipt decoding, cross-product consistency checks, and `resolve_delivery_transcript_family` yields `EvmDeliveryTranscriptFamily::ChainedSchnorr`.
//!   Decision: encodes the `32`-byte-word-aligned (`EvmWords256`, `EVM_WORD_BYTES = 32`) canonical EVM ABI delivery transcript frame via `EvmAbiCodec::encode_frame` over `CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG`, `chain_id`, `suite_id`, `statement_form`, `verifier_form`, `credential_form`, `identity_scope`, `purpose`, `entitlement_contract`, `asset_root_scheme`, `asset_root`, `parameter_set_digest`, `source_entitlement`, `target_entitlement`, `old_interval`, `new_interval`, `author_principal`, `recipient_principal`, `recipient_pq_key_commitment`, `expiry_unix_seconds`, and `previous_envelope_digest` where `statement_form.chains_previous_envelope()`.
//!   Hashes the canonical frame with private `alloy-primitives::keccak256` to a `32`-byte `transcript_digest`, constructs `ChainStatementTranscriptProduct::try_new` under `ChainStatementTranscriptFormDescriptor::Delivery(ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr)` and `DeliveryStatementTranscriptSummary`, and emits a secret-free direct `tracing` outcome event (`CR-09`, `LC-13`, `BS33`).
//!   Dependency: `EvmAbiCodec::encode_frame` from [`canonical_codec::evm_abi`], `FieldFrameSchema::try_new` and `FieldFrame::try_new` from [`canonical_codec::field_frame`], `ChainStatementTranscriptProduct::try_new` from [`chain_forms_port::declaration`], `PrincipalId::decode_receipt` / `EntitlementId::decode_receipt` / `IntervalIndex::decode_receipt` / `CompatibilitySuiteId::decode_receipt` / `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`], `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`], `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`], `AlgebraicCapabilityChoice` / `CredentialForm` / `IdentityScope` from [`protocol_products::credential_forms`], private `alloy-primitives::keccak256`, and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(EncodeStatementTranscriptOutput)` carrying `ChainStatementTranscriptFormDescriptor::Delivery(EvmChainedSchnorr)`, `ChainWordLayout::EvmWords256`, `ChainStatementTranscriptProduct`, and `StatementTranscriptBindingSummary::DeliverySettlement`.
//! - `BRANCH-ENCODE-STATEMENT-DELIVERY-UNCHAINED-LNP22-SUCCESS`:
//!   Condition: `Fresh(EncodeStatementTranscriptInput::DeliverySettlement(input))` passes pre-decode checks, `accept_chain_forms`, receipt decoding, cross-product consistency checks, and `resolve_delivery_transcript_family` yields `EvmDeliveryTranscriptFamily::UnchainedLnp22` (Category 5 or Category 3 `Module-LWE`, `Regime B` or `Regime A`).
//!   Decision: encodes the `32`-byte-word-aligned (`EvmWords256`) canonical EVM ABI unchained delivery transcript frame via `EvmAbiCodec::encode_frame`, hashes it with private `alloy-primitives::keccak256` to a `32`-byte `transcript_digest`, constructs `ChainStatementTranscriptProduct::try_new` under `ChainStatementTranscriptFormDescriptor::Delivery(ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22)` and `DeliveryStatementTranscriptSummary`, and emits a secret-free direct `tracing` outcome event (`CR-09`, `LC-13`, `BS33`).
//!   Dependency: `EvmAbiCodec::encode_frame` from [`canonical_codec::evm_abi`], `FieldFrameSchema::try_new` and `FieldFrame::try_new` from [`canonical_codec::field_frame`], `ChainStatementTranscriptProduct::try_new` from [`chain_forms_port::declaration`], private `alloy-primitives::keccak256`, and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(EncodeStatementTranscriptOutput)` carrying `ChainStatementTranscriptFormDescriptor::Delivery(EvmUnchainedLnp22)`, `ChainWordLayout::EvmWords256`, `ChainStatementTranscriptProduct`, and `StatementTranscriptBindingSummary::DeliverySettlement`.
//! - `BRANCH-ENCODE-STATEMENT-DELIVERY-ALTERNATIVE-D-CONJUNCTIVE-SUCCESS`:
//!   Condition: `Fresh(EncodeStatementTranscriptInput::DeliverySettlement(input))` passes pre-decode checks, `accept_chain_forms`, receipt decoding, cross-product consistency checks, and `resolve_delivery_transcript_family` yields `EvmDeliveryTranscriptFamily::AlternativeDConjunctive` (carrying mandatory non-zero `64`-byte `shared_t3_context_digest` per `S32`, refusing `Grant`).
//!   Decision: encodes the `32`-byte-word-aligned (`EvmWords256`) canonical EVM ABI conjunctive delivery transcript frame including `Bytes64(shared_t3_context_digest)` (and `previous_envelope_digest` on transfer forms) via `EvmAbiCodec::encode_frame`, hashes it with private `alloy-primitives::keccak256` to a `32`-byte `transcript_digest`, constructs `ChainStatementTranscriptProduct::try_new` under `ChainStatementTranscriptFormDescriptor::Delivery(ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive)` with `EvmConjunctiveDeliveryTranscriptView` and `DeliveryStatementTranscriptSummary`, and emits a secret-free direct `tracing` outcome event (`CR-09`, `LC-13`, `BS33`, `S32`).
//!   Dependency: `EvmAbiCodec::encode_frame` from [`canonical_codec::evm_abi`], `FieldFrameSchema::try_new` and `FieldFrame::try_new` from [`canonical_codec::field_frame`], `ChainStatementTranscriptProduct::try_new` from [`chain_forms_port::declaration`], private `alloy-primitives::keccak256`, and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(EncodeStatementTranscriptOutput)` carrying `ChainStatementTranscriptFormDescriptor::Delivery(EvmAlternativeDConjunctive)`, `ChainWordLayout::EvmWords256`, `ChainStatementTranscriptProduct`, and `StatementTranscriptBindingSummary::DeliverySettlement`.
//! - `BRANCH-ENCODE-STATEMENT-RECIPIENT-POP-SUCCESS`:
//!   Condition: `Fresh(EncodeStatementTranscriptInput::RecipientPopRegistration(input))` passes pre-decode checks, `accept_chain_forms`, receipt decoding (including `input.registry_contract` under `PrincipalIdFormDescriptor::EvmBytes20` and `input.registrant_pq_key_commitment` under `PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor` / `PqKeyCommitmentView::InitialAnchor`), cross-product consistency checks, and `resolve_pop_transcript_family` yields `EvmPopTranscriptFamily::{ClassicalSchnorr, MlweT1ShortKey, AlternativeDDual}` (excluding off-chain `Q17g` pairwise PoPs).
//!   Decision: encodes the `32`-byte-word-aligned (`EvmWords256`) canonical EVM ABI recipient PoP transcript frame (binding `CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG`, `input.caip2_chain_id.chain_id()`, `suite_id`, `pop_form`, `envelope_algebra`, `public_key_form`, `input.registry_contract` `Bytes20`, `recipient_principal` `Bytes20`, `input.registrant_pq_key_commitment` `Bytes64`, and the decoded recipient public-key digest `Bytes64`) via `EvmAbiCodec::encode_frame`.
//!   Hashes the canonical frame with private `alloy-primitives::keccak256` to a `32`-byte `transcript_digest`, constructs `ChainStatementTranscriptProduct::try_new` under `ChainStatementTranscriptFormDescriptor::RecipientPop(pop_family.to_port_descriptor())` embedding `input.registry_contract` and `input.registrant_pq_key_commitment` into `EvmRecipientPopTranscriptView` and `RecipientPopTranscriptSummary`, and emits a secret-free direct `tracing` outcome event (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
//!   Dependency: `EvmAbiCodec::encode_frame` from [`canonical_codec::evm_abi`], `FieldFrameSchema::try_new` and `FieldFrame::try_new` from [`canonical_codec::field_frame`], `ChainStatementTranscriptProduct::try_new` from [`chain_forms_port::declaration`], `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`], `EvmPopTranscriptFamily::to_port_descriptor` from [`crate::declaration`], private `alloy-primitives::keccak256`, and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(EncodeStatementTranscriptOutput)` carrying `ChainStatementTranscriptFormDescriptor::RecipientPop(pop_family.to_port_descriptor())`, `ChainWordLayout::EvmWords256`, `ChainStatementTranscriptProduct`, and `StatementTranscriptBindingSummary::RecipientPopRegistration` (populated with `input.registrant_pq_key_commitment` alongside the decoded `registrant_principal`).
//!
//! Branches (`IChainFormsPort::encode_unsigned_intent_transcript` on `EvmChainFormsConcrete`):
//! - `BRANCH-ENCODE-UNSIGNED-INTENT-RESUME-BY-KEY-REFUSED`:
//!   Condition: `payload.envelope` is `EncodeUnsignedIntentTranscriptInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption fail-closed before descriptor inspection or decoding because `EvmChainFormsConcrete` declares `ChainFormsEffectPosture::PureStatelessTransform`, and emits a secret-free direct `tracing` outcome event naming `ChainFormsOperationKind::EncodeUnsignedIntentTranscript.name()`, `ChainFormsDisposition::PreEffectFailure.name()`, and `KeyPayloadMismatch`.
//!   Dependency: `EvmChainFormsErrorContext::to_port_context` from [`crate::error`], `ChainFormsError::new` and `ChainFormsRefusalDetail::KeyPayloadMismatch` from [`chain_forms_port::error`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` carrying `ChainFormsDisposition::PreEffectFailure`, `ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)`, `ChainFormsStageKeyContext::Bound(payload.idempotency_key)`, `ChainFormsRefusalDetail::KeyPayloadMismatch`, and zero unconsumed single-use inputs.
//! - `BRANCH-ENCODE-UNSIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED`:
//!   Condition: `payload.envelope` is `EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(input)`, and `params.expected_intent_transcript_form != ChainIntentTranscriptFormDescriptor::EvmEip712`, `input.caip2_chain_id.namespace() != Caip2ChainNamespace::Eip155`, `input.intent_nonce.replay_mode() != ReplayKeyingModeIdentifier::IntentCounter` (`X33`), or any core, protocol-attachment, or single-use-attachment descriptor disagrees with `params.input_forms` (including missing or unexpected `SingleUseWrapper` on `RegisterDeployment`, missing or unexpected `ClaimVoucherProduct` on `ClaimEscrow`, secret-backed single-use wrapper on a public chain slot, or missing `RotationGuardedMlDsa87` `PqKeyCommitment` on `RotatePqKeyCommitment`).
//!   Also selected when `accept_chain_forms` (with `ChainFormsSingleUseInspection::ReceiptWrapper(wrapper.form_descriptor())` when `SingleUseAllocation(ref wrapper)` is present and `FoldDeclarationOnly` otherwise) returns `Err(composition_refusal)` or an output form disagreeing with `ChainIntentTranscriptFormDescriptor::EvmEip712`.
//!   Decision: inspects all descriptors by shared borrow without consuming any single-use input, runs `accept_chain_forms`, moves any present `SingleUseAllocation(wrapper)` (`ChainFormsSingleUseInput::BoundaryWrapper`) and `ClaimVoucher(voucher)` (`ChainFormsSingleUseInput::ClaimVoucher`) from `input.single_use_attachments` into `EvmChainFormsFailureClassification::PreEffectRecovered` under `ChainFormsPreEffectDisposition::ValueRefusal` (or `WithoutInputRecovery` under `ChainFormsDisposition::ValueRefusal` when both are `Absent`), emits a secret-free direct `tracing` outcome event, and converts via `EvmChainFormsError::into_family_error` (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `EvmChainFormsDeclaration::port_declaration` and `admits_single_use_form` from [`crate::declaration`], `accept_chain_forms` from [`chain_forms_port::acceptance`], `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`], `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`], `Caip2ChainId::namespace` / `IntentNonce::replay_mode` / `ClaimVoucherProduct::form_descriptor` from [`protocol_products::intent_and_voucher_forms`], `ChainFormsDisposition` / `ChainFormsPreEffectDisposition` / `ChainFormsSingleUseInput` from [`chain_forms_port::error`], `EvmChainFormsError::new` and `into_family_error` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recovering every supplied `SingleUseWrapper` and `ClaimVoucherProduct` unchanged by move and preserving `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-ENCODE-UNSIGNED-INTENT-DECODE-OR-INVARIANT-REFUSED`:
//!   Condition: pre-decode checks and `accept_chain_forms` pass, and `input.expires_at_unix_seconds == 0`, `input.call_payload.len()` lies outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`, `target_contract` or `acting_identity` fails `PrincipalId::decode_receipt` under `PrincipalIdFormDescriptor::EvmBytes20`, or any present `protocol_attachments` product fails its owning package's `decode_receipt` (including `hash_card.decode_receipt` gated by present `admitted_release_set`, `statement_transcript.decode_receipt` verifying `EvmWords256` layout, or `pq_key_commitment.decode_receipt` enforcing `RotationGuardedMlDsa87` on `RotatePqKeyCommitment`).
//!   Also selected when borrow-only inspection of present `SingleUseAllocation(ref wrapper)` fails `SingleUseWrapper::inspect_for_receipt` under `DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor()` or non-zero `V1`-prefixed `65`-byte `DeploymentId` framing, present `ClaimVoucher(ref voucher)` fails `ClaimVoucherProduct::decode_receipt` under `ClaimVoucherFormDescriptor::BaseDualSigned` or disagrees with `input.caip2_chain_id.chain_id()`, or `EvmAbiCodec::encode_frame` / `ChainIntentTranscriptProduct::try_new` returns `Err`.
//!   Decision: receipt-decodes core and attached products without consuming single-use wrappers, moves any present `SingleUseWrapper` and `ClaimVoucherProduct` into `EvmChainFormsError` (`PreEffectRecovered` under `ChainFormsPreEffectDisposition::ValueRefusal` when non-empty / `WithoutInputRecovery` under `ChainFormsDisposition::ValueRefusal` when empty, detail `Eip712Intent` / `WireLengthOutOfBounds` / `SingleUseCustody` / `WordAlignment` / `PortDeclaration` / `PrivateCodec`), emits a secret-free direct `tracing` outcome event, and converts via `into_family_error` (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `PrincipalId::decode_receipt` / `ContentTermsProduct::decode_receipt` / `PaymentAssetId::decode_receipt` / `DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`], `ReleaseCompatibilitySetProduct::decode_receipt` and `DeploymentHashCardProduct::decode_receipt` from [`protocol_products::compatibility_suite`], `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`], `ChainStatementTranscriptProduct::decode_receipt` from [`chain_forms_port::declaration`], `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`], `ClaimVoucherProduct::decode_receipt` from [`protocol_products::intent_and_voucher_forms`], `ChainFormsDisposition` / `ChainFormsPreEffectDisposition` / `ChainFormsSingleUseInput` from [`chain_forms_port::error`], `EvmChainFormsError` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recovering every supplied `SingleUseWrapper` and `ClaimVoucherProduct` unchanged by move and preserving `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-ENCODE-UNSIGNED-INTENT-EIP712-SUCCESS`:
//!   Condition: pre-decode checks, `accept_chain_forms`, scalar bounds, and all core, protocol-attachment, and borrow-only single-use receipt checks succeed for `Fresh(input)` under `Caip2ChainNamespace::Eip155` and `ReplayKeyingModeIdentifier::IntentCounter`.
//!   Decision: folds present protocol and borrow-inspected single-use attachments into a `32`-byte `attachments_digest` under `EVM_INTENT_ATTACHMENTS_DOMAIN_TAG`, and computes canonical `EIP-712` `eip712_domain_separator` (`EVM_EIP712_DOMAIN_NAME`, `EVM_EIP712_DOMAIN_VERSION`, `chain_id`, `target_contract`), `eip712_struct_hash`, and `eip712_signing_digest` (`keccak256(0x19 || 0x01 || eip712_domain_separator || eip712_struct_hash)`) via private pure-data `alloy-primitives` and `alloy-sol-types`.
//!   Encodes the `11`-field signature-free `32`-byte-word-aligned `canonical_unsigned_transcript_bytes` (`480..=1_573_312` bytes, `EvmWords256` multiple within `MAX_INTENT_TRANSCRIPT_WIRE_BYTES`) via `EvmAbiCodec::encode_frame`, computes signature-byte-independent `unsigned_txid` (`keccak256(EVM_UNSIGNED_TXID_DOMAIN_TAG || eip712_signing_digest || canonical_unsigned_transcript_bytes)` per `X33`), constructs `ChainIntentTranscriptProduct::try_new` under `ChainIntentTranscriptFormDescriptor::EvmEip712`, and emits a secret-free direct `tracing` outcome event (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `FieldFrameSchema::try_new` and `FieldFrame::try_new` from [`canonical_codec::field_frame`], `EvmAbiCodec::encode_frame` from [`canonical_codec::evm_abi`], `ChainIntentTranscriptProduct::try_new` from [`chain_forms_port::declaration`], private `alloy-primitives` and `alloy-sol-types`, and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(EncodeUnsignedIntentTranscriptOutput { intent_transcript_form: ChainIntentTranscriptFormDescriptor::EvmEip712, word_layout: ChainWordLayout::EvmWords256, caip2_namespace: Caip2ChainNamespace::Eip155, intent_transcript, returned_single_use_attachments: input.single_use_attachments })` returning all borrow-inspected single-use wrappers unconsumed by move.
//!
//! Branches (`IChainFormsPort::assemble_signed_intent` on `EvmChainFormsConcrete`):
//! - `BRANCH-ASSEMBLE-SIGNED-INTENT-RESUME-BY-KEY-REFUSED`:
//!   Condition: `payload.envelope` is `AssembleSignedIntentInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption fail-closed before descriptor inspection or decoding because `EvmChainFormsConcrete` declares `ChainFormsEffectPosture::PureStatelessTransform`, and emits a secret-free direct `tracing` outcome event naming `ChainFormsOperationKind::AssembleSignedIntent.name()`, `ChainFormsDisposition::PreEffectFailure.name()`, and `KeyPayloadMismatch`.
//!   Dependency: `EvmChainFormsErrorContext::to_port_context` from [`crate::error`], `ChainFormsError::new` and `ChainFormsRefusalDetail::KeyPayloadMismatch` from [`chain_forms_port::error`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` carrying `ChainFormsDisposition::PreEffectFailure`, `ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)`, `ChainFormsStageKeyContext::Bound(payload.idempotency_key)`, `ChainFormsRefusalDetail::KeyPayloadMismatch`, and zero unconsumed single-use inputs.
//! - `BRANCH-ASSEMBLE-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED`:
//!   Condition: `payload.envelope` is `AssembleSignedIntentInvocationEnvelope::Fresh(input)`, and `params.expected_signed_intent_form != SignedIntentFormDescriptor::EvmEip712`, `input.intent_transcript.form_descriptor() != ChainIntentTranscriptFormDescriptor::EvmEip712`, `input.signer_key_commitment` arm or pre-decode `form_descriptor()` disagrees with `params.input_forms.signer_key_commitment_form`, `input.signer_scheme != params.input_forms.signer_scheme`, or `accept_chain_forms` returns `Err(composition_refusal)` (including non-`ML-DSA-87` `RotatePqKeyCommitment` signers `X33`, `Handshake` commitment on `RotatePqKeyCommitment`, or `Pq` descriptors) or an output descriptor disagreeing with `params.expected_signed_intent_form`.
//!   Decision: checks pre-decode descriptors and `accept_chain_forms` ahead of payload decoding, wraps refusal into `EvmChainFormsError` (`ChainFormsDisposition::ValueRefusal`, `WithoutInputRecovery`, `ReceiptAcceptance` / `SignerAuthority` / `Eip712Intent`), emits a secret-free direct `tracing` outcome event, and converts via `into_family_error` (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `EvmChainFormsDeclaration::port_declaration` from [`crate::declaration`], `accept_chain_forms` from [`chain_forms_port::acceptance`], `EvmChainFormsError` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recoverable via `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-ASSEMBLE-SIGNED-INTENT-DECODE-AUTHORITY-OR-SIGNATURE-REFUSED`:
//!   Condition: pre-decode checks and `accept_chain_forms` pass, and `input.intent_transcript.decode_receipt` fails or yields non-`EvmEip712`, `tx_view.target_contract` or `tx_view.acting_identity` fails `PrincipalId::decode_receipt` under `EvmBytes20`, `self.declaration.admit_intent_signer_scheme` refuses `(input.signer_scheme, tx_view.action_kind)` (`X33` `ML-DSA-87`-only `RotatePqKeyCommitment`, zero `Secp256k1` rotation/migration authority) or `tx_view.action_kind != params.input_forms.action_kind`, `signer_key_commitment` receipt decoding (`HandshakeKeyCommitment::decode_receipt` or `PqKeyCommitment::decode_receipt`) fails or yields `scheme_id != input.signer_scheme`, `input.signature_bytes` violates `signature_byte_bounds_for_scheme(input.signer_scheme)` or is all-zero, or `SignedIntentProduct::try_new` / `expose_for_custody` returns `Err`.
//!   Decision: enforces receipt conformance, `X33` rotation signer authority, `LC-13` `8`-scheme device-registry commitment consistency, and exact per-scheme non-zero signature byte bounds without cryptographic verification (zero signature-concrete dependency), wraps refusal into `EvmChainFormsError` (`ChainFormsDisposition::ValueRefusal`, `WithoutInputRecovery`, `Declaration` / `PortDeclaration` / `SignerAuthority` / `Eip712Intent` / `WireLengthOutOfBounds` / `PrivateCodec`), emits a secret-free direct `tracing` outcome event, and converts via `into_family_error` (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `ChainIntentTranscriptProduct::decode_receipt` from [`chain_forms_port::declaration`], `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `HandshakeKeyCommitment::decode_receipt` and `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`], `EvmChainFormsDeclaration::admit_intent_signer_scheme` from [`crate::declaration`], `signature_byte_bounds_for_scheme` and `SignedIntentProduct::try_new` from [`protocol_products::intent_and_voucher_forms`], `EvmChainFormsError` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recoverable via `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-ASSEMBLE-SIGNED-INTENT-EVM-EIP712-SUCCESS`:
//!   Condition: pre-decode checks, `accept_chain_forms`, transcript and signer-commitment receipt decoding, `admit_intent_signer_scheme`, and per-scheme non-zero signature byte-bound checks all succeed.
//!   Decision: extracts `20`-byte `target_contract` and `acting_identity` plus the `64`-byte authorizing `signer_key_commitment` (`HandshakeKeyCommitmentView::commitment`, `InitialPqKeyCommitmentView::commitment`, or `RotationGuardedPqKeyCommitmentView::previous_commitment`), constructs move-only `SignedIntentProduct::try_new` (`SignedIntentFormDescriptor::EvmEip712`, `SignedIntentView::EvmEip712`), projects `target_single_use_form` via `input.intent_transcript.target_signed_intent_single_use_form(signed_intent.expose_for_custody()?.len())`, and emits a secret-free direct `tracing` outcome event (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `SignedIntentProduct::try_new` and `SignedIntentProduct::expose_for_custody` from [`protocol_products::intent_and_voucher_forms`], `ChainIntentTranscriptProduct::target_signed_intent_single_use_form` from [`chain_forms_port::declaration`], `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(AssembleSignedIntentOutput { signed_intent_form: SignedIntentFormDescriptor::EvmEip712, target_single_use_form, caip2_chain_id, intent_nonce, signer_scheme: input.signer_scheme, signed_intent })`.
//!
//! Branches (`IChainFormsPort::extract_signed_intent_transcript` on `EvmChainFormsConcrete`):
//! - `BRANCH-EXTRACT-SIGNED-INTENT-RESUME-BY-KEY-REFUSED`:
//!   Condition: `payload.envelope` is `ExtractSignedIntentTranscriptInvocationEnvelope::ResumeByKey`.
//!   Decision: refuses key-only resumption fail-closed before descriptor inspection or decoding because `EvmChainFormsConcrete` declares `ChainFormsEffectPosture::PureStatelessTransform`, and emits a secret-free direct `tracing` outcome event naming `ChainFormsOperationKind::ExtractSignedIntentTranscript.name()`, `ChainFormsDisposition::PreEffectFailure.name()`, and `KeyPayloadMismatch`.
//!   Dependency: `EvmChainFormsErrorContext::to_port_context` from [`crate::error`], `ChainFormsError::new` and `ChainFormsRefusalDetail::KeyPayloadMismatch` from [`chain_forms_port::error`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` carrying `ChainFormsDisposition::PreEffectFailure`, `ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)`, `ChainFormsStageKeyContext::Bound(payload.idempotency_key)`, `ChainFormsRefusalDetail::KeyPayloadMismatch`, and zero unconsumed single-use inputs.
//! - `BRANCH-EXTRACT-SIGNED-INTENT-SLOT-OR-ACCEPTANCE-REFUSED`:
//!   Condition: `payload.envelope` is `ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(input)`, and `params.accepted_signed_intent_form != SignedIntentFormDescriptor::EvmEip712`, `params.expected_intent_transcript_form != ChainIntentTranscriptFormDescriptor::EvmEip712`, `input.signed_intent.form_descriptor() != params.accepted_signed_intent_form`, or `accept_chain_forms` returns `Err(composition_refusal)` or an output descriptor disagreeing with `ChainIntentTranscriptFormDescriptor::EvmEip712`.
//!   Decision: inspects `input.signed_intent.form_descriptor()` by shared borrow alone before decoding, runs `accept_chain_forms`, moves unconsumed `input.signed_intent` into `ChainFormsSingleUseInput::SignedIntent` inside `EvmChainFormsFailureClassification::PreEffectRecovered` under `ChainFormsPreEffectDisposition::ValueRefusal`, emits a secret-free direct `tracing` outcome event, and converts via `EvmChainFormsError::into_family_error` (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `EvmChainFormsDeclaration::port_declaration` from [`crate::declaration`], `accept_chain_forms` from [`chain_forms_port::acceptance`], `SignedIntentProduct::form_descriptor` from [`protocol_products::intent_and_voucher_forms`], `ChainFormsSingleUseInput::SignedIntent` from [`chain_forms_port::error`], `EvmChainFormsError::new` and `into_family_error` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recovering `input.signed_intent` unchanged by move and preserving `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-EXTRACT-SIGNED-INTENT-DECODE-OR-AUTHORITY-REFUSED`:
//!   Condition: pre-decode checks and `accept_chain_forms` succeed, and borrow-only `input.signed_intent.decode_receipt(SignedIntentReceiptParams { accepted_form: SignedIntentFormDescriptor::EvmEip712 })` fails or yields non-`EvmEip712`, `signed_view.caip2_chain_id()` fails or yields non-`Eip155`, `self.declaration.admit_intent_signer_scheme` refuses `(signed_view.signer_scheme, signed_view.action_kind)` (`X33` `ML-DSA-87`-only `RotatePqKeyCommitment`, zero `Secp256k1` rotation/migration authority), or constructing `PrincipalId`, `EvmAbiCodec` unsigned transcript bytes, or `ChainIntentTranscriptProduct` fails.
//!   Decision: borrow-decodes `input.signed_intent` without consuming it, enforces `Eip155` namespace, `EvmBytes20` principal validity, and `X33` rotation signer authority, moves unconsumed `input.signed_intent` into `ChainFormsSingleUseInput::SignedIntent` inside `EvmChainFormsError` (`ChainFormsPreEffectDisposition::ValueRefusal`, `PreEffectRecovered`), emits a secret-free direct `tracing` outcome event, and converts via `into_family_error` (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `SignedIntentProduct::decode_receipt` and `SignedIntentView::caip2_chain_id` from [`protocol_products::intent_and_voucher_forms`], `EvmChainFormsDeclaration::admit_intent_signer_scheme` from [`crate::declaration`], `PrincipalId::try_new` from [`protocol_products::deployment_identity`], `ChainFormsSingleUseInput::SignedIntent` from [`chain_forms_port::error`], `EvmChainFormsError` from [`crate::error`], and direct `tracing` span/event emission.
//!   Outcome: returns `Err(ChainFormsError)` (`ChainFormsDisposition::ValueRefusal`, `Selected(ChainFormsIdentifier::Evm)`, `Bound(payload.idempotency_key)`, recovering `input.signed_intent` unchanged by move and preserving `downcast_member_source::<EvmChainFormsError>()`).
//! - `BRANCH-EXTRACT-SIGNED-INTENT-EVM-EIP712-SUCCESS`:
//!   Condition: pre-decode checks, `accept_chain_forms`, `SignedIntentProduct::decode_receipt`, `Caip2ChainId` (`eip155:<chain_id>`) projection, `EvmBytes20` principal construction, and `admit_intent_signer_scheme` all succeed.
//!   Decision: computes `eip712_signing_digest` (`keccak256(0x19 || 0x01 || eip712_domain_separator || eip712_struct_hash)`), encodes the signature-free `11`-field `32`-byte-word-aligned `canonical_unsigned_transcript_bytes` via `EvmAbiCodec::encode_frame` strictly from the unsigned fields (excluding `signer_scheme`, `signer_key_commitment`, and `signature_bytes` so re-signing leaves `canonical_unsigned_transcript_bytes` and `unsigned_txid` invariant per `X33`), computes `unsigned_txid` (`keccak256(EVM_UNSIGNED_TXID_DOMAIN_TAG || eip712_signing_digest || canonical_unsigned_transcript_bytes)`), builds `ChainIntentTranscriptProduct::try_new` (`EvmEip712`) and `ExtractedIntentSignerSummary`, returns `input.signed_intent` unconsumed by move, and emits a secret-free direct `tracing` outcome event (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `FieldFrameSchema::try_new` and `FieldFrame::try_new` from [`canonical_codec::field_frame`], `EvmAbiCodec::encode_frame` from [`canonical_codec::evm_abi`], `ChainIntentTranscriptProduct::try_new` from [`chain_forms_port::declaration`], `PrincipalId::try_new` from [`protocol_products::deployment_identity`], private `alloy-primitives::keccak256`, and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(ExtractSignedIntentTranscriptOutput { intent_transcript_form: ChainIntentTranscriptFormDescriptor::EvmEip712, word_layout: ChainWordLayout::EvmWords256, intent_transcript, signer_summary, signed_intent: input.signed_intent })` returning `input.signed_intent` unconsumed by move.

mod intent_eip712;
mod intent_encode;
mod intent_signed;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod principal;
mod statement;
mod statement_pop;
mod support;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contract_and_telemetry;
#[cfg(test)]
mod test_intent_signed;
#[cfg(test)]
mod test_intents;
#[cfg(test)]
mod test_statement;
#[cfg(test)]
mod test_statement_pop;

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use chain_forms_port::declaration::{ChainFormsDeclaration, ChainFormsIdentifier};
use chain_forms_port::port::{
    AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
    DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
    EncodeStatementTranscriptParams, EncodeStatementTranscriptPayload,
    EncodeStatementTranscriptReturn, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptPayload, EncodeUnsignedIntentTranscriptReturn,
    ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptReturn, IChainFormsPort,
};

use crate::declaration::{EvmChainFormsDeclaration, EvmChainFormsDeclarationConstructorParams};
use crate::settings::EvmChainFormsSettings;

pub use self::interface::{
    EVM_EIP712_DOMAIN_NAME, EVM_EIP712_DOMAIN_TYPEHASH_SIGNATURE, EVM_EIP712_DOMAIN_VERSION,
    EVM_EIP712_INTENT_TYPEHASH_SIGNATURE, EVM_INTENT_ATTACHMENTS_DOMAIN_TAG,
    EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG, EVM_UNSIGNED_TXID_DOMAIN_TAG, EvmChainFormsConcrete,
    EvmChainFormsConcreteConstructorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EvmChainFormsConcreteConstructorParamsOverrides, build_evm_chain_forms_concrete,
    build_evm_chain_forms_concrete_constructor_params,
};

impl EvmChainFormsConcrete {
    /// Infallibly constructs the Stage-1 `Base` EVM concrete implementation over admitted [`EvmChainFormsSettings`] with zero runtime checks, `unwrap`, `expect`, or `panic!` (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
    #[must_use]
    pub const fn new(params: EvmChainFormsConcreteConstructorParams) -> Self {
        Self {
            declaration: EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams {
                settings: params.settings,
            }),
            codec: EvmAbiCodec::new(EvmAbiCodecConstructorParams),
        }
    }

    /// Projects the admitted Stage-1 `Base` EVM zero-setting configuration value (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn settings(&self) -> EvmChainFormsSettings {
        self.declaration.settings()
    }

    /// Projects the admitted static [`EvmChainFormsDeclaration`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
    #[must_use]
    pub const fn declaration(&self) -> EvmChainFormsDeclaration {
        self.declaration
    }

    /// Projects the canonical [`ChainFormsDeclaration`] equal to [`crate::declaration::EVM_CHAIN_FORMS_MEMBER_DECLARATION`].
    #[must_use]
    pub const fn port_declaration(&self) -> ChainFormsDeclaration {
        self.declaration.port_declaration()
    }

    /// Projects [`ChainFormsIdentifier::Evm`].
    #[must_use]
    pub const fn member_identifier(&self) -> ChainFormsIdentifier {
        self.declaration.member_identifier()
    }
}

impl IChainFormsPort for EvmChainFormsConcrete {
    fn derive_principal(
        &self,
        params: DerivePrincipalParams,
        payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        self.handle_derive_principal(params, payload)
    }

    fn encode_statement_transcript(
        &self,
        params: EncodeStatementTranscriptParams,
        payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        self.handle_encode_statement_transcript(params, payload)
    }

    fn encode_unsigned_intent_transcript(
        &self,
        params: EncodeUnsignedIntentTranscriptParams,
        payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        self.handle_encode_unsigned_intent_transcript(params, payload)
    }

    fn assemble_signed_intent(
        &self,
        params: AssembleSignedIntentParams,
        payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        self.handle_assemble_signed_intent(params, payload)
    }

    fn extract_signed_intent_transcript(
        &self,
        params: ExtractSignedIntentTranscriptParams,
        payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        self.handle_extract_signed_intent_transcript(params, payload)
    }
}
