//! In-process `IIdentityPort` concrete for `IdentityIdentifier::PublisherAuthority` (`ExplicitPublisher`, `NonIrreversible`, `Evm` and `ChainPq`, `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` thumbprint with `priv` forbidden, and `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID anchors).
//!
//! Cross-references:
//! - Intra-package: [`crate::settings`], [`crate::declaration`], [`crate::error`]
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::compatibility_suite`]
//! - Upstream ports: [`hashing_port::declaration`], [`hashing_port::error`], [`hashing_port::port`], [`hashing_port::acceptance`], [`hashing_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::acceptance`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], [`chain_forms_port::call`], [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::acceptance`], [`chain_port::call`], [`identity_port::declaration`], [`identity_port::error`], [`identity_port::port`], [`identity_port::acceptance`], [`identity_port::call`]
//!
//! This terminal in-process concrete folder sits at the top of `concrete-identity-publisher-authority` directly above [`crate::settings`], [`crate::declaration`], and [`crate::error`], carrying zero `tracing` or `telemetry-capture` dependency, zero `Default`, `Arc`/`Rc` ownership, or `unsafe` code, zero production edges to sibling concretes or adapters, and zero vendor types on its public surface.
//! It implements the dynamically dispatchable `Send`-future `IIdentityPort` trait from [`identity_port::port`] exclusively for `IdentityIdentifier::PublisherAuthority` (`DeploymentAuthorityPosture::ExplicitPublisher`, `IdentityFinalityMode::NonIrreversible`), routing every inner cryptographic, transcript, and read-only ledger check strictly through `call_hashing` ([`hashing_port::call`]), `call_signature` ([`signature_port::call`]), `call_chain_forms` ([`chain_forms_port::call`]), and `call_chain` ([`chain_port::call`]) while holding zero lock guards across `.await` points and never blocking its executor thread.
//! On every `IIdentityPort::invoke` call, it runs pre-decode form acceptance via `admit_identity_composition` ([`identity_port::acceptance`]) against its static `IdentityMemberDeclaration` ahead of decoding any received product wrapper and enforces `IW-01@v3` capability-layer separation and `SecretCustodyClass::CustodyProtected` isolation ([`boundary_wrappers::secret_wrapper`]) with zero raw secret bytes crossing the port.
//! It verifies `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` thumbprints (`priv` forbidden, zero mixed `publicKeyJwk`/`publicKeyMultibase`) and `ChainTorrentModuleLweEnvelopeKey2026` RFC 8785 JCS `bytes64` DID anchors (`IW-03@v3`, `S42@v3`), Day-1 `ML-DSA-87` `PqKeyCommitment` rotation self-signatures (`CR-03@v4`), recipient-delivery PoP and chain-canonical principal bindings (`CR-09@v4`, `LC-13@v4`), and explicit-publisher on-chain authority (`PC-01@v3`), surfacing every concrete refusal or inner family error unchanged inside `PublisherAuthorityIdentityError` boxed as `BoxedIdentityMemberError` inside `IdentityError` (`XA-04`).
//! Because `identity-port` is strictly non-irreversible (`IdentityFinalityMode::NonIrreversible`), every `IdentityCallPayload` carries fresh `IdentityPortInput` alongside `StageIdempotencyKey` ([`boundary_wrappers::idempotency_primitives`]) for deterministic child-key derivation (`derive_child`) with zero `ResumeByKey` arm, zero `reconcile` surface, and empty `SingleUseWrapper` consumption ([`boundary_wrappers::single_use_wrapper`]).
//!
//! Requirements:
//! - `IW-01@v3`
//! - `IW-03@v3`
//! - `PC-01@v3`
//! - `S42@v3`
//! - `CR-02@v4`
//! - `CR-03@v4`
//! - `CR-09@v4`
//! - `LC-13@v4`
//! - `XA-04`
//!
//! Architectural surface and owned types (strictly zero production `Default` implementations, zero own `Arc`/`Rc` handles, zero `unsafe`, zero `tracing` or `telemetry-capture` dependencies, and zero concrete or vendor leakage):
//! - Domain-separation byte tags for `hashing-port/call` (`HashingOperationKind::DigestBytes64`, `HashingSecurityTier::PostQuantumCategory5`, `HashingByteInputRole::DomainMessage`):
//!   - `DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG: &[u8] = b"CT-DID-JCS-ANCHOR-V1"` (`20` bytes isolating RFC 8785 JCS DID-document `bytes64` anchor digests).
//!   - `RFC9964_AKP_THUMBPRINT_DOMAIN_TAG: &[u8] = b"CT-RFC9964-AKP-THUMBPRINT-V1"` (`28` bytes isolating `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` JWK thumbprint verification over canonical `{"alg":...,"kty":"AKP","pub":...}` bytes with `"priv"` strictly forbidden).
//!   - `ENVELOPE_PUBLIC_KEY_DIGEST_DOMAIN_TAG: &[u8] = b"CT-ENVELOPE-PK-DIGEST-V1"` (`24` bytes isolating recipient-delivery `EnvelopePublicKeyProduct` `bytes64` digests).
//!   - `PQ_ROTATION_SIGNATURE_CONTEXT: &[u8] = b"CT-PQ-ANCHOR-ROTATION-V1"` (`24` bytes binding `SignatureLayerRole::PqAnchorRotationAndMigration` `ML-DSA-87` self-signature verification inside `NonEmptyDomainContextBounds` `1..=255`).
//!   - Rationale: distinct ASCII domain-separation tags within `MAX_HASHING_DOMAIN_TAG_BYTES` (`256`) and `MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES` (`255`) prevent cross-context collisions across JCS anchors, `RFC 9964` `AKP` thumbprints, recipient envelope key digests, and `ML-DSA-87` rotation proofs.
//! - Construction collaborators, parameters, payload, and concrete struct:
//!   - `PublisherAuthorityIdentityDeps` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`):
//!     - `pub hashing_call_deps: HashingCallDeps` ([`hashing_port::call`])
//!     - `pub signature_call_deps: SignatureCallDeps` ([`signature_port::call`])
//!     - `pub chain_forms_call_deps: ChainFormsCallDeps` ([`chain_forms_port::call`])
//!     - `pub chain_call_deps: ChainCallDeps` ([`chain_port::call`])
//!     - Rationale: holds strictly the four declared inner family-call dependency tables invoked by `IIdentityPort::invoke` (which internally encapsulate their own `dyn` port maps over [`hashing_port::port`], [`hashing_port::acceptance`], [`signature_port::port`], [`signature_port::acceptance`], [`chain_forms_port::port`], [`chain_forms_port::acceptance`], [`chain_port::port`], and [`chain_port::acceptance`]), keeping `PublisherAuthorityIdentityDeps` free of concrete member handles, sibling adapters, or telemetry collaborators.
//!   - `PublisherAuthorityIdentityConcreteParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - `pub hashing_identifier: HashingIdentifier` ([`hashing_port::declaration`], selecting the `PostQuantumCategory5` `bytes64` digest member, e.g. `HashingIdentifier::CtMerkle`)
//!     - `pub ml_dsa_87_signature_identifier: SignatureIdentifier` ([`signature_port::declaration`], selecting the `SignatureSchemeId::MlDsa87` verifier member for `RotationGuardedMlDsa87` self-signatures)
//!     - `pub chain_endpoint_ordinal: ChainEndpointOrdinal` ([`chain_port::call`], selecting the configured read-only endpoint ordinal such as `PRIMARY_CHAIN_ENDPOINT_INDEX`)
//!     - `pub minimum_chain_settlement_tier: SettlementTierIdentifier` ([`protocol_products::deployment_identity`], bounding read-only on-chain authority lookups)
//!   - `PublisherAuthorityIdentityConcretePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - `pub settings: PublisherAuthorityIdentitySettings` ([`crate::settings`], binding concrete construction to pre-fold admitted zero-setting configuration)
//!   - Return and constructor function aliases:
//!     - `pub type PublisherAuthorityIdentityConcreteReturn = Result<PublisherAuthorityIdentityConcrete, PublisherAuthorityIdentityError>;`
//!     - `pub type PublisherAuthorityIdentityConcreteNewFn = fn(PublisherAuthorityIdentityDeps, PublisherAuthorityIdentityConcreteParams, PublisherAuthorityIdentityConcretePayload) -> PublisherAuthorityIdentityConcreteReturn;`
//!   - `PublisherAuthorityIdentityConcrete` (metadata-only `std::fmt::Debug`, `Send + Sync + 'static`, private `declaration: IdentityMemberDeclaration`, `deps: PublisherAuthorityIdentityDeps`, `params: PublisherAuthorityIdentityConcreteParams`):
//!     - Constructed exclusively via `PublisherAuthorityIdentityConcrete::try_new(deps: PublisherAuthorityIdentityDeps, params: PublisherAuthorityIdentityConcreteParams, payload: PublisherAuthorityIdentityConcretePayload) -> PublisherAuthorityIdentityConcreteReturn`.
//!     - Exposes read-only getters `pub const fn declaration(&self) -> &IdentityMemberDeclaration` and `pub const fn params(&self) -> PublisherAuthorityIdentityConcreteParams`.
//!     - Implements `IIdentityPort` from [`identity_port::port`] (`fn invoke<'a>(&'a self, params: IdentityPortParams, payload: IdentityCallPayload) -> IdentityPortCallFuture<'a>`) returning `IdentityPortCallReturn` (`Result<IdentityPortOutput, IdentityError>` directly from [`identity_port::declaration`] and [`identity_port::error`]).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` (`#[derive(Default)]`) and `build_*` builders for `PublisherAuthorityIdentityDeps` (taking handed inner call deps), `PublisherAuthorityIdentityConcreteParams`, `PublisherAuthorityIdentityConcretePayload`, and `PublisherAuthorityIdentityConcrete`.
//!   - Contract-test target in `#[cfg(test)]` verifying `PublisherAuthorityIdentityConcrete` end-to-end through `run_identity_producer_contract` and `run_identity_consumer_contract` from [`identity_port::call`], wired in `[dev-dependencies]` with real in-process concretes (`concrete-hashing-{ct-merkle,blake3-bao}`, `concrete-signature-{ml-dsa-87,ml-dsa-65,p256,secp256k1}`, `concrete-chain-forms-{evm,pq}`) and `chain-port`'s `test-support` `port_substitute` over a `tokio` runtime with zero `telemetry-capture` or `tracing` involvement.
//!
//! Branches (`PublisherAuthorityIdentityConcrete::try_new`, `declaration`, `params`, and `Debug::fmt`):
//! - `BRANCH-CONCRETE-NEW-DECLARATION-REFUSAL`: Condition: `declare_publisher_authority_identity` returns `Err(declaration_error)` for `payload.settings`.
//!   Decision: refuses concrete construction ahead of storing collaborators, preserving `declaration_error` unchanged inside `PublisherAuthorityIdentityCause::Declaration` under `IdentityRecoverableDisposition::PreEffectFailure` (`IdentityRecoveryAction::InspectMemberDiagnostic`).
//!   Dependency: `declare_publisher_authority_identity` from [`crate::declaration`] and `PublisherAuthorityIdentityError::new` from [`crate::error`].
//!   Outcome: returns `Err(PublisherAuthorityIdentityError)` (`PreEffectFailure`, `Declaration(declaration_error)`).
//! - `BRANCH-CONCRETE-NEW-UNREGISTERED-INNER-DEPENDENCY`: Condition: `declare_publisher_authority_identity` succeeds, yet `deps.hashing_call_deps.members` lacks `params.hashing_identifier`, `deps.signature_call_deps.members` lacks `params.ml_dsa_87_signature_identifier`, `deps.chain_forms_call_deps.members` lacks `ChainFormsIdentifier::Evm` or `ChainFormsIdentifier::Pq`, or `deps.chain_call_deps.endpoint_declaration` lacks `(ChainIdentifier::Base, params.chain_endpoint_ordinal)` or `(ChainIdentifier::ChainPq, params.chain_endpoint_ordinal)`.
//!   Decision: refuses incomplete inner-family wiring at construction time rather than deferring to runtime invocation, surfacing `PublisherAuthorityIdentityCause::AuthorityBinding` (`AuthorityBindingRejectionReason::OnChainAuthorityDivergence`) or the matching inner-port `UnselectedIdentifier` error under `IdentityRecoverableDisposition::PreEffectFailure` (`IdentityRecoveryAction::SelectAdmittedIdentityMember`).
//!   Dependency: `HashingCallDeps` ([`hashing_port::call`]), `SignatureCallDeps` ([`signature_port::call`]), `ChainFormsCallDeps` ([`chain_forms_port::call`]), `ChainCallDeps::endpoint_declaration` ([`chain_port::call`]), and `PublisherAuthorityIdentityError::new` ([`crate::error`]).
//!   Outcome: returns `Err(PublisherAuthorityIdentityError)` (`PreEffectFailure`) with zero partial concrete constructed.
//! - `BRANCH-CONCRETE-NEW-ADMITTED-AND-INSPECTORS`: Condition: `declare_publisher_authority_identity` admits the static `ExplicitPublisher` declaration and all four inner family-call dependency tables contain their required members; or `declaration(&self)`, `params(&self)`, or `Debug::fmt` is queried on a constructed `PublisherAuthorityIdentityConcrete` or `PublisherAuthorityIdentityDeps`.
//!   Decision: stores `declaration`, `deps`, and `params` in private fields; getters return borrows/copies without cloning; `Debug::fmt` renders only `declaration` metadata, `params`, and inner call-dep summaries without touching secret material (`XA-04`).
//!   Dependency: `declare_publisher_authority_identity` from [`crate::declaration`].
//!   Outcome: returns `Ok(PublisherAuthorityIdentityConcrete)`, `&IdentityMemberDeclaration`, `PublisherAuthorityIdentityConcreteParams`, or secret-free `std::fmt::Result`.
//!
//! Branches (`IIdentityPort::invoke` — pre-decode receipt acceptance gate across all operations):
//! - `BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED`: Condition: `admit_identity_composition(&IdentityAcceptanceDeps {}, IdentityAcceptanceParams { declaration: &self.declaration, plan_params: params.plan_params }, IdentityAcceptancePayload { input_slot_forms: payload.input.input_slot_forms() })` returns `Err(composition_refusal)` (covering unaccepted operations such as `CommitZeroMaintainerEscrow`, `FirstFinderEscrow` posture, unaccepted chain/principal/binding/handshake/PQ-anchor/DID-anchor/envelope/PoP/replay forms including `AnySchemeSigner` and `Q17g` pairwise forms, `Chain_PQ` launch-stage `Ed25519` handshake, or violated cross-slot relations).
//!   Decision: fails closed strictly ahead of calling any product `decode_receipt` or inner family port; maps cross-slot relation refusals (`MissingRequiredSlotRelation`, `DistinctLayerKeysRequiredByDeclaration`, `EnvelopeAndPopAlgebraMismatch`, `PrincipalFormChainMismatch`) onto `IdentityRecoverableRefusalDetail::SlotRelationRefusal { violated_relation }` and all remaining slot/operation/posture/form refusals onto `IdentityRecoverableRefusalDetail::ReceiptFormRefusal { expected_slot }` via exhaustive `match`, constructing `IdentityError::from_recoverable_refusal` with `IdentityRecoverableDisposition::ValueRefusal` and empty `unconsumed_single_use_inputs` (`IW-01@v3`, `IW-03@v3`, `PC-01@v3`, `S42@v3`, `XA-04`).
//!   Dependency: `admit_identity_composition` from [`identity_port::acceptance`], `IdentityPortInput::input_slot_forms` from [`identity_port::declaration`], and `IdentityError::from_recoverable_refusal` from [`identity_port::error`].
//!   Outcome: resolves to `Err(IdentityError)` (`ValueRefusal`, `ReceiptFormRefusal` or `SlotRelationRefusal`, zero unconsumed single-use inputs).
//!
//! Branches (`IIdentityPort::invoke` — `IdentityPortInput::BindPublisher(request)`):
//! - `BRANCH-BIND-RECEIPT-DECODE-REFUSAL`: Condition: `admit_identity_composition` admits `IdentityOutputSlotForms::PublisherBound`, and any received product (`request.principal_id`, `request.handshake_key_commitment`, `request.pq_key_commitment`, `request.did_document_anchor`, `request.envelope_public_key`, or `request.pop_statement`) fails its owning `decode_receipt` conformance check (including malformed encodings, unsupported version tags, `priv` key material or mixed `publicKeyJwk`/`publicKeyMultibase` in `DidDocumentAnchor`, or non-canonical JCS).
//!   Decision: decodes every received product strictly through its owning `decode_receipt` check; maps `DidDocumentContainsPrivateKeyMaterial` to `DidAnchorRejectionReason::ForbiddenPrivateKey`, `DidVerificationMethodMixesRepresentations` to `DidAnchorRejectionReason::MixedVerificationMethods`, and remaining decode refusals to `PublisherAuthorityIdentityCause::Receipt(IdentityDeclarationError)` under `IdentityRecoverableDisposition::ValueRefusal` (`IW-03@v3`, `S42@v3`, `XA-04`).
//!   Dependency: `PrincipalId::decode_receipt` ([`protocol_products::deployment_identity`]), `HandshakeKeyCommitment::decode_receipt`, `PqKeyCommitment::decode_receipt`, `DidDocumentAnchor::decode_receipt` ([`protocol_products::key_commitment`]), `EnvelopePublicKeyProduct::decode_receipt`, `PopStatementProduct::decode_receipt` ([`protocol_products::envelope_and_pop_forms`]), and `PublisherAuthorityIdentityError::into_identity_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityError)` (`ValueRefusal`, opaque `PublisherAuthorityIdentityError` source carrying `DidAnchor` or `Receipt`, zero unconsumed single-use inputs).
//! - `BRANCH-BIND-HASHING-AND-DID-ANCHOR-REFUSAL`: Condition: all received products decode cleanly, and `call_hashing` (`HashingOperationKind::DigestBytes64`, `HashingSecurityTier::PostQuantumCategory5`) either returns `Err(hashing_error)` or computes a `bytes64` JCS anchor digest or `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` thumbprint (over canonical `{"alg":...,"kty":"AKP","pub":...}` extracted from `jcs_canonical_utf8_json` with `"priv"` forbidden) that diverges from `DidDocumentAnchor`'s `jcs_anchor_digest` or `akp_sha512_thumbprint`, or `jcs_canonical_utf8_json` lacks a coherent `ChainTorrentModuleLweEnvelopeKey2026` key-agreement entry matching `request.envelope_public_key`.
//!   Decision: derives deterministic child `StageIdempotencyKey` via `payload.idempotency_key.derive_child` ([`boundary_wrappers::idempotency_primitives`]), computes `envelope_public_key_digest`, JCS anchor digest, and (on `W3cCidRfc9964AkpProfile`) `RFC 9964` `AKP` `SHA-512` thumbprint exclusively through `call_hashing`, preserves any `HashingError` unchanged in `PublisherAuthorityIdentityCause::Hashing`, and classifies digest, thumbprint, `"priv"`, mixed-method, or `ChainTorrentModuleLweEnvelopeKey2026` discrepancies under `PublisherAuthorityIdentityCause::DidAnchor` (`ValueRefusal`, `IdentityRecoveryAction::SupplyValidDidAnchorCommitments`) (`IW-03@v3`, `S42@v3`, `CR-02@v4`, `XA-04`).
//!   Dependency: `call_hashing` ([`hashing_port::call`]), `HashingError` ([`hashing_port::error`]), `serde_json::from_str`, and `PublisherAuthorityIdentityError::into_identity_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityError)` (`ValueRefusal` or `PreEffectFailure`, opaque `PublisherAuthorityIdentityError` source carrying `Hashing` or `DidAnchor`, zero unconsumed single-use inputs).
//! - `BRANCH-BIND-CAPABILITY-LAYER-REUSE-REFUSAL`: Condition: decoded commitments and `envelope_public_key_digest` pass hashing checks, yet `request.capability_layers` is empty or key material is reused across forbidden layers (`envelope_public_key_digest` matches `handshake_key_commitment` or `pq_key_commitment` per `IdentityCapabilityLayer::forbids_key_reuse_with`, or `params.plan_params.require_distinct_layer_keys` is `true` while `handshake_key_commitment` matches `pq_key_commitment`).
//!   Decision: enforces `IW-01@v3` separable capability layers and `SecretCustodyClass::CustodyProtected` isolation without exposing raw key bytes, returning `PublisherAuthorityIdentityCause::CapabilityLayerReuse { first_layer, second_layer }` under `ValueRefusal` (`IdentityRecoveryAction::SeparateCapabilityLayerKeys`).
//!   Dependency: `IdentityCapabilityLayer::forbids_key_reuse_with` ([`identity_port::declaration`]) and `PublisherAuthorityIdentityError::into_identity_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityError)` (`ValueRefusal`, opaque `PublisherAuthorityIdentityError` source carrying `CapabilityLayerReuse`, zero unconsumed single-use inputs).
//! - `BRANCH-BIND-PQ-ANCHOR-SIGNATURE-REFUSAL`: Condition: `request.pq_key_commitment` is `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87`, and `call_signature` (`SignatureOperationKind::Verify`, `SignatureLayerRole::PqAnchorRotationAndMigration`, `SignatureSchemeId::MlDsa87`, `PQ_ROTATION_SIGNATURE_CONTEXT`, `SignatureReplayBinding::ExplicitRotationCounter(explicit_rotation_nonce)`) returns `Err(signature_error)`.
//!   Decision: awaits `call_signature` holding zero lock guards across `.await` to verify the Day-1 `ML-DSA-87` rotation self-signature (`0` `Secp256k1` rotation authority), preserving `signature_error` unchanged inside `PublisherAuthorityIdentityCause::Signature { operation: SignatureOperationKind::Verify, source: Box::new(signature_error) }` (`ValueRefusal` on inner `ValueRefusal`, `PreEffectFailure` otherwise, `IdentityRecoveryAction::ProveExplicitPublisherAuthority`) (`IW-03@v3`, `S42@v3`, `CR-03@v4`, `XA-04`).
//!   Dependency: `call_signature` ([`signature_port::call`]), `SignatureError` ([`signature_port::error`]), and `PublisherAuthorityIdentityError::into_identity_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityError)` (opaque `PublisherAuthorityIdentityError` source preserving `SignatureError` unchanged, zero unconsumed single-use inputs).
//! - `BRANCH-BIND-CHAIN-FORMS-OR-LEDGER-REFUSAL`: Condition: `call_chain_forms` (`ChainFormsIdentifier::from_suite_chain_forms(params.plan_params.chain_forms)`) returns `Err(chain_forms_error)` or reports principal/PoP mismatch, or `call_chain` (`CurrentSettlementReference` followed by `ReadAccountAndEnvelopeKeys` on `ChainIdentifier::Base` or `ChainIdentifier::ChainPq`) returns `Err(chain_error)` or reports an on-chain account whose `ML-DSA-87` anchor commitment or registered envelope-key binding diverges from the requested explicit-publisher binding.
//!   Decision: invokes `call_chain_forms` synchronously for chain-canonical principal and recipient-PoP verification (`CR-09@v4`, `LC-13@v4`) and awaits `call_chain` holding zero lock guards across `.await` for explicit-publisher on-chain authority verification (`PC-01@v3`); preserves `ChainFormsError` unchanged in `PublisherAuthorityIdentityCause::ChainForms`, preserves `ChainError` unchanged in `PublisherAuthorityIdentityCause::Ledger`, and classifies PoP or on-chain authority discrepancies under `PublisherAuthorityIdentityCause::AuthorityBinding` (`RecipientPopRejected` or `OnChainAuthorityDivergence`, `ValueRefusal`).
//!   Dependency: `call_chain_forms` ([`chain_forms_port::call`]), `ChainFormsError` ([`chain_forms_port::error`]), `call_chain` ([`chain_port::call`]), `ChainError` ([`chain_port::error`]), `ChainIdentifier` ([`chain_port::ledger_views`]), and `PublisherAuthorityIdentityError::into_identity_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityError)` (`ValueRefusal` or `PreEffectFailure`, opaque `PublisherAuthorityIdentityError` source preserving `ChainFormsError` / `ChainError` or `AuthorityBinding`, zero unconsumed single-use inputs).
//! - `BRANCH-BIND-PUBLISHER-SUCCESS`: Condition: pre-decode acceptance, all product receipt decodes, `hashing-port/call` digests and `W3C CID v1.0` `RFC 9964` `AKP` / JCS checks, `IW-01@v3` layer-separation checks, `ML-DSA-87` rotation self-signature verification (when `RotationGuardedMlDsa87`), `chain-forms-port/call` principal/PoP checks, and `chain-port/call` on-chain authority verification all succeed.
//!   Decision: encodes `PublisherAuthorityBindingProduct::try_new` with `DeploymentAuthorityPosture::ExplicitPublisher`, `params.plan_params.chain_forms`, validated products, `envelope_public_key_digest`, `request.capability_layers`, and `request.replay_keying_mode`, wrapping any unexpected encoder refusal in `PublisherAuthorityIdentityCause::Receipt` (`IW-01@v3`, `IW-03@v3`, `PC-01@v3`, `S42@v3`, `CR-02@v4`, `CR-03@v4`, `CR-09@v4`, `LC-13@v4`).
//!   Dependency: `PublisherAuthorityBindingProduct::try_new` from [`identity_port::declaration`].
//!   Outcome: resolves to `Ok(IdentityPortOutput::PublisherBound(product))` passing `PublisherAuthorityBindingProduct::decode_receipt` under `request.binding_form`.
//!
//! Branches (`IIdentityPort::invoke` — `IdentityPortInput::ConstructDid(request)`):
//! - `BRANCH-CONSTRUCT-DID-RECEIPT-OR-ANCHOR-REFUSAL`: Condition: `admit_identity_composition` admits `IdentityOutputSlotForms::DidConstructed`, and any received product (`request.principal_id`, `request.did_document_anchor`, `request.pq_anchor_commitment`, or `request.envelope_public_key`) fails `decode_receipt`, or `call_hashing` (`DigestBytes64`) returns `Err(hashing_error)` or detects a `jcs_anchor_digest`, `RFC 9964` `AKP` `SHA-512` thumbprint, `"priv"` key, mixed `publicKeyJwk`/`publicKeyMultibase`, or `ChainTorrentModuleLweEnvelopeKey2026` discrepancy, or `RotationGuardedMlDsa87` fails `call_signature` (`Verify`) (`IW-03@v3`, `S42@v3`, `CR-02@v4`, `CR-03@v4`, `XA-04`).
//!   Decision: validates all received products through their owning `decode_receipt` checks, verifies JCS `bytes64` anchor digest and `RFC 9964` `AKP` `SHA-512` thumbprint via `call_hashing`, and verifies `RotationGuardedMlDsa87` via `call_signature` holding zero lock guards across `.await`, surfacing preserved inner errors or `DidAnchor`/`Receipt` causes inside `PublisherAuthorityIdentityError`.
//!   Dependency: owning `decode_receipt` methods, `call_hashing` ([`hashing_port::call`]), `call_signature` ([`signature_port::call`]), and `PublisherAuthorityIdentityError::into_identity_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityError)` (`ValueRefusal` or `PreEffectFailure`, opaque `PublisherAuthorityIdentityError` source, zero unconsumed single-use inputs).
//! - `BRANCH-CONSTRUCT-DID-SUCCESS`: Condition: pre-decode acceptance, all product receipt decodes, `hashing-port/call` JCS `bytes64` digest and `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` thumbprint verification, `ChainTorrentModuleLweEnvelopeKey2026` check, and (when `RotationGuardedMlDsa87`) `ML-DSA-87` rotation self-signature verification all succeed.
//!   Decision: encodes `DidAnchorRecordProduct::try_new` with `request.did_record_form`, `params.plan_params.chain_forms`, `request.principal_id`, `request.did_document_anchor`, computed `on_chain_jcs_digest`, `request.pq_anchor_commitment`, and `request.envelope_public_key.form_descriptor()` (`IW-03@v3`, `S42@v3`, `CR-02@v4`, `CR-03@v4`).
//!   Dependency: `DidAnchorRecordProduct::try_new` from [`identity_port::declaration`].
//!   Outcome: resolves to `Ok(IdentityPortOutput::DidConstructed(record))` passing `DidAnchorRecordProduct::decode_receipt` under `request.did_record_form`.
//!
//! Branches (`IIdentityPort::invoke` — `IdentityPortInput::VerifyDid(request)`):
//! - `BRANCH-VERIFY-DID-RECEIPT-OR-MISMATCH-REFUSAL`: Condition: `admit_identity_composition` admits `IdentityOutputSlotForms::DidVerified`, and `request.did_record.decode_receipt` or `request.expected_principal_id.decode_receipt` fails, or `request.expected_on_chain_jcs_digest` is all-zero or differs from `view.on_chain_jcs_digest` or the `call_hashing` `DigestBytes64` digest of `jcs_canonical_utf8_json`, or `W3cCidRfc9964AkpProfile` `akp_sha512_thumbprint` diverges from the `call_hashing` `RFC 9964` `AKP` `SHA-512` thumbprint, or `view.principal_id != request.expected_principal_id`, or `call_hashing` / `call_signature` (on `RotationGuardedMlDsa87`) returns an inner error (`IW-03@v3`, `S42@v3`, `CR-02@v4`, `CR-03@v4`, `XA-04`).
//!   Decision: decodes `request.did_record` and `request.expected_principal_id` through their owning `decode_receipt` checks, re-verifies `jcs_anchor_digest` and `RFC 9964` `AKP` `SHA-512` thumbprint through `call_hashing`, verifies `RotationGuardedMlDsa87` through `call_signature` when present, and checks exact principal and on-chain JCS digest equality, mapping mismatches to `DidAnchorRejectionReason::{PrincipalBindingMismatch, JcsDigestConflict, AkpThumbprintDivergence, ForbiddenPrivateKey, MixedVerificationMethods, EnvelopeKeyDiscrepancy}` under `ValueRefusal` and preserving inner `HashingError`/`SignatureError` unchanged.
//!   Dependency: `DidAnchorRecordProduct::decode_receipt` ([`identity_port::declaration`]), `PrincipalId::decode_receipt` ([`protocol_products::deployment_identity`]), `DidDocumentAnchor::decode_receipt` and `PqKeyCommitment::decode_receipt` ([`protocol_products::key_commitment`]), `call_hashing` ([`hashing_port::call`]), `call_signature` ([`signature_port::call`]), and `PublisherAuthorityIdentityError::into_identity_error` ([`crate::error`]).
//!   Outcome: resolves to `Err(IdentityError)` (`ValueRefusal` or `PreEffectFailure`, opaque `PublisherAuthorityIdentityError` source, zero unconsumed single-use inputs).
//! - `BRANCH-VERIFY-DID-SUCCESS`: Condition: pre-decode acceptance, receipt decoding of `request.did_record` and `request.expected_principal_id`, `call_hashing` JCS `bytes64` anchor digest and `RFC 9964` `AKP` `SHA-512` thumbprint verification, `RotationGuardedMlDsa87` `call_signature` verification (when present), and exact `view.principal_id == request.expected_principal_id` and `view.on_chain_jcs_digest == request.expected_on_chain_jcs_digest` checks all succeed.
//!   Decision: returns the verified `DidAnchorRecordProduct` directly with zero mutation (`IW-03@v3`, `S42@v3`, `CR-02@v4`, `CR-03@v4`).
//!   Dependency: none beyond verified receipt and inner-port checks.
//!   Outcome: resolves to `Ok(IdentityPortOutput::DidVerified(request.did_record))` passing `DidAnchorRecordProduct::decode_receipt` under its admitted `DidAnchorRecordFormDescriptor`.

mod bind_chain_checks;
mod bind_chain_forms;
mod bind_publisher;
mod did_checks;
mod did_ops;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod pq_and_envelope;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_bind;
#[cfg(test)]
mod test_did;
#[cfg(test)]
mod test_did_and_contracts;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_product_builders;

pub use self::interface::{
    DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG, ENVELOPE_PUBLIC_KEY_DIGEST_DOMAIN_TAG,
    PQ_ROTATION_SIGNATURE_CONTEXT, PublisherAuthorityIdentityConcrete,
    PublisherAuthorityIdentityConcreteNewFn, PublisherAuthorityIdentityConcreteParams,
    PublisherAuthorityIdentityConcretePayload, PublisherAuthorityIdentityConcreteReturn,
    PublisherAuthorityIdentityDeps, RFC9964_AKP_THUMBPRINT_DOMAIN_TAG,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PublisherAuthorityIdentityConcreteOverrides, PublisherAuthorityIdentityConcreteParamsOverrides,
    PublisherAuthorityIdentityConcretePayloadOverrides, PublisherAuthorityIdentityDepsOverrides,
    build_publisher_authority_identity_concrete,
    build_publisher_authority_identity_concrete_params,
    build_publisher_authority_identity_concrete_payload, build_publisher_authority_identity_deps,
};

use std::fmt::{Debug, Formatter};

use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::ledger_views::ChainIdentifier;
use identity_port::acceptance::{
    IdentityAcceptanceDeps, IdentityAcceptanceParams, IdentityAcceptancePayload,
    IdentityCompositionRefusal, admit_identity_composition,
};
use identity_port::declaration::{
    IdentityCallPayload, IdentityCapabilityLayer, IdentityIdentifier, IdentityMemberDeclaration,
    IdentityOperationKind, IdentityPortInput, IdentityPortParams, IdentitySlotIdentifier,
    IdentitySlotRelation,
};
use identity_port::error::{
    IdentityError, IdentityRecoverableDisposition, IdentityRecoverableRefusalDetail,
    IdentityRecoverableRefusalErrorParams, IdentityRecoveryAction,
};
use identity_port::port::{IIdentityPort, IdentityPortCallFuture};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    PublisherAuthorityIdentityDeclarationDeps, PublisherAuthorityIdentityDeclarationParams,
    PublisherAuthorityIdentityDeclarationPayload, declare_publisher_authority_identity,
};
use crate::error::{
    AuthorityBindingRejectionReason, PublisherAuthorityIdentityCause,
    PublisherAuthorityIdentityError, PublisherAuthorityIdentityErrorOutcome,
    PublisherAuthorityIdentityErrorParams,
};

impl Debug for PublisherAuthorityIdentityDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublisherAuthorityIdentityDeps")
            .field("hashing_call_deps", &self.hashing_call_deps)
            .field("signature_call_deps", &self.signature_call_deps)
            .field("chain_forms_call_deps", &self.chain_forms_call_deps)
            .field("chain_call_deps", &self.chain_call_deps)
            .finish()
    }
}

impl Debug for PublisherAuthorityIdentityConcrete {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublisherAuthorityIdentityConcrete")
            .field("declaration", &self.declaration)
            .field("deps", &self.deps)
            .field("params", &self.params)
            .finish()
    }
}

fn missing_inner_dep_error(
    chain_forms: SuiteChainFormsIdentifier,
    principal_form: PrincipalIdFormDescriptor,
) -> PublisherAuthorityIdentityError {
    PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
        operation: IdentityOperationKind::BindPublisherAuthority,
        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
        recovery_action: IdentityRecoveryAction::SelectAdmittedIdentityMember,
        stage_idempotency_key: None,
        cause: PublisherAuthorityIdentityCause::AuthorityBinding {
            reason: AuthorityBindingRejectionReason::OnChainAuthorityDivergence,
            chain_forms,
            principal_form,
            envelope_public_key_form: None,
            pop_statement_form: None,
        },
        outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
            disposition: IdentityRecoverableDisposition::PreEffectFailure,
            unconsumed_single_use_inputs: Vec::new(),
        },
    })
}

impl PublisherAuthorityIdentityConcrete {
    pub(super) fn try_new_for_expected_member(
        expected_member_identifier: IdentityIdentifier,
        deps: PublisherAuthorityIdentityDeps,
        params: PublisherAuthorityIdentityConcreteParams,
        payload: PublisherAuthorityIdentityConcretePayload,
    ) -> PublisherAuthorityIdentityConcreteReturn {
        let declaration = declare_publisher_authority_identity(
            &PublisherAuthorityIdentityDeclarationDeps {},
            PublisherAuthorityIdentityDeclarationParams {
                expected_member_identifier,
            },
            PublisherAuthorityIdentityDeclarationPayload {
                settings: payload.settings,
            },
        )
        .map_err(|declaration_error| {
            PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
                operation: IdentityOperationKind::BindPublisherAuthority,
                capability_layer: IdentityCapabilityLayer::PrincipalAccount,
                recovery_action: IdentityRecoveryAction::InspectMemberDiagnostic,
                stage_idempotency_key: None,
                cause: PublisherAuthorityIdentityCause::Declaration(declaration_error),
                outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
                    disposition: IdentityRecoverableDisposition::PreEffectFailure,
                    unconsumed_single_use_inputs: Vec::new(),
                },
            })
        })?;

        if !deps
            .hashing_call_deps
            .members
            .contains_key(&params.hashing_identifier)
        {
            return Err(missing_inner_dep_error(
                SuiteChainFormsIdentifier::ChainPq,
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ));
        }
        if !deps
            .signature_call_deps
            .members
            .contains_key(&params.ml_dsa_87_signature_identifier)
        {
            return Err(missing_inner_dep_error(
                SuiteChainFormsIdentifier::ChainPq,
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ));
        }
        if !deps
            .chain_forms_call_deps
            .members
            .contains_key(&ChainFormsIdentifier::Evm)
        {
            return Err(missing_inner_dep_error(
                SuiteChainFormsIdentifier::Evm,
                PrincipalIdFormDescriptor::EvmBytes20,
            ));
        }
        if !deps
            .chain_forms_call_deps
            .members
            .contains_key(&ChainFormsIdentifier::Pq)
        {
            return Err(missing_inner_dep_error(
                SuiteChainFormsIdentifier::ChainPq,
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ));
        }
        if deps
            .chain_call_deps
            .endpoint_declaration(ChainIdentifier::Base, params.chain_endpoint_ordinal)
            .is_none()
        {
            return Err(missing_inner_dep_error(
                SuiteChainFormsIdentifier::Evm,
                PrincipalIdFormDescriptor::EvmBytes20,
            ));
        }
        if deps
            .chain_call_deps
            .endpoint_declaration(ChainIdentifier::ChainPq, params.chain_endpoint_ordinal)
            .is_none()
        {
            return Err(missing_inner_dep_error(
                SuiteChainFormsIdentifier::ChainPq,
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ));
        }

        Ok(Self {
            declaration,
            deps,
            params,
        })
    }

    /// Validates pre-fold configuration declaration and inner family-call dependency wiring, constructing [`PublisherAuthorityIdentityConcrete`] (`IW-01@v3`, `IW-03@v3`, `PC-01@v3`, `S42@v3`, `CR-02@v4`, `CR-03@v4`, `CR-09@v4`, `LC-13@v4`, `XA-04`).
    pub fn try_new(
        deps: PublisherAuthorityIdentityDeps,
        params: PublisherAuthorityIdentityConcreteParams,
        payload: PublisherAuthorityIdentityConcretePayload,
    ) -> PublisherAuthorityIdentityConcreteReturn {
        Self::try_new_for_expected_member(
            IdentityIdentifier::PublisherAuthority,
            deps,
            params,
            payload,
        )
    }

    /// Borrows the validated static [`IdentityMemberDeclaration`] for `IdentityIdentifier::PublisherAuthority`.
    #[must_use]
    pub const fn declaration(&self) -> &IdentityMemberDeclaration {
        &self.declaration
    }

    /// Returns the validated [`PublisherAuthorityIdentityConcreteParams`] by copy.
    #[must_use]
    pub const fn params(&self) -> PublisherAuthorityIdentityConcreteParams {
        self.params
    }
}

const _: PublisherAuthorityIdentityConcreteNewFn = PublisherAuthorityIdentityConcrete::try_new;

fn map_composition_refusal(
    operation: IdentityOperationKind,
    refusal: IdentityCompositionRefusal,
) -> IdentityError {
    let (capability_layer, detail) = match refusal {
        IdentityCompositionRefusal::MissingRequiredSlotRelation { relation } => (
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoverableRefusalDetail::SlotRelationRefusal {
                violated_relation: relation,
            },
        ),
        IdentityCompositionRefusal::DistinctLayerKeysRequiredByDeclaration => (
            IdentityCapabilityLayer::PostQuantumAnchor,
            IdentityRecoverableRefusalDetail::SlotRelationRefusal {
                violated_relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
            },
        ),
        IdentityCompositionRefusal::EnvelopeAndPopAlgebraMismatch { .. } => (
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoverableRefusalDetail::SlotRelationRefusal {
                violated_relation: IdentitySlotRelation::EnvelopeKeyMatchesPopAlgebra,
            },
        ),
        IdentityCompositionRefusal::PrincipalFormChainMismatch { .. } => (
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoverableRefusalDetail::SlotRelationRefusal {
                violated_relation: IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
            },
        ),
        IdentityCompositionRefusal::OperationSlotMismatch { .. }
        | IdentityCompositionRefusal::AuthorityPostureMismatch { .. }
        | IdentityCompositionRefusal::UnsupportedOperation { .. }
        | IdentityCompositionRefusal::UnacceptedChainForms { .. }
        | IdentityCompositionRefusal::UnacceptedPublisherBindingForm { .. }
        | IdentityCompositionRefusal::BindingFormChainMismatch { .. }
        | IdentityCompositionRefusal::UnacceptedPrincipalForm { .. }
        | IdentityCompositionRefusal::UnacceptedReplayKeyingMode { .. } => (
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::Principal,
            },
        ),
        IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq
        | IdentityCompositionRefusal::UnacceptedHandshakeForm { .. }
        | IdentityCompositionRefusal::LaunchStageHandshakeNotPermitted { .. } => (
            IdentityCapabilityLayer::HandshakeSigning,
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::HandshakeCommitment,
            },
        ),
        IdentityCompositionRefusal::UnacceptedPqAnchorForm { .. } => (
            IdentityCapabilityLayer::PostQuantumAnchor,
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::PostQuantumAnchor,
            },
        ),
        IdentityCompositionRefusal::UnacceptedDidAnchorForm { .. }
        | IdentityCompositionRefusal::DidRecordFormChainMismatch { .. }
        | IdentityCompositionRefusal::DidRecordAnchorFormMismatch { .. } => (
            IdentityCapabilityLayer::PostQuantumAnchor,
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::DidDocument,
            },
        ),
        IdentityCompositionRefusal::UnacceptedEnvelopePublicKeyForm { .. } => (
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::EnvelopePublicKey,
            },
        ),
        IdentityCompositionRefusal::UnacceptedPopStatementForm { .. } => (
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::PopStatement,
            },
        ),
        IdentityCompositionRefusal::UnacceptedEscrowForm { .. } => (
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::Deployment,
            },
        ),
        IdentityCompositionRefusal::UnacceptedUpstreamAttestationPresence { .. } => (
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                expected_slot: IdentitySlotIdentifier::UpstreamAttestation,
            },
        ),
    };

    IdentityError::from_recoverable_refusal(IdentityRecoverableRefusalErrorParams {
        disposition: IdentityRecoverableDisposition::ValueRefusal,
        operation,
        capability_layer,
        recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
        detail,
        unconsumed_single_use_inputs: Vec::new(),
    })
}

impl IIdentityPort for PublisherAuthorityIdentityConcrete {
    fn invoke<'a>(
        &'a self,
        params: IdentityPortParams,
        payload: IdentityCallPayload,
    ) -> IdentityPortCallFuture<'a> {
        Box::pin(async move {
            let _output_slot_forms = match admit_identity_composition(
                &IdentityAcceptanceDeps {},
                IdentityAcceptanceParams {
                    declaration: &self.declaration,
                    plan_params: params.plan_params,
                },
                IdentityAcceptancePayload {
                    input_slot_forms: payload.input.input_slot_forms(),
                },
            ) {
                Ok(forms) => forms,
                Err(refusal) => {
                    return Err(map_composition_refusal(
                        params.plan_params.operation,
                        refusal,
                    ));
                }
            };

            match payload.input {
                IdentityPortInput::BindPublisher(request) => {
                    bind_publisher::handle_bind_publisher(
                        self,
                        params.plan_params,
                        payload.idempotency_key,
                        request,
                    )
                    .await
                }
                IdentityPortInput::ConstructDid(request) => {
                    did_ops::handle_construct_did(
                        self,
                        params.plan_params,
                        payload.idempotency_key,
                        request,
                    )
                    .await
                }
                IdentityPortInput::VerifyDid(request) => {
                    did_ops::handle_verify_did(self, payload.idempotency_key, request).await
                }
                IdentityPortInput::CommitEscrow(_) => Err(IdentityError::from_recoverable_refusal(
                    IdentityRecoverableRefusalErrorParams {
                        disposition: IdentityRecoverableDisposition::ValueRefusal,
                        operation: params.plan_params.operation,
                        capability_layer: IdentityCapabilityLayer::PrincipalAccount,
                        recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
                        detail: IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
                            expected_slot: IdentitySlotIdentifier::Principal,
                        },
                        unconsumed_single_use_inputs: Vec::new(),
                    },
                )),
            }
        })
    }
}
