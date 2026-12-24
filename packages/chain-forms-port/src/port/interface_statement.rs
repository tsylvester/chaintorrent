//! Delivery-settlement and recipient-PoP registration statement-transcript boundary parameter, input, payload, verified binding summary, and output types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementProduct, DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, EntitlementId, IntervalIndex, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
    PopStatementProduct,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainId;
use protocol_products::key_commitment::PqKeyCommitment;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use crate::declaration::{
    ChainFormsPlanParams, ChainStatementInputForms, ChainStatementTranscriptFormDescriptor,
    ChainStatementTranscriptProduct, ChainWordLayout,
};

/// Control and slot-expectation parameters for [`super::IChainFormsPort::encode_statement_transcript`] (`CR-09`, `LC-13`, `BS33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncodeStatementTranscriptParams {
    /// Admitted stage plan parameters fixing member, word layout, and addressing widths.
    pub plan_params: ChainFormsPlanParams,
    /// Declared statement-transcript input slot form descriptors (`DeliveryStatement` vs `RecipientPopRegistration`).
    pub input_forms: ChainStatementInputForms,
    /// Expected compatibility-statement form descriptor.
    pub expected_compatibility_form: CompatibilityStatementFormDescriptor,
    /// Expected emitted [`ChainStatementTranscriptFormDescriptor`].
    pub expected_transcript_form: ChainStatementTranscriptFormDescriptor,
}

/// Verifiable-delivery settlement statement-transcript input for [`super::IChainFormsPort::encode_statement_transcript`] (`CR-09`, `BS33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryStatementTranscriptInput {
    /// Target `CAIP-2` chain identifier (`eip155:<chain_id>` vs `chainpq:<chain_id>`).
    pub caip2_chain_id: Caip2ChainId,
    /// Admitted compatibility-suite statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Verifiable-delivery statement product (`ChainedSchnorr`, `UnchainedLnp22`, or `AlternativeDConjunctive`).
    pub delivery_statement: DeliveryStatementProduct,
}

/// On-chain recipient envelope-key PoP registration transcript input for [`super::IChainFormsPort::encode_statement_transcript`] (`CR-09@v2`, `BS33@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, BS33@v2
/// // Contract: RecipientPopTranscriptInput binds caip2_chain_id, compatibility_statement, chain-width registry_contract, InitialMlDsa87Anchor registrant_pq_key_commitment, and pop_statement without duplicating recipient public-key or registrant-principal slots.
/// // Arrange: Chain_PQ chainpq:512001 CAIP-2 chain ID, PurePostQuantumLattice compatibility statement, 64-byte ProtocolBytes64 registry_contract, InitialMlDsa87Anchor registrant_pq_key_commitment, and MlweCat5T1ShortKeyPop PopStatementProduct.
/// // Act: construct RecipientPopTranscriptInput and inspect its pre-decode form descriptors and CAIP-2 namespace.
/// // Assert: namespace is ChainPq, registry_contract is ProtocolBytes64, registrant_pq_key_commitment is InitialMlDsa87Anchor, and pop_statement is MlweCat5T1ShortKeyPop.
/// use chain_forms_port::port::RecipientPopTranscriptInput;
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
///     build_compatibility_statement_product,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
///     PrincipalIdView, ProtocolBytes64PrincipalView, build_principal_id,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
///     build_pop_statement_product,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
/// };
/// use protocol_products::key_commitment::{
///     PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
///     build_pq_key_commitment,
/// };
///
/// // Arrange
/// let caip2_chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
///     namespace: Some(Caip2ChainNamespace::ChainPq),
///     chain_id: Some(512_001),
/// });
/// let compatibility_statement =
///     build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
///         form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
///         view: None,
///     });
/// let registry_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///     view: Some(PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x45_u8; BYTES64_IDENTIFIER_BYTES],
///     })),
/// });
/// let registrant_pq_key_commitment =
///     build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
///         form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
///         view: None,
///     });
/// let pop_statement = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
///     form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
///     view: None,
/// });
///
/// // Act
/// let input = RecipientPopTranscriptInput {
///     caip2_chain_id,
///     compatibility_statement,
///     registry_contract,
///     registrant_pq_key_commitment,
///     pop_statement,
/// };
///
/// // Assert
/// assert_eq!(input.caip2_chain_id.namespace(), Caip2ChainNamespace::ChainPq);
/// assert_eq!(
///     input.registry_contract.form_descriptor(),
///     PrincipalIdFormDescriptor::ProtocolBytes64
/// );
/// assert_eq!(
///     input.registrant_pq_key_commitment.form_descriptor(),
///     PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
/// );
/// assert_eq!(
///     input.pop_statement.form_descriptor(),
///     PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecipientPopTranscriptInput {
    /// Target `CAIP-2` chain identifier (`eip155:<chain_id>` vs `chainpq:<chain_id>`).
    pub caip2_chain_id: Caip2ChainId,
    /// Admitted compatibility-suite statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Target on-chain recipient-key registry contract [`PrincipalId`] (`EvmBytes20` on `evm` vs `ProtocolBytes64` on `pq`).
    pub registry_contract: PrincipalId,
    /// Registrant initial `ML-DSA-87` post-quantum anchor [`PqKeyCommitment`] (`InitialMlDsa87Anchor`).
    pub registrant_pq_key_commitment: PqKeyCommitment,
    /// Recipient PoP statement product binding the recipient envelope public-key digest and registrant principal in place.
    pub pop_statement: PopStatementProduct,
}

/// Closed statement-transcript input sum for [`super::IChainFormsPort::encode_statement_transcript`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EncodeStatementTranscriptInput {
    /// Verifiable-delivery settlement statement transcript encoding.
    DeliverySettlement(DeliveryStatementTranscriptInput),
    /// On-chain recipient PoP registration statement transcript encoding.
    RecipientPopRegistration(RecipientPopTranscriptInput),
}

/// Closed invocation envelope for [`super::IChainFormsPort::encode_statement_transcript`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EncodeStatementTranscriptInvocationEnvelope {
    /// Fresh invocation supplying [`EncodeStatementTranscriptInput`].
    Fresh(EncodeStatementTranscriptInput),
    /// Key-only resumption (refused fail-closed by stateless `PureStatelessTransform` members).
    ResumeByKey,
}

/// Execution-context payload for [`super::IChainFormsPort::encode_statement_transcript`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EncodeStatementTranscriptPayload {
    /// Deterministic stage idempotency key bound onto [`crate::error::ChainFormsError`] attribution.
    pub idempotency_key: StageIdempotencyKey,
    /// Invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: EncodeStatementTranscriptInvocationEnvelope,
}

/// Verified receipt-decoded cross-family metadata summary for a delivery-settlement statement transcript (`CR-09`, `BS33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeliveryStatementTranscriptSummary {
    /// Verified [`CompatibilitySuiteId`] bound across the compatibility and delivery statements.
    pub suite_id: CompatibilitySuiteId,
    /// Verified [`AlgebraicCapabilityChoice`] admitted on the target chain.
    pub capability_choice: AlgebraicCapabilityChoice,
    /// Verified [`CredentialForm`].
    pub credential_form: CredentialForm,
    /// Verified [`IdentityScope`] (`Asset` vs `Entitlement`).
    pub identity_scope: IdentityScope,
    /// Verified [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Verified [`DeliveryStatementVersion`].
    pub statement_version: DeliveryStatementVersion,
    /// Verified [`DeliveryPurpose`] (`Mint`, `Resale`, `Grant`, or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Verified Option C1 [`CommitmentSchemeId`] governing `asset_root`.
    pub asset_root_scheme: CommitmentSchemeId,
    /// Verified asset [`MerkleRoot`].
    pub asset_root: MerkleRoot,
    /// Verified [`ParameterSetDigest`].
    pub parameter_set_digest: ParameterSetDigest,
    /// Verified source [`EntitlementId`].
    pub source_entitlement: EntitlementId,
    /// Verified target [`EntitlementId`].
    pub target_entitlement: EntitlementId,
    /// Verified prior [`IntervalIndex`].
    pub old_interval: IntervalIndex,
    /// Verified next [`IntervalIndex`].
    pub new_interval: IntervalIndex,
    /// Verified author [`PrincipalId`].
    pub author_principal: PrincipalId,
    /// Verified recipient [`PrincipalId`].
    pub recipient_principal: PrincipalId,
}

/// Verified receipt-decoded cross-family metadata summary for a recipient-PoP registration transcript (`CR-09`, `BS33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecipientPopTranscriptSummary {
    /// Verified [`CompatibilitySuiteId`].
    pub suite_id: CompatibilitySuiteId,
    /// Verified [`EnvelopeAlgebraIdentifier`].
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Verified [`EnvelopePublicKeyFormDescriptor`].
    pub public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Verified [`PopStatementFormDescriptor`].
    pub pop_form: PopStatementFormDescriptor,
    /// Verified registrant [`PrincipalId`].
    pub registrant_principal: PrincipalId,
    /// Verified registrant initial `ML-DSA-87` [`PqKeyCommitment`].
    pub registrant_pq_key_commitment: PqKeyCommitment,
}

/// Closed verified binding summary surfaced directly on [`EncodeStatementTranscriptOutput`] without re-decoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum StatementTranscriptBindingSummary {
    /// Verified delivery-settlement transcript metadata summary boxed with unique single-owner custody so summary variants stay size-balanced.
    DeliverySettlement(Box<DeliveryStatementTranscriptSummary>),
    /// Verified recipient-PoP registration transcript metadata summary.
    RecipientPopRegistration(RecipientPopTranscriptSummary),
}

/// Chain-canonical statement transcript output returned by [`super::IChainFormsPort::encode_statement_transcript`] (`CR-09`, `BS33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, BS33@v2
/// // Contract: EncodeStatementTranscriptOutput pairs a 64-byte QRVM-word-aligned Chain_PQ statement transcript product with a verified StatementTranscriptBindingSummary carrying zero Option placeholders.
/// // Arrange: a 64-byte-word-aligned PqAlternativeDConjunctive ChainStatementTranscriptProduct and matching DeliveryStatementTranscriptSummary over 64-byte ProtocolBytes64 identities.
/// // Act: construct EncodeStatementTranscriptOutput and inspect transcript_form, word_layout alignment, and DeliverySettlement summary fields.
/// // Assert: transcript_form carries shared_t3_context_digest, word_layout is PqWords512 (64-byte words), and summary preserves DualModuleLweBls12_381 capability choice and ProtocolBytes64 principals.
/// use chain_forms_port::declaration::{
///     ChainDeliveryTranscriptFormDescriptor, ChainStatementTranscriptConstructorParams,
///     ChainStatementTranscriptFormDescriptor, ChainStatementTranscriptProduct,
///     ChainStatementTranscriptView, ChainWordLayout, DeliveryTranscriptMetadataView,
///     PQ_QRVM_WORD_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES, PqConjunctiveDeliveryTranscriptView,
/// };
/// use chain_forms_port::port::{
///     DeliveryStatementTranscriptSummary, EncodeStatementTranscriptOutput,
///     StatementTranscriptBindingSummary,
/// };
/// use protocol_products::credential_forms::{
///     AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion, VerifierForm,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
///     EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, EntitlementIdView,
///     IntervalIndexConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
///     PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
///     ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView,
///     build_compatibility_suite_id, build_entitlement_id, build_interval_index,
///     build_parameter_set_digest, build_principal_id,
/// };
/// use protocol_products::key_commitment::build_pq_key_commitment;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, build_merkle_root};
///
/// // Arrange
/// let suite_id = build_compatibility_suite_id(
///     CompatibilitySuiteIdConstructorParamsOverrides::default(),
/// );
/// let entitlement_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///     view: Some(PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x41_u8; BYTES64_IDENTIFIER_BYTES],
///     })),
/// });
/// let entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
///     form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
///     view: Some(EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
///         bytes: [0x61_u8; BYTES64_IDENTIFIER_BYTES],
///     })),
/// });
/// let asset_root = build_merkle_root(Default::default());
/// let param_digest = build_parameter_set_digest(
///     ParameterSetDigestConstructorParamsOverrides::default(),
/// );
/// let interval = build_interval_index(IntervalIndexConstructorParamsOverrides::default());
/// let author = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///     view: Some(PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
///     })),
/// });
/// let recipient = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///     view: Some(PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x43_u8; BYTES64_IDENTIFIER_BYTES],
///     })),
/// });
/// let delivery_form = ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive;
/// let transcript_form = ChainStatementTranscriptFormDescriptor::Delivery(delivery_form);
/// let transcript = ChainStatementTranscriptProduct::try_new(
///     ChainStatementTranscriptConstructorParams {
///         form_descriptor: transcript_form,
///         view: ChainStatementTranscriptView::PqAlternativeDConjunctive(
///             PqConjunctiveDeliveryTranscriptView {
///                 metadata: DeliveryTranscriptMetadataView {
///                     chain_id: 512_001,
///                     suite_id: suite_id.clone(),
///                     statement_form:
///                         DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
///                     verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
///                     credential_form: CredentialForm::AlternativeDDualEntitlement,
///                     identity_scope: IdentityScope::Entitlement,
///                     purpose: DeliveryPurpose::Mint,
///                     entitlement_contract,
///                     asset_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///                     asset_root: asset_root.clone(),
///                     parameter_set_digest: param_digest.clone(),
///                     source_entitlement: entitlement.clone(),
///                     target_entitlement: entitlement.clone(),
///                     old_interval: interval.clone(),
///                     new_interval: interval.clone(),
///                     author_principal: author.clone(),
///                     recipient_principal: recipient.clone(),
///                     recipient_pq_key_commitment: build_pq_key_commitment(Default::default()),
///                     expiry_unix_seconds: 1_900_000_000,
///                 },
///                 shared_t3_context_digest: [0xC2_u8; PQ_TRANSCRIPT_DIGEST_BYTES],
///                 transcript_digest: [0xA4_u8; PQ_TRANSCRIPT_DIGEST_BYTES],
///                 canonical_transcript_bytes: vec![0xB4_u8; PQ_QRVM_WORD_BYTES],
///             },
///         ),
///     },
/// )?;
///
/// // Act
/// let output = EncodeStatementTranscriptOutput {
///     transcript_form,
///     word_layout: ChainWordLayout::PqWords512,
///     transcript,
///     summary: StatementTranscriptBindingSummary::DeliverySettlement(Box::new(
///         DeliveryStatementTranscriptSummary {
///             suite_id,
///             capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
///             credential_form: CredentialForm::AlternativeDDualEntitlement,
///             identity_scope: IdentityScope::Entitlement,
///             verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
///             statement_version: DeliveryStatementVersion::AlternativeDConjunctive,
///             purpose: DeliveryPurpose::Mint,
///             asset_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///             asset_root,
///             parameter_set_digest: param_digest,
///             source_entitlement: entitlement.clone(),
///             target_entitlement: entitlement,
///             old_interval: interval.clone(),
///             new_interval: interval,
///             author_principal: author,
///             recipient_principal: recipient,
///         },
///     )),
/// };
///
/// // Assert
/// assert!(delivery_form.carries_shared_t3_context_digest());
/// assert_eq!(output.word_layout, ChainWordLayout::PqWords512);
/// assert!(output.word_layout.is_word_aligned(PQ_QRVM_WORD_BYTES));
/// assert_eq!(output.transcript.form_descriptor(), transcript_form);
/// match output.summary {
///     StatementTranscriptBindingSummary::DeliverySettlement(summary) => {
///         assert_eq!(summary.capability_choice, AlgebraicCapabilityChoice::DualModuleLweBls12_381);
///         assert_eq!(
///             summary.author_principal.form_descriptor(),
///             PrincipalIdFormDescriptor::ProtocolBytes64
///         );
///         assert_eq!(
///             summary.recipient_principal.form_descriptor(),
///             PrincipalIdFormDescriptor::ProtocolBytes64
///         );
///     }
///     StatementTranscriptBindingSummary::RecipientPopRegistration(_) => {
///         panic!("expected DeliverySettlement summary");
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EncodeStatementTranscriptOutput {
    /// Verified emitted [`ChainStatementTranscriptFormDescriptor`].
    pub transcript_form: ChainStatementTranscriptFormDescriptor,
    /// Verified canonical word layout (`EvmWords256` `32` B vs `PqWords512` `64` B, `BS33`).
    pub word_layout: ChainWordLayout,
    /// Word-aligned [`ChainStatementTranscriptProduct`].
    pub transcript: ChainStatementTranscriptProduct,
    /// Verified cross-family binding metadata summary.
    pub summary: StatementTranscriptBindingSummary,
}
