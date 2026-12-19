//! Borrow-only resource-estimation input forms ([`ResourceEstimationInputForm`]) and thirteen per-operation `*InputForms` and `*OutputForms` bundles for [`super`].

use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ChainWordLayout,
};
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootForm};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::SwarmLocatorForm;

use crate::ledger_views::{ArchiveEnvelopeSourceKind, ChainIdentifier};

#[cfg(doc)]
use super::interface::ChainOperation;

/// Closed resource-estimation target form descriptor supporting unsigned transcripts and borrow-only single-use inspection (`LC-07`, `LC-10`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-07, LC-10, X33, BRANCH-PRICED-TIER-SUBSET-AND-ESTIMATION-FORM-PROJECTIONS
/// // Contract: ResourceEstimationInputForm maps unsigned transcripts and borrowed single-use products to their ChainFormsIdentifier and flags borrows_single_use_product solely on BorrowedSignedIntent and BorrowedClaimVoucher.
/// // Arrange: UnsignedIntentTranscript(EvmEip712) and BorrowedSignedIntent(PqNativeMlDsa87).
/// // Act: inspect chain_forms_identifier() and borrows_single_use_product() on both variants.
/// // Assert: UnsignedIntentTranscript projects (Evm, false) and BorrowedSignedIntent projects (Pq, true).
/// use chain_forms_port::declaration::{ChainFormsIdentifier, ChainIntentTranscriptFormDescriptor};
/// use chain_port::declaration::ResourceEstimationInputForm;
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
///
/// // Arrange
/// let unsigned = ResourceEstimationInputForm::UnsignedIntentTranscript(
///     ChainIntentTranscriptFormDescriptor::EvmEip712,
/// );
/// let borrowed = ResourceEstimationInputForm::BorrowedSignedIntent(
///     SignedIntentFormDescriptor::PqNativeMlDsa87,
/// );
///
/// // Act
/// let unsigned_pair = (unsigned.chain_forms_identifier(), unsigned.borrows_single_use_product());
/// let borrowed_pair = (borrowed.chain_forms_identifier(), borrowed.borrows_single_use_product());
///
/// // Assert
/// assert_eq!(unsigned_pair, (ChainFormsIdentifier::Evm, false));
/// assert_eq!(borrowed_pair, (ChainFormsIdentifier::Pq, true));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceEstimationInputForm {
    /// Signature-free explicit-`IntentNonce` unsigned intent transcript form.
    UnsignedIntentTranscript(ChainIntentTranscriptFormDescriptor),
    /// Canonical delivery or recipient PoP statement transcript form.
    StatementTranscript(ChainStatementTranscriptFormDescriptor),
    /// Borrow-only non-consuming [`protocol_products::intent_and_voucher_forms::SignedIntentProduct`] inspection form.
    BorrowedSignedIntent(SignedIntentFormDescriptor),
    /// Borrow-only non-consuming [`protocol_products::intent_and_voucher_forms::ClaimVoucherProduct`] inspection form.
    BorrowedClaimVoucher(ClaimVoucherFormDescriptor),
}

/// Input form descriptors for [`ChainOperation::ReadServiceDeclaration`] (`LC-04`, `LC04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadServiceDeclarationInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Expected `chain-forms-port` member (`Evm` vs `Pq`).
    pub expected_chain_forms: ChainFormsIdentifier,
    /// Expected TLS 1.3 peer-authentication profile form.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
}

/// Output form descriptors for [`ChainOperation::ReadServiceDeclaration`] (`LC-04`, `LC04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadServiceDeclarationOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Emitted `chain-forms-port` member.
    pub chain_forms: ChainFormsIdentifier,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout.
    pub word_layout: ChainWordLayout,
    /// Account identity derivation form.
    pub identity_form: ChainIdentityFormDescriptor,
    /// Principal width form (`EvmBytes20` vs `ProtocolBytes64`).
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement width form (`EvmUint256` vs `ProtocolBytes64`).
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Active TLS 1.3 peer-authentication profile form.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
}

/// Input form descriptors for [`ChainOperation::CurrentSettlementReference`] (`LC-04`, `LC04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrentSettlementReferenceInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout.
    pub word_layout: ChainWordLayout,
    /// Requested settlement finality tier.
    pub target_settlement_tier: SettlementTierIdentifier,
}

/// Output form descriptors for [`ChainOperation::CurrentSettlementReference`] (`LC-04`, `LC04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrentSettlementReferenceOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout.
    pub word_layout: ChainWordLayout,
    /// Observed settlement finality tier.
    pub settlement_tier: SettlementTierIdentifier,
}

/// Input form descriptors for [`ChainOperation::InspectReferenceTier`] (`LC-04`, `LC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectReferenceTierInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout.
    pub word_layout: ChainWordLayout,
    /// Required minimum settlement finality tier.
    pub required_minimum_tier: SettlementTierIdentifier,
    /// Whether the deployment carries nonzero pricing (`Soft` or higher required).
    pub is_priced_deployment: bool,
    /// Whether `< 4 KiB` `CT-JMT-512` state and `receipts_root_64B` proofs are required (`Chain_PQ`).
    pub requires_ct_jmt_and_receipt_proofs: bool,
}

/// Output form descriptors for [`ChainOperation::InspectReferenceTier`] (`LC-04`, `LC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectReferenceTierOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout.
    pub word_layout: ChainWordLayout,
    /// Effective minimum settlement finality tier after `LC-04` pricing enforcement.
    pub effective_minimum_tier: SettlementTierIdentifier,
    /// Whether the deployment carries nonzero pricing.
    pub is_priced_deployment: bool,
    /// Whether `< 4 KiB` `CT-JMT-512` state and `receipts_root_64B` proofs are required.
    pub requires_ct_jmt_and_receipt_proofs: bool,
}

/// Input form descriptors for [`ChainOperation::EvaluateAuthorization`] (`LC-04`, `LC-06`, `FF-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateAuthorizationInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Asset Merkle-root commitment scheme.
    pub asset_root_scheme: CommitmentSchemeId,
    /// Deployment identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement width form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Handshake key-commitment form descriptor.
    pub handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
    /// Entitlement interval-index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
}

/// Output form descriptors for [`ChainOperation::EvaluateAuthorization`] (`LC-04`, `LC-06`, `FF-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateAuthorizationOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Asset Merkle-root commitment scheme.
    pub asset_root_scheme: CommitmentSchemeId,
    /// Deployment identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement width form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Handshake key-commitment form descriptor.
    pub handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
    /// Entitlement interval-index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
    /// Whether the evaluation carries a `< 4 KiB` `CT-JMT-512` `ct_getProof` state proof (`Chain_PQ`).
    pub carries_ct_jmt_state_proof: bool,
}

/// Input form descriptors for [`ChainOperation::EvaluateAuthorizationBatch`] (`LC-06`, `FF-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateAuthorizationBatchInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Asset Merkle-root commitment scheme.
    pub asset_root_scheme: CommitmentSchemeId,
    /// Deployment identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement width form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Handshake key-commitment form descriptor.
    pub handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
    /// Entitlement interval-index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
}

/// Output form descriptors for [`ChainOperation::EvaluateAuthorizationBatch`] (`LC-06`, `FF-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateAuthorizationBatchOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Asset Merkle-root commitment scheme.
    pub asset_root_scheme: CommitmentSchemeId,
    /// Deployment identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement width form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Handshake key-commitment form descriptor.
    pub handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
    /// Entitlement interval-index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
    /// Whether the page carries a `< 4 KiB` `CT-JMT-512` `ct_getProof` state proof (`Chain_PQ`).
    pub carries_ct_jmt_state_proof: bool,
}

/// Input form descriptors for [`ChainOperation::ReadDeploymentAndLocators`] (`FF-04`, `LI-01`, `R11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadDeploymentAndLocatorsInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Deployment identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Compatibility-statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Deployment hash-card form descriptor.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// CAN piece-geometry form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
    /// Mandatory `LI-01` content-terms form descriptor.
    pub content_terms_form: ContentTermsFormDescriptor,
    /// Transport-independent ciphertext swarm-locator form descriptor.
    pub ciphertext_locator_form: SwarmLocatorForm,
    /// Per-live-set header sidecar swarm-locator form descriptor.
    pub sidecar_locator_form: SwarmLocatorForm,
}

/// Output form descriptors for [`ChainOperation::ReadDeploymentAndLocators`] (`FF-04`, `LI-01`, `R11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadDeploymentAndLocatorsOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Deployment identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Compatibility-statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Deployment hash-card form descriptor.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// CAN piece-geometry form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
    /// Mandatory `LI-01` content-terms form descriptor.
    pub content_terms_form: ContentTermsFormDescriptor,
    /// Transport-independent ciphertext swarm-locator form descriptor.
    pub ciphertext_locator_form: SwarmLocatorForm,
    /// Per-live-set header sidecar swarm-locator form descriptor.
    pub sidecar_locator_form: SwarmLocatorForm,
}

/// Input form descriptors for [`ChainOperation::ReadAssetSupplyAndParameterSets`] (`LC-01`, `LC-07`, `R10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadAssetSupplyAndParameterSetsInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Asset Merkle-root product form descriptor.
    pub asset_root_form: MerkleRootForm,
    /// Whether the query resolves an append-only `AliasRecord` lookup (`LC-01`).
    pub uses_alias_lookup: bool,
    /// Principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// `ML-DSA-87` post-quantum anchor commitment form descriptor.
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Mandatory `LI-01` content-terms form descriptor.
    pub content_terms_form: ContentTermsFormDescriptor,
    /// Cryptographic parameter-set form descriptor.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Escrow claim-voucher form descriptor.
    pub claim_voucher_form: ClaimVoucherFormDescriptor,
}

/// Output form descriptors for [`ChainOperation::ReadAssetSupplyAndParameterSets`] (`LC-01`, `LC-07`, `R10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadAssetSupplyAndParameterSetsOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Asset Merkle-root product form descriptor.
    pub asset_root_form: MerkleRootForm,
    /// Principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// `ML-DSA-87` post-quantum anchor commitment form descriptor.
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Mandatory `LI-01` content-terms form descriptor.
    pub content_terms_form: ContentTermsFormDescriptor,
    /// Cryptographic parameter-set form descriptor.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Escrow claim-voucher form descriptor.
    pub claim_voucher_form: ClaimVoucherFormDescriptor,
}

/// Input form descriptors for [`ChainOperation::ReadEntitlementTransitionsAndLocks`] (`LC-05`, `LC-10`, `LC-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadEntitlementTransitionsAndLocksInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement width form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Interval-index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
    /// Recipient envelope public-key form descriptor.
    pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Delivery-statement form descriptor.
    pub delivery_statement_form: DeliveryStatementFormDescriptor,
    /// Delivery-proof verifier form.
    pub verifier_form: VerifierForm,
    /// `CAIP-19` / `bytes64` payment-asset form descriptor.
    pub payment_asset_form: PaymentAssetIdFormDescriptor,
}

/// Output form descriptors for [`ChainOperation::ReadEntitlementTransitionsAndLocks`] (`LC-05`, `LC-10`, `LC-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadEntitlementTransitionsAndLocksOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement width form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Interval-index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
    /// Recipient envelope public-key form descriptor.
    pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Delivery-statement form descriptor.
    pub delivery_statement_form: DeliveryStatementFormDescriptor,
    /// Delivery-proof verifier form.
    pub verifier_form: VerifierForm,
    /// `CAIP-19` / `bytes64` payment-asset form descriptor.
    pub payment_asset_form: PaymentAssetIdFormDescriptor,
}

/// Input form descriptors for [`ChainOperation::ReadGrantRequestsBatch`] (`LC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadGrantRequestsBatchInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Asset Merkle-root product form descriptor.
    pub asset_root_form: MerkleRootForm,
    /// Requester principal width form descriptor.
    pub requester_principal_form: PrincipalIdFormDescriptor,
    /// Fulfilling entitlement width form descriptor.
    pub fulfilling_entitlement_form: EntitlementIdFormDescriptor,
}

/// Output form descriptors for [`ChainOperation::ReadGrantRequestsBatch`] (`LC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadGrantRequestsBatchOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Asset Merkle-root product form descriptor.
    pub asset_root_form: MerkleRootForm,
    /// Requester principal width form descriptor.
    pub requester_principal_form: PrincipalIdFormDescriptor,
    /// Fulfilling entitlement width form descriptor.
    pub fulfilling_entitlement_form: EntitlementIdFormDescriptor,
    /// Whether the page carries a `< 4 KiB` `CT-JMT-512` `ct_getProof` state proof (`Chain_PQ`).
    pub carries_ct_jmt_state_proof: bool,
}

/// Input form descriptors for [`ChainOperation::ReadAccountAndEnvelopeKeys`] (`LC-08`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadAccountAndEnvelopeKeysInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Account identity derivation form descriptor.
    pub identity_form: ChainIdentityFormDescriptor,
    /// Account principal width form descriptor.
    pub account_principal_form: PrincipalIdFormDescriptor,
    /// Handshake signer key-commitment form descriptor.
    pub handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
    /// `ML-DSA-87` post-quantum anchor commitment form descriptor.
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// DID document anchor form descriptor.
    pub did_anchor_form: DidDocumentAnchorFormDescriptor,
    /// Registered recipient envelope public-key form descriptor.
    pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Recipient registration PoP statement form descriptor.
    pub pop_statement_form: PopStatementFormDescriptor,
}

/// Output form descriptors for [`ChainOperation::ReadAccountAndEnvelopeKeys`] (`LC-08`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadAccountAndEnvelopeKeysOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Account identity derivation form descriptor.
    pub identity_form: ChainIdentityFormDescriptor,
    /// Account principal width form descriptor.
    pub account_principal_form: PrincipalIdFormDescriptor,
    /// Handshake signer key-commitment form descriptor.
    pub handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
    /// `ML-DSA-87` post-quantum anchor commitment form descriptor.
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// DID document anchor form descriptor.
    pub did_anchor_form: DidDocumentAnchorFormDescriptor,
    /// Registered recipient envelope public-key form descriptor.
    pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Recipient registration PoP statement form descriptor.
    pub pop_statement_form: PopStatementFormDescriptor,
}

/// Input form descriptors for [`ChainOperation::VerifyStateAndEventProofs`] (`LC-06`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyStateAndEventProofsInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Target contract/account principal width form descriptor.
    pub target_principal_form: PrincipalIdFormDescriptor,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout.
    pub word_layout: ChainWordLayout,
    /// Reference settlement finality tier.
    pub reference_tier: SettlementTierIdentifier,
    /// Whether `< 4 KiB` `CT-JMT-512` `ct_getProof` state proofs are verified.
    pub includes_ct_jmt_state_proofs: bool,
    /// Whether `< 4 KiB` `receipts_root_64B` event proofs are verified.
    pub includes_receipt_event_proofs: bool,
}

/// Output form descriptors for [`ChainOperation::VerifyStateAndEventProofs`] (`LC-06`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyStateAndEventProofsOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Target contract/account principal width form descriptor.
    pub target_principal_form: PrincipalIdFormDescriptor,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout.
    pub word_layout: ChainWordLayout,
    /// Reference settlement finality tier.
    pub reference_tier: SettlementTierIdentifier,
    /// Whether `< 4 KiB` `CT-JMT-512` `ct_getProof` state proofs are verified.
    pub includes_ct_jmt_state_proofs: bool,
    /// Whether `< 4 KiB` `receipts_root_64B` event proofs are verified.
    pub includes_receipt_event_proofs: bool,
}

/// Input form descriptors for [`ChainOperation::RecoverArchiveEnvelope`] (`LC-05`, `LC-06`, `BS29`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoverArchiveEnvelopeInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Contract principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement width form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Interval-index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
    /// Selected `envelope-port` concrete member.
    pub envelope_member: EnvelopeIdentifier,
    /// Channel role (`EnvelopeChannelRole::RecipientDelivery` required on-chain).
    pub channel_role: EnvelopeChannelRole,
    /// Chain archive storage source classification.
    pub source_kind: ArchiveEnvelopeSourceKind,
    /// Expected wrapped-credential envelope product form descriptor.
    pub envelope_form: EnvelopeProductFormDescriptor,
}

/// Output form descriptors for [`ChainOperation::RecoverArchiveEnvelope`] (`LC-05`, `LC-06`, `BS29`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecoverArchiveEnvelopeOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Contract principal width form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement width form descriptor.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Interval-index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
    /// Selected `envelope-port` concrete member.
    pub envelope_member: EnvelopeIdentifier,
    /// Channel role (`EnvelopeChannelRole::RecipientDelivery`).
    pub channel_role: EnvelopeChannelRole,
    /// Chain archive storage source classification.
    pub source_kind: ArchiveEnvelopeSourceKind,
    /// Emitted wrapped-credential envelope product form descriptor.
    pub envelope_form: EnvelopeProductFormDescriptor,
    /// Whether the recovered record carries a `< 4 KiB` `tx_envelope_root_64B` inclusion proof (`Chain_PQ`).
    pub carries_tx_envelope_inclusion_proof: bool,
}

/// Input form descriptors for [`ChainOperation::EstimateFeeAndResources`] (`LC-07`, `LC-10`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EstimateFeeAndResourcesInputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout.
    pub word_layout: ChainWordLayout,
    /// Acting account principal width form descriptor.
    pub acting_principal_form: PrincipalIdFormDescriptor,
    /// Classified signed-intent action kind.
    pub action_kind: IntentActionKind,
    /// Unsigned transcript or borrow-only single-use estimation target form.
    pub target_form: ResourceEstimationInputForm,
    /// Whether rolling-window fee-sponsorship cap evaluation is included.
    pub includes_sponsorship_evaluation: bool,
}

/// Output form descriptors for [`ChainOperation::EstimateFeeAndResources`] (`LC-07`, `LC-10`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EstimateFeeAndResourcesOutputForms {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout.
    pub word_layout: ChainWordLayout,
    /// Acting account principal width form descriptor.
    pub acting_principal_form: PrincipalIdFormDescriptor,
    /// Classified signed-intent action kind.
    pub action_kind: IntentActionKind,
    /// Unsigned transcript or borrow-only single-use estimation target form.
    pub target_form: ResourceEstimationInputForm,
    /// Whether rolling-window fee-sponsorship cap evaluation is included.
    pub includes_sponsorship_evaluation: bool,
}
