//! Append-only alias, parameter-set lifecycle, First-Finder `$0.00` escrow/claim, dynamic post-registration unbounded entitlement supply, and `Asset` ledger state views for [`super`].

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope, ParameterSetProduct};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, ContentTermsProduct, DeploymentId,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, ParameterSetDigest, PaymentAssetKindIdentifier, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{ClaimProofClassIdentifier, VoucherNonce};
use protocol_products::key_commitment::{PqKeyCommitment, SignatureSchemeId};
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{
    BFreezeContinuityPosture, BaseCatalogPricingPolicy, ParameterSetLifecycleState,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_references_and_auth::SettlementReference;

/// Constructor parameters for [`AliasBindingRecordView::try_new`] (`LC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AliasBindingRecordViewConstructorParams {
    /// Non-zero `32`-byte alias namespace identifier.
    pub namespace_id: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    /// Non-empty un-interpreted opaque alias key (`1..=MAX_ALIAS_OPAQUE_KEY_BYTES`).
    pub opaque_key: Vec<u8>,
    /// Strictly ascending per-asset append sequence number.
    pub append_sequence: u64,
    /// Target asset Merkle root bound by this alias record.
    pub bound_asset_root: MerkleRoot,
    /// Explicit upstream source-attestation presence tag.
    pub attestation_presence: UpstreamAttestationPresence,
    /// Upstream signer scheme (`Some` iff `SignedSourceStatement`).
    pub source_signer_scheme: Option<SignatureSchemeId>,
    /// Non-zero `64`-byte upstream signer key commitment (`Some` iff `SignedSourceStatement`).
    pub source_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Signed upstream statement bytes (`1..=MAX_ATTESTED_STATEMENT_BYTES` on `SignedSourceStatement`; empty on `RecordedAbsence`).
    pub signed_statement_bytes: Vec<u8>,
    /// Consensus block height when the alias binding was appended.
    pub recorded_at_block_height: u64,
}

/// Two-arm boundary constructor return type for [`AliasBindingRecordView::try_new`].
pub type AliasBindingRecordViewTryNewReturn = Result<AliasBindingRecordView, ChainLedgerViewError>;

/// Append-only on-chain `AliasRecord` binding view (`LC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AliasBindingRecordView {
    pub(super) namespace_id: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    pub(super) opaque_key: Vec<u8>,
    pub(super) append_sequence: u64,
    pub(super) bound_asset_root: MerkleRoot,
    pub(super) attestation_presence: UpstreamAttestationPresence,
    pub(super) source_signer_scheme: Option<SignatureSchemeId>,
    pub(super) source_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub(super) signed_statement_bytes: Vec<u8>,
    pub(super) recorded_at_block_height: u64,
}

/// Constructor parameters for [`AssetParameterSetRecordView::try_new`] (`LC-01`, `LC-08`, `LC-09`, `BS29`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssetParameterSetRecordViewConstructorParams {
    /// Asset Merkle root owning this parameter set.
    pub asset_root: MerkleRoot,
    /// Non-zero `64`-byte parameter-set digest.
    pub parameter_set_digest: ParameterSetDigest,
    /// Compatibility-suite identifier governing this parameter set.
    pub compatibility_suite_id: CompatibilitySuiteId,
    /// Public parameter-set material product (`decode_receipt`-validated).
    pub parameter_set: ParameterSetProduct,
    /// Admitted credential-KEM form matching `parameter_set`.
    pub credential_form: CredentialForm,
    /// Identity scope (`Asset` vs `Entitlement`) matching `credential_form`.
    pub identity_scope: IdentityScope,
    /// Current lifecycle state (`Live` vs `RetiredZeroLiveEntitlements`).
    pub lifecycle_state: ParameterSetLifecycleState,
    /// Current live entitlement count (`0` required when retired per `LC-09`).
    pub live_entitlement_count: u64,
    /// Block height when the parameter set was registered.
    pub registered_at_block_height: u64,
}

/// Two-arm boundary constructor return type for [`AssetParameterSetRecordView::try_new`].
pub type AssetParameterSetRecordViewTryNewReturn =
    Result<AssetParameterSetRecordView, ChainLedgerViewError>;

/// Registered suite-tagged `ParameterSet` lifecycle view (`LC-01`, `LC-08`, `LC-09`, `BS29`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssetParameterSetRecordView {
    pub(super) asset_root: MerkleRoot,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) compatibility_suite_id: CompatibilitySuiteId,
    pub(super) parameter_set: ParameterSetProduct,
    pub(super) credential_form: CredentialForm,
    pub(super) identity_scope: IdentityScope,
    pub(super) lifecycle_state: ParameterSetLifecycleState,
    pub(super) live_entitlement_count: u64,
    pub(super) registered_at_block_height: u64,
}

/// Constructor parameters for [`EscrowAndClaimStateView::try_new`] (`LC-01`, `LC-03`, `LC-07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EscrowAndClaimStateViewConstructorParams {
    /// Current authority posture (`FirstFinderEscrow` vs `ExplicitPublisher`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Whether publisher authority was claimed from First-Finder escrow.
    pub claimed_from_escrow: bool,
    /// Whether escrow was registered at `$0.00` zero price (`true` mandatory on `FirstFinderEscrow`, `LC-03`).
    pub escrowed_at_zero_price: bool,
    /// Bootstrap deployment ID (`Some` when `FirstFinderEscrow` or `claimed_from_escrow`).
    pub bootstrap_deployment_id: Option<DeploymentId>,
    /// Bootstrap parameter-set digest (`Some` when `FirstFinderEscrow` or `claimed_from_escrow`).
    pub bootstrap_parameter_set_digest: Option<ParameterSetDigest>,
    /// Non-zero `64`-byte claim-verifier key ID (`Some` iff `claimed_from_escrow`).
    pub claim_verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Explicit `1`-indexed settled claim voucher nonce (`Some` iff `claimed_from_escrow`, `LC-07`, `X33`).
    pub settled_claim_voucher_nonce: Option<VoucherNonce>,
    /// Publisher proof class (`Some` iff `claimed_from_escrow`).
    pub claim_proof_class: Option<ClaimProofClassIdentifier>,
    /// Claimed publisher authority principal (`Some` iff `claimed_from_escrow`).
    pub claimed_authority_principal: Option<PrincipalId>,
    /// Mandatory `ML-DSA-87` post-quantum anchor commitment (`Some` iff `claimed_from_escrow`, `X33`).
    pub claimed_authority_pq_commitment: Option<PqKeyCommitment>,
}

/// Two-arm boundary constructor return type for [`EscrowAndClaimStateView::try_new`].
pub type EscrowAndClaimStateViewTryNewReturn =
    Result<EscrowAndClaimStateView, ChainLedgerViewError>;

/// Validated First-Finder `$0.00` escrow and `ML-DSA-87`-anchored claim settlement state view (`LC-01`, `LC-03`, `LC-07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EscrowAndClaimStateView {
    pub(super) authority_posture: DeploymentAuthorityPosture,
    pub(super) claimed_from_escrow: bool,
    pub(super) escrowed_at_zero_price: bool,
    pub(super) bootstrap_deployment_id: Option<DeploymentId>,
    pub(super) bootstrap_parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) claim_verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub(super) settled_claim_voucher_nonce: Option<VoucherNonce>,
    pub(super) claim_proof_class: Option<ClaimProofClassIdentifier>,
    pub(super) claimed_authority_principal: Option<PrincipalId>,
    pub(super) claimed_authority_pq_commitment: Option<PqKeyCommitment>,
}

/// Constructor parameters for [`EntitlementSupplyStateView::try_new`] (`LC-01`, `LC-03`, `LC-10`, `R10`, `BS36`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementSupplyStateViewConstructorParams {
    /// Discretionary publisher minting toggle (`R10`).
    pub minting_enabled: bool,
    /// Cumulative minted entitlement count.
    pub minted_count: u64,
    /// Current live active entitlement count (`<= minted_count`).
    pub active_live_count: u64,
    /// Protocol-imposed supply ceiling flag (refused whenever `true` per `R10`).
    pub has_protocol_supply_cap: bool,
    /// Atomic unit price (`0` for `$0.00` free minting).
    pub unit_price_atomic: u128,
    /// Payment asset classification (`Some` iff `unit_price_atomic > 0`, `LC-10`).
    pub payment_asset_kind: Option<PaymentAssetKindIdentifier>,
}

/// Two-arm boundary constructor return type for [`EntitlementSupplyStateView::try_new`].
pub type EntitlementSupplyStateViewTryNewReturn =
    Result<EntitlementSupplyStateView, ChainLedgerViewError>;

/// Dynamic post-registration unbounded entitlement supply view refusing protocol-imposed supply ceilings (`LC-01`, `LC-03`, `LC-10`, `R10`, `BS36`).
///
/// # Examples
///
/// ```
/// // Covers: LC-01, LC-03, LC-07, LC-10, R10, X33, BRANCH-ESCROW-AND-SUPPLY-VALID, BRANCH-ESCROW-AND-SUPPLY-REFUSE-CAP-PRICING-OR-CLAIM-VIOLATION
/// // Contract: EntitlementSupplyStateView enforces unbounded post-registration supply without protocol caps, and EscrowAndClaimStateView enforces explicit-nonce ML-DSA-87-anchored claim settlement.
/// // Arrange: valid unbounded priced supply params, capped supply params, and claimed EscrowAndClaimStateViewConstructorParams with VoucherNonce and MlDsa87 PqKeyCommitment.
/// // Act: construct EntitlementSupplyStateView (valid and capped) and EscrowAndClaimStateView.
/// // Assert: unbounded supply succeeds, capped supply fails with ProtocolSupplyCapForbidden, and claimed escrow preserves claimed_from_escrow().
/// use chain_port::ledger_views::{
///     ChainLedgerViewError, EntitlementSupplyStateView,
///     EntitlementSupplyStateViewConstructorParams, EscrowAndClaimStateView,
///     EscrowAndClaimStateViewConstructorParams,
/// };
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::deployment_identity::{
///     DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor, DeploymentIdView,
///     ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView, PaymentAssetKindIdentifier,
///     PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     ClaimProofClassIdentifier, VoucherNonce, VoucherNonceConstructorParams,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, ReplayKeyingModeIdentifier,
///     SignatureSchemeId,
/// };
///
/// // Arrange
/// let valid_supply_params = EntitlementSupplyStateViewConstructorParams {
///     minting_enabled: true,
///     minted_count: 1_000,
///     active_live_count: 1_000,
///     has_protocol_supply_cap: false,
///     unit_price_atomic: 2_500_000,
///     payment_asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
/// };
/// let mut capped_params = valid_supply_params;
/// capped_params.has_protocol_supply_cap = true;
/// let dep_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x22_u8; 64] },
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let pset_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x33_u8; 64] },
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
///     nonce: 1,
/// }).map_err(ChainLedgerViewError::IntentAndVoucherForms)?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x44_u8; 64],
///     }),
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let pq_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x55_u8; 64],
///     }),
/// }).map_err(ChainLedgerViewError::KeyCommitment)?;
///
/// // Act
/// let supply = EntitlementSupplyStateView::try_new(valid_supply_params)?;
/// let capped_err = EntitlementSupplyStateView::try_new(capped_params);
/// let claim_state = EscrowAndClaimStateView::try_new(EscrowAndClaimStateViewConstructorParams {
///     authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///     claimed_from_escrow: true,
///     escrowed_at_zero_price: true,
///     bootstrap_deployment_id: Some(dep_id),
///     bootstrap_parameter_set_digest: Some(pset_digest),
///     claim_verifier_key_id: Some([0x66_u8; 64]),
///     settled_claim_voucher_nonce: Some(nonce),
///     claim_proof_class: Some(ClaimProofClassIdentifier::Provenance),
///     claimed_authority_principal: Some(principal),
///     claimed_authority_pq_commitment: Some(pq_anchor),
/// })?;
///
/// // Assert
/// assert_eq!(supply.active_live_count(), 1_000);
/// assert_eq!(capped_err, Err(ChainLedgerViewError::ProtocolSupplyCapForbidden));
/// assert!(claim_state.claimed_from_escrow());
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementSupplyStateView {
    pub(super) minting_enabled: bool,
    pub(super) minted_count: u64,
    pub(super) active_live_count: u64,
    pub(super) has_protocol_supply_cap: bool,
    pub(super) unit_price_atomic: u128,
    pub(super) payment_asset_kind: Option<PaymentAssetKindIdentifier>,
}

/// Constructor parameters for [`AssetLedgerStateView::try_new`] (`LC-01`, `LC-03`, `LC-07`–`LC-09`, `LI-01`, `R10`, `R11`, `R13`, `LC04`, `LC09`, `BS29`, `S23`, `S43`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssetLedgerStateViewConstructorParams {
    /// Consensus snapshot reference at which the asset record was read.
    pub settlement_reference: SettlementReference,
    /// Universal `CtMerkle512_4kV1` or confidential asset Merkle root.
    pub asset_root: MerkleRoot,
    /// Asset authority account principal matching chain width (`LC04`).
    pub authority_principal: PrincipalId,
    /// Mandatory `ML-DSA-87` post-quantum authority anchor commitment (`LC-01`, `X33`).
    pub authority_pq_commitment: PqKeyCommitment,
    /// Single-asset entitlement contract principal matching chain width (`LC-02`, `LC04`).
    pub entitlement_contract: PrincipalId,
    /// Issuance authority principal matching chain width.
    pub issuance_authority: PrincipalId,
    /// Mandatory `LI-01` content-terms boundary product.
    pub content_terms: ContentTermsProduct,
    /// `Base`-only catalog pricing policy (`Some` on `Base`, `None` on `ChainPq`).
    pub base_pricing_policy: Option<BaseCatalogPricingPolicy>,
    /// Pre-cutover `Base` or imported `HARD` `B_freeze` continuity posture (`LC09`, `S43`).
    pub b_freeze_continuity: BFreezeContinuityPosture,
    /// First-Finder escrow and claim settlement state.
    pub escrow_and_claim: EscrowAndClaimStateView,
    /// Dynamic post-registration unbounded entitlement supply state (`R10`).
    pub supply_state: EntitlementSupplyStateView,
    /// Non-empty registered live and retired parameter sets (`1..=MAX_ASSET_PARAMETER_SETS`).
    pub parameter_sets: Vec<AssetParameterSetRecordView>,
    /// Distinct registered deployment IDs (`0..=MAX_ASSET_DEPLOYMENTS`, `FF-04`).
    pub deployment_ids: Vec<DeploymentId>,
    /// Strictly ascending append-only alias bindings (`0..=MAX_ASSET_ALIAS_BINDINGS`, `LC-01`).
    pub alias_bindings: Vec<AliasBindingRecordView>,
}

/// Two-arm boundary constructor return type for [`AssetLedgerStateView::try_new`].
pub type AssetLedgerStateViewTryNewReturn = Result<AssetLedgerStateView, ChainLedgerViewError>;

/// Complete on-chain `Asset` ledger state view (`LC-01`, `LC-03`, `LC-07`–`LC-09`, `LI-01`, `R10`, `R11`, `R13`, `LC04`, `LC09`, `BS29`, `S23`, `S43`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-01, LC-08, LC-09, LI-01, R10, R13, LC09, X33, BRANCH-ALIAS-AND-PARAMETER-SET-VALID, BRANCH-ASSET-LEDGER-STATE-VALID
/// // Contract: AssetLedgerStateView::try_new validates Chain_PQ 64-byte principals, ML-DSA-87 authority anchor, LI-01 ContentTermsProduct, ImportedHardBFreezeSnapshot continuity posture, live C12-MP parameter-set material, and checked unbounded supply parity.
/// // Arrange: Chain_PQ SettlementReference, 64-byte principals, MlDsa87 PqKeyCommitment, RightsHolder ContentTermsProduct, Live C12MpCat5Asset AssetParameterSetRecordView with 5 live entitlements, and matching unbounded EntitlementSupplyStateView.
/// // Act: construct AssetParameterSetRecordView and AssetLedgerStateView via try_new.
/// // Assert: AssetLedgerStateView preserves content_terms, ImportedHardBFreezeSnapshot b_freeze_continuity, and 1 live parameter set matching active_live_count == 5.
/// use chain_port::ledger_views::{
///     AssetLedgerStateView, AssetLedgerStateViewConstructorParams, AssetParameterSetRecordView,
///     AssetParameterSetRecordViewConstructorParams, BFreezeContinuityPosture, ChainIdentifier,
///     ChainLedgerViewError, ChainPqMultiRootHeaderParams, EntitlementSupplyStateView,
///     EntitlementSupplyStateViewConstructorParams, EscrowAndClaimStateView,
///     EscrowAndClaimStateViewConstructorParams, ParameterSetLifecycleState,
///     SettlementHeaderRoots, SettlementHeaderRootsConstructorParams, SettlementReference,
///     SettlementReferenceConstructorParams,
/// };
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::credential_forms::{
///     C12MpParameterSetMaterialView, CredentialForm, IdentityScope, MIN_C12_MP_HINT_Z_PUB_BYTES,
///     MIN_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_SYNDROME_U_BYTES, ParameterSetFormDescriptor,
///     ParameterSetProduct, ParameterSetProductConstructorParams, ParameterSetView,
/// };
/// use protocol_products::deployment_identity::{
///     CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, ContentTermsFormDescriptor,
///     ContentTermsPolicyIdentifier, ContentTermsProduct, ContentTermsProductConstructorParams,
///     ContentTermsView, ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView, PaymentAssetKindIdentifier,
///     PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     ProtocolBytes64PrincipalView, SettlementTierIdentifier,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let roots = SettlementHeaderRoots::try_new(
///     SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
///         ChainPqMultiRootHeaderParams {
///             block_hash: [0x11_u8; 64],
///             state_root_64b: [0x12_u8; 64],
///             ancestry_mmr_root_64b: [0x13_u8; 64],
///             receipts_root_64b: [0x14_u8; 64],
///             tx_envelope_root_64b: [0x15_u8; 64],
///             witness_root_64b: [0x16_u8; 64],
///             validators_hash_64b: [0x17_u8; 64],
///             next_validators_hash_64b: [0x18_u8; 64],
///         },
///     )),
/// )?;
/// let reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
///     chain_identifier: ChainIdentifier::ChainPq,
///     chain_id_number: 9_001,
///     block_height: 64,
///     settlement_tier: SettlementTierIdentifier::Hard,
///     block_timestamp_unix_seconds: 1_700_000_000,
///     header_roots: roots,
/// })?;
/// let asset_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x21_u8; 64],
/// }).map_err(ChainLedgerViewError::MerkleCommitment)?;
/// let mk_principal = |b: u8| PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: [b; 64] }),
/// }).map_err(ChainLedgerViewError::DeploymentIdentity);
/// let pq_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x31_u8; 64],
///     }),
/// }).map_err(ChainLedgerViewError::KeyCommitment)?;
/// let terms = ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
///     form_descriptor: ContentTermsFormDescriptor::RightsHolder,
///     view: ContentTermsView {
///         policy: ContentTermsPolicyIdentifier::RightsHolder,
///         spdx_or_license_id: "CC-BY-4.0".to_owned(),
///         terms_digest: [0x41_u8; 64],
///         terms_text: "Commercial publisher terms.".to_owned(),
///         obligates_entitlement_for_use: true,
///         obligates_license_per_distributed_copy: true,
///     },
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: CompatibilitySuiteIdView { bytes: [0x51_u8; 64] },
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let pset_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x52_u8; 64] },
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let pset_product = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
///     form_descriptor: ParameterSetFormDescriptor::C12MpCat5Asset,
///     view: ParameterSetView::C12MpCat5Asset(C12MpParameterSetMaterialView {
///         parameter_set_digest: pset_digest.clone(),
///         matrix_a_bytes: vec![0x61_u8; MIN_C12_MP_MATRIX_A_BYTES],
///         target_syndrome_u_bytes: vec![0x62_u8; MIN_C12_MP_SYNDROME_U_BYTES],
///         public_hint_z_pub_bytes: vec![0x63_u8; MIN_C12_MP_HINT_Z_PUB_BYTES],
///     }),
/// }).map_err(ChainLedgerViewError::CredentialForms)?;
/// let escrow = EscrowAndClaimStateView::try_new(EscrowAndClaimStateViewConstructorParams {
///     authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///     claimed_from_escrow: false,
///     escrowed_at_zero_price: false,
///     bootstrap_deployment_id: None,
///     bootstrap_parameter_set_digest: None,
///     claim_verifier_key_id: None,
///     settled_claim_voucher_nonce: None,
///     claim_proof_class: None,
///     claimed_authority_principal: None,
///     claimed_authority_pq_commitment: None,
/// })?;
/// let supply = EntitlementSupplyStateView::try_new(EntitlementSupplyStateViewConstructorParams {
///     minting_enabled: true,
///     minted_count: 5,
///     active_live_count: 5,
///     has_protocol_supply_cap: false,
///     unit_price_atomic: 1_000,
///     payment_asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
/// })?;
///
/// // Act
/// let pset_record = AssetParameterSetRecordView::try_new(
///     AssetParameterSetRecordViewConstructorParams {
///         asset_root,
///         parameter_set_digest: pset_digest,
///         compatibility_suite_id: suite_id,
///         parameter_set: pset_product,
///         credential_form: CredentialForm::C12MpCat5Asset,
///         identity_scope: IdentityScope::Asset,
///         lifecycle_state: ParameterSetLifecycleState::Live,
///         live_entitlement_count: 5,
///         registered_at_block_height: 10,
///     },
/// )?;
/// let asset = AssetLedgerStateView::try_new(AssetLedgerStateViewConstructorParams {
///     settlement_reference: reference,
///     asset_root,
///     authority_principal: mk_principal(0x71)?,
///     authority_pq_commitment: pq_anchor,
///     entitlement_contract: mk_principal(0x72)?,
///     issuance_authority: mk_principal(0x73)?,
///     content_terms: terms.clone(),
///     base_pricing_policy: None,
///     b_freeze_continuity: BFreezeContinuityPosture::ImportedHardBFreezeSnapshot,
///     escrow_and_claim: escrow,
///     supply_state: supply,
///     parameter_sets: vec![pset_record],
///     deployment_ids: Vec::new(),
///     alias_bindings: Vec::new(),
/// })?;
///
/// // Assert
/// assert_eq!(asset.content_terms(), &terms);
/// assert_eq!(asset.b_freeze_continuity(), BFreezeContinuityPosture::ImportedHardBFreezeSnapshot);
/// assert_eq!(asset.parameter_sets().len(), 1);
/// assert_eq!(asset.supply_state().active_live_count(), 5);
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssetLedgerStateView {
    pub(super) settlement_reference: SettlementReference,
    pub(super) asset_root: MerkleRoot,
    pub(super) authority_principal: PrincipalId,
    pub(super) authority_pq_commitment: PqKeyCommitment,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) issuance_authority: PrincipalId,
    pub(super) content_terms: ContentTermsProduct,
    pub(super) base_pricing_policy: Option<BaseCatalogPricingPolicy>,
    pub(super) b_freeze_continuity: BFreezeContinuityPosture,
    pub(super) escrow_and_claim: EscrowAndClaimStateView,
    pub(super) supply_state: EntitlementSupplyStateView,
    pub(super) parameter_sets: Vec<AssetParameterSetRecordView>,
    pub(super) deployment_ids: Vec<DeploymentId>,
    pub(super) alias_bindings: Vec<AliasBindingRecordView>,
}
