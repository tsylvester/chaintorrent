//! Single-asset entitlement interval, bound payment-lock, delivery-only settlement transition, zero-authority grant-request, and `ML-DSA-87`-anchored account/envelope-key views for [`super`].

use envelope_port::declaration::EnvelopeIdentifier;
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, IntervalIndex, ParameterSetDigest, PaymentAssetId, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyProduct, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::IntentNonce;
use protocol_products::key_commitment::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment, SignatureSchemeId,
};
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{
    BFreezeContinuityPosture, ChainIdentifier, EntitlementTransitionKind, GrantRequestStatus,
    PaymentLockStatus,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_proofs_and_resources::CtJmtStateProofPacket;
use super::interface_references_and_auth::SettlementReference;

/// Constructor parameters for [`EntitlementIntervalStateView::try_new`] (`LC-01`, `LC-02`, `LC-05`, `LC-08`, `LC-09`, `LC-11`, `BS29`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementIntervalStateViewConstructorParams {
    /// Consensus snapshot reference at which the entitlement record was read.
    pub settlement_reference: SettlementReference,
    /// Single-asset entitlement contract principal matching chain width.
    pub entitlement_contract: PrincipalId,
    /// Bearer entitlement identifier matching chain width.
    pub entitlement_id: EntitlementId,
    /// Immutable single asset root bound across issuance and transfer (`LC-02`).
    pub bound_asset_root: MerkleRoot,
    /// Parameter-set digest governing the active interval credential.
    pub parameter_set_digest: ParameterSetDigest,
    /// Current holder account principal matching chain width.
    pub holder_principal: PrincipalId,
    /// Active credential interval index.
    pub active_interval: IntervalIndex,
    /// Recipient-delivery envelope public key (`decode_receipt`-validated, refusing `Q17g` pairwise keys `LC-08`).
    pub holder_envelope_public_key: EnvelopePublicKeyProduct,
    /// Mandatory non-zero `64`-byte recorded `E_n` envelope digest (`LC-11`).
    pub recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Delivery-only settlement transition kind that established `active_interval`.
    pub last_transition_kind: EntitlementTransitionKind,
    /// Direct non-delivery transfer/approval disablement flag (refused unless `true`, `LC-11`).
    pub direct_transfer_and_approval_disabled: bool,
    /// Optional non-zero license expiry Unix timestamp in seconds (`BS36`).
    pub valid_until_unix_seconds: Option<u64>,
}

/// Two-arm boundary constructor return type for [`EntitlementIntervalStateView::try_new`].
pub type EntitlementIntervalStateViewTryNewReturn =
    Result<EntitlementIntervalStateView, ChainLedgerViewError>;

/// Single-asset bearer `Entitlement` interval state view (`LC-01`, `LC-02`, `LC-05`, `LC-08`, `LC-09`, `LC-11`, `BS29`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementIntervalStateView {
    pub(super) settlement_reference: SettlementReference,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) bound_asset_root: MerkleRoot,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) holder_principal: PrincipalId,
    pub(super) active_interval: IntervalIndex,
    pub(super) holder_envelope_public_key: EnvelopePublicKeyProduct,
    pub(super) recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) last_transition_kind: EntitlementTransitionKind,
    pub(super) direct_transfer_and_approval_disabled: bool,
    pub(super) valid_until_unix_seconds: Option<u64>,
}

/// Constructor parameters for [`PaymentLockStateView::try_new`] (`LC-02`, `LC-05`, `LC-10`, `LC09`, `R11`, `R13`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentLockStateViewConstructorParams {
    /// Consensus snapshot reference at which the lock record was read.
    pub settlement_reference: SettlementReference,
    /// Single-asset entitlement contract principal.
    pub entitlement_contract: PrincipalId,
    /// Escrowed entitlement identifier.
    pub entitlement_id: EntitlementId,
    /// Bound asset Merkle root.
    pub bound_asset_root: MerkleRoot,
    /// Current seller account principal (`!= buyer_principal`).
    pub seller_principal: PrincipalId,
    /// Escrowed buyer account principal (`!= seller_principal`).
    pub buyer_principal: PrincipalId,
    /// Escrowed atomic payment amount.
    pub price_atomic: u128,
    /// `CAIP-19` `bytes64` payment asset (`decode_receipt`-validated, `LC-10`).
    pub payment_asset: PaymentAssetId,
    /// Payment adapter contract principal (`LC-10`).
    pub payment_adapter_contract: PrincipalId,
    /// Non-zero lock creation Unix timestamp in seconds (`>= 1`).
    pub opened_at_unix_seconds: u64,
    /// Published lock expiry Unix timestamp (`> opened_at_unix_seconds`).
    pub expires_at_unix_seconds: u64,
    /// Current lock escrow, release, or refund status.
    pub lock_status: PaymentLockStatus,
    /// Settlement or refund timestamp (`None` when active; `Some` satisfying `lock_status` bounds when closed).
    pub settled_or_refunded_at_unix_seconds: Option<u64>,
}

/// Two-arm boundary constructor return type for [`PaymentLockStateView::try_new`].
pub type PaymentLockStateViewTryNewReturn = Result<PaymentLockStateView, ChainLedgerViewError>;

/// Bound secondary resale `Lock` escrow state view (`LC-02`, `LC-05`, `LC-10`, `LC09`, `R11`, `R13`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentLockStateView {
    pub(super) settlement_reference: SettlementReference,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) bound_asset_root: MerkleRoot,
    pub(super) seller_principal: PrincipalId,
    pub(super) buyer_principal: PrincipalId,
    pub(super) price_atomic: u128,
    pub(super) payment_asset: PaymentAssetId,
    pub(super) payment_adapter_contract: PrincipalId,
    pub(super) opened_at_unix_seconds: u64,
    pub(super) expires_at_unix_seconds: u64,
    pub(super) lock_status: PaymentLockStatus,
    pub(super) settled_or_refunded_at_unix_seconds: Option<u64>,
}

/// Constructor parameters for [`EntitlementTransitionRecordView::try_new`] (`LC-02`, `LC-05`, `LC-11`, `BS29`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementTransitionRecordViewConstructorParams {
    /// Consensus snapshot reference at which the transition settled.
    pub settlement_reference: SettlementReference,
    /// Closed delivery-only transition kind (`Mint`, `HolderGrant`, `ResaleLock`, `ReplacementSet`).
    pub transition_kind: EntitlementTransitionKind,
    /// Single-asset entitlement contract principal.
    pub entitlement_contract: PrincipalId,
    /// Immutable asset Merkle root (`LC-02`).
    pub bound_asset_root: MerkleRoot,
    /// Target live parameter-set digest.
    pub parameter_set_digest: ParameterSetDigest,
    /// Source entitlement identifier (`== target_entitlement_id` except on `HolderGrant`).
    pub source_entitlement_id: EntitlementId,
    /// Target entitlement identifier (`!= source_entitlement_id` on `HolderGrant`).
    pub target_entitlement_id: EntitlementId,
    /// Previous interval index (`None` on `Mint`, `Some` otherwise).
    pub previous_interval: Option<IntervalIndex>,
    /// New active interval index (`0` on `Mint`/`HolderGrant`; `previous_interval + 1` on `ResaleLock`/`ReplacementSet`).
    pub new_interval: IntervalIndex,
    /// Previous holder principal (`None` on `Mint`, `Some` otherwise).
    pub previous_holder: Option<PrincipalId>,
    /// New holder principal receiving `E_n`.
    pub new_holder: PrincipalId,
    /// Explicit monotonic signed intent nonce (`X33`).
    pub explicit_intent_nonce: IntentNonce,
    /// Verifiable-delivery statement version matching `verifier_form`.
    pub statement_version: DeliveryStatementVersion,
    /// On-chain delivery proof verifier form (`BS29`).
    pub verifier_form: VerifierForm,
    /// Non-zero `64`-byte recorded `E_n` envelope digest (`LC-11`).
    pub recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Post-final-state reentrancy guard confirmation (refused unless `true`, `LC-11`).
    pub reentrancy_guard_post_final_state: bool,
    /// Non-zero signature-byte-independent `unsigned_txid` (`32` B on `Base`, `64` B on `ChainPq`, `X33`).
    pub unsigned_txid: Vec<u8>,
}

/// Two-arm boundary constructor return type for [`EntitlementTransitionRecordView::try_new`].
pub type EntitlementTransitionRecordViewTryNewReturn =
    Result<EntitlementTransitionRecordView, ChainLedgerViewError>;

/// Delivery-only reentrancy-guarded `T3` entitlement transition settlement record (`LC-02`, `LC-05`, `LC-11`, `BS29`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementTransitionRecordView {
    pub(super) settlement_reference: SettlementReference,
    pub(super) transition_kind: EntitlementTransitionKind,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) bound_asset_root: MerkleRoot,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) source_entitlement_id: EntitlementId,
    pub(super) target_entitlement_id: EntitlementId,
    pub(super) previous_interval: Option<IntervalIndex>,
    pub(super) new_interval: IntervalIndex,
    pub(super) previous_holder: Option<PrincipalId>,
    pub(super) new_holder: PrincipalId,
    pub(super) explicit_intent_nonce: IntentNonce,
    pub(super) statement_version: DeliveryStatementVersion,
    pub(super) verifier_form: VerifierForm,
    pub(super) recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) reentrancy_guard_post_final_state: bool,
    pub(super) unsigned_txid: Vec<u8>,
}

/// Constructor parameters for [`GrantRequestRecordView::try_new`] (`LC-12`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GrantRequestRecordViewConstructorParams {
    /// Requesting account principal.
    pub requester_principal: PrincipalId,
    /// Target asset Merkle root.
    pub asset_root: MerkleRoot,
    /// Current lifecycle status (`OpenZeroAuthority`, `FulfilledBySettledGrant`, `WithdrawnByRequester`).
    pub status: GrantRequestStatus,
    /// Non-zero request creation Unix timestamp in seconds (`>= 1`).
    pub opened_at_unix_seconds: u64,
    /// Close timestamp (`None` when open; `Some(ts >= opened_at_unix_seconds)` when closed).
    pub closed_at_unix_seconds: Option<u64>,
    /// Fulfilling grant entitlement ID (`Some` matching chain width iff `FulfilledBySettledGrant`).
    pub fulfilling_entitlement_id: Option<EntitlementId>,
    /// Decryption authority flag (refused whenever `true` per `LC-12`).
    pub confers_decryption_authority: bool,
}

/// Two-arm boundary constructor return type for [`GrantRequestRecordView::try_new`].
pub type GrantRequestRecordViewTryNewReturn = Result<GrantRequestRecordView, ChainLedgerViewError>;

/// Durable zero-authority registry `Request` record keyed by `(requester_principal, asset_root)` (`LC-12`).
///
/// # Examples
///
/// ```
/// // Covers: LC-12, BRANCH-GRANT-REQUEST-VALID, BRANCH-GRANT-REQUEST-REFUSE-AUTHORITY-OR-PAGINATION-VIOLATION
/// // Contract: GrantRequestRecordView::try_new admits zero-authority open grant requests and refuses confers_decryption_authority == true.
/// // Arrange: ProtocolBytes64 requester PrincipalId, CtMerkle512_4kV1 asset MerkleRoot, and OpenZeroAuthority params with false and true authority flags.
/// // Act: call GrantRequestRecordView::try_new on both parameter sets.
/// // Assert: zero-authority request succeeds while confers_decryption_authority == true fails with OpenGrantRequestCannotAuthorize.
/// use chain_port::ledger_views::{
///     ChainLedgerViewError, GrantRequestRecordView, GrantRequestRecordViewConstructorParams,
///     GrantRequestStatus,
/// };
/// use protocol_products::deployment_identity::{
///     PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let requester = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x31_u8; 64],
///     }),
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let asset_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x32_u8; 64],
/// }).map_err(ChainLedgerViewError::MerkleCommitment)?;
/// let valid_params = GrantRequestRecordViewConstructorParams {
///     requester_principal: requester,
///     asset_root,
///     status: GrantRequestStatus::OpenZeroAuthority,
///     opened_at_unix_seconds: 1_700_000_000,
///     closed_at_unix_seconds: None,
///     fulfilling_entitlement_id: None,
///     confers_decryption_authority: false,
/// };
/// let mut invalid_params = valid_params.clone();
/// invalid_params.confers_decryption_authority = true;
///
/// // Act
/// let valid = GrantRequestRecordView::try_new(valid_params)?;
/// let refused = GrantRequestRecordView::try_new(invalid_params);
///
/// // Assert
/// assert!(!valid.confers_decryption_authority());
/// assert_eq!(refused, Err(ChainLedgerViewError::OpenGrantRequestCannotAuthorize));
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GrantRequestRecordView {
    pub(super) requester_principal: PrincipalId,
    pub(super) asset_root: MerkleRoot,
    pub(super) status: GrantRequestStatus,
    pub(super) opened_at_unix_seconds: u64,
    pub(super) closed_at_unix_seconds: Option<u64>,
    pub(super) fulfilling_entitlement_id: Option<EntitlementId>,
    pub(super) confers_decryption_authority: bool,
}

/// Constructor parameters for [`GrantRequestBatchPageView::try_new`] (`LC-06`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GrantRequestBatchPageViewConstructorParams {
    /// Consensus snapshot reference at which the grant-request page was read.
    pub settlement_reference: SettlementReference,
    /// Zero-based starting page offset.
    pub page_offset: u32,
    /// Total matching grant requests across pages.
    pub total_matching_requests: u32,
    /// Checked next page offset (`Some` when `< total_matching_requests`, `None` at end).
    pub next_page_offset: Option<u32>,
    /// Bounded distinct grant-request records (`0..=MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS`).
    pub requests: Vec<GrantRequestRecordView>,
    /// Optional `< 4 KiB` `Chain_PQ` `CT-JMT-512` state proof (`None` on `Base`).
    pub state_proof: Option<CtJmtStateProofPacket>,
}

/// Two-arm boundary constructor return type for [`GrantRequestBatchPageView::try_new`].
pub type GrantRequestBatchPageViewTryNewReturn =
    Result<GrantRequestBatchPageView, ChainLedgerViewError>;

/// Paginated holder- and requester-readable grant-request page view (`LC-06`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GrantRequestBatchPageView {
    pub(super) settlement_reference: SettlementReference,
    pub(super) page_offset: u32,
    pub(super) total_matching_requests: u32,
    pub(super) next_page_offset: Option<u32>,
    pub(super) requests: Vec<GrantRequestRecordView>,
    pub(super) state_proof: Option<CtJmtStateProofPacket>,
}

/// Constructor parameters for [`AccountDeviceSignerEntry::try_new`] (`LC-13`, `BS29`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountDeviceSignerEntryConstructorParams {
    /// Target chain member (`Base` vs `ChainPq`, refusing classical-only signers on `ChainPq` `BS29`).
    pub chain_identifier: ChainIdentifier,
    /// Closed device signature scheme.
    pub scheme_id: SignatureSchemeId,
    /// `decode_receipt`-validated handshake key commitment matching `scheme_id`.
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Nonzero device-role wire discriminant (`>= 1`).
    pub role_wire_code: u8,
    /// Non-zero `32`-byte device permissions mask.
    pub permissions_mask: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    /// Whether this device holds control-branch account mutation permission (`LC-13`).
    pub has_control_branch_permission: bool,
    /// Post-quantum rotation/migration authority flag (`true` iff `MlDsa87 && has_control_branch_permission`, `X33`).
    pub has_pq_rotation_authority: bool,
    /// Non-zero admission Unix timestamp in seconds (`>= 1`).
    pub admitted_at_unix_seconds: u64,
    /// Optional revocation Unix timestamp (`>= admitted_at_unix_seconds` when `Some`).
    pub revoked_at_unix_seconds: Option<u64>,
}

/// Two-arm boundary constructor return type for [`AccountDeviceSignerEntry::try_new`].
pub type AccountDeviceSignerEntryTryNewReturn =
    Result<AccountDeviceSignerEntry, ChainLedgerViewError>;

/// Device-registry signer entry enforcing `ML-DSA-87`-only post-quantum rotation authority (`LC-13`, `BS29`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, BS29, X33, BRANCH-ACCOUNT-AND-ENVELOPE-KEYS-VALID, BRANCH-ACCOUNT-AND-ENVELOPE-KEYS-REFUSE-ROTATION-POP-OR-PQ-SCHEME-VIOLATION
/// // Contract: AccountDeviceSignerEntry grants post-quantum rotation authority solely to MlDsa87 control-branch signers and refuses Secp256k1 rotation authority or classical signers on Chain_PQ.
/// // Arrange: MlDsa87 HandshakeKeyCommitment on Chain_PQ with control permission, and Secp256k1 HandshakeKeyCommitment on Base claiming has_pq_rotation_authority == true.
/// // Act: call AccountDeviceSignerEntry::try_new on both parameter sets.
/// // Assert: MlDsa87 entry succeeds with is_currently_active() == true and has_pq_rotation_authority() == true, while Secp256k1 rotation authority fails with InvalidPqRotationAuthorityFlag.
/// use chain_port::ledger_views::{
///     AccountDeviceSignerEntry, AccountDeviceSignerEntryConstructorParams, ChainIdentifier,
///     ChainLedgerViewError,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let mldsa_key = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///     form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     view: HandshakeKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x41_u8; 64],
///     },
/// }).map_err(ChainLedgerViewError::KeyCommitment)?;
/// let secp_key = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///     form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
///     view: HandshakeKeyCommitmentView {
///         scheme_id: SignatureSchemeId::Secp256k1,
///         commitment: [0x42_u8; 64],
///     },
/// }).map_err(ChainLedgerViewError::KeyCommitment)?;
///
/// // Act
/// let mldsa_entry = AccountDeviceSignerEntry::try_new(
///     AccountDeviceSignerEntryConstructorParams {
///         chain_identifier: ChainIdentifier::ChainPq,
///         scheme_id: SignatureSchemeId::MlDsa87,
///         handshake_key_commitment: mldsa_key,
///         role_wire_code: 1_u8,
///         permissions_mask: [0xFF_u8; 32],
///         has_control_branch_permission: true,
///         has_pq_rotation_authority: true,
///         admitted_at_unix_seconds: 1_700_000_000,
///         revoked_at_unix_seconds: None,
///     },
/// )?;
/// let secp_refused = AccountDeviceSignerEntry::try_new(
///     AccountDeviceSignerEntryConstructorParams {
///         chain_identifier: ChainIdentifier::Base,
///         scheme_id: SignatureSchemeId::Secp256k1,
///         handshake_key_commitment: secp_key,
///         role_wire_code: 1_u8,
///         permissions_mask: [0xFF_u8; 32],
///         has_control_branch_permission: true,
///         has_pq_rotation_authority: true,
///         admitted_at_unix_seconds: 1_700_000_000,
///         revoked_at_unix_seconds: None,
///     },
/// );
///
/// // Assert
/// assert!(mldsa_entry.is_currently_active());
/// assert!(mldsa_entry.has_pq_rotation_authority());
/// assert_eq!(
///     secp_refused,
///     Err(ChainLedgerViewError::InvalidPqRotationAuthorityFlag {
///         scheme_id: SignatureSchemeId::Secp256k1,
///     })
/// );
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountDeviceSignerEntry {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) scheme_id: SignatureSchemeId,
    pub(super) handshake_key_commitment: HandshakeKeyCommitment,
    pub(super) role_wire_code: u8,
    pub(super) permissions_mask: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    pub(super) has_control_branch_permission: bool,
    pub(super) has_pq_rotation_authority: bool,
    pub(super) admitted_at_unix_seconds: u64,
    pub(super) revoked_at_unix_seconds: Option<u64>,
}

/// Constructor parameters for [`RegisteredEnvelopeKeyRecordView::try_new`] (`LC-01`, `LC-08`, `BS29`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RegisteredEnvelopeKeyRecordViewConstructorParams {
    /// Account principal owning this suite-keyed recipient envelope key.
    pub account_principal: PrincipalId,
    /// Compatibility-suite identifier bound into `public_key`.
    pub compatibility_suite_id: CompatibilitySuiteId,
    /// Recipient-delivery `EnvelopeIdentifier` (`EnvelopeChannelRole::RecipientDelivery`, `LC-08`).
    pub envelope_member: EnvelopeIdentifier,
    /// Envelope algebra matching `envelope_member.envelope_algebra()`.
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// PoP-registered recipient envelope public key (`decode_receipt`-validated).
    pub public_key: EnvelopePublicKeyProduct,
    /// Verified registration PoP form descriptor matching `envelope_member.pop_statement_form()`.
    pub verified_pop_form: PopStatementFormDescriptor,
    /// Non-zero `64`-byte recipient public-key digest.
    pub public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Consensus block height when the envelope key was registered.
    pub registered_at_block_height: u64,
}

/// Two-arm boundary constructor return type for [`RegisteredEnvelopeKeyRecordView::try_new`].
pub type RegisteredEnvelopeKeyRecordViewTryNewReturn =
    Result<RegisteredEnvelopeKeyRecordView, ChainLedgerViewError>;

/// On-chain PoP-verified `EnvelopeKeys` recipient binding for `(account_principal, compatibility_suite_id)` (`LC-01`, `LC-08`, `BS29`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RegisteredEnvelopeKeyRecordView {
    pub(super) account_principal: PrincipalId,
    pub(super) compatibility_suite_id: CompatibilitySuiteId,
    pub(super) envelope_member: EnvelopeIdentifier,
    pub(super) envelope_algebra: EnvelopeAlgebraIdentifier,
    pub(super) public_key: EnvelopePublicKeyProduct,
    pub(super) verified_pop_form: PopStatementFormDescriptor,
    pub(super) public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) registered_at_block_height: u64,
}

/// Constructor parameters for [`ChainAccountStateView::try_new`] (`LC-01`, `LC-08`, `LC-13`, `LC04`, `LC09`, `BS29`, `S43`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainAccountStateViewConstructorParams {
    /// Consensus snapshot reference at which the account record was read.
    pub settlement_reference: SettlementReference,
    /// Account principal (`20` B on `Base`, `64` B on `ChainPq`, `LC04`).
    pub account_principal: PrincipalId,
    /// Primary handshake key commitment (`decode_receipt`-validated).
    pub primary_handshake_key: HandshakeKeyCommitment,
    /// Mandatory `ML-DSA-87` initial or rotation-guarded post-quantum anchor commitment (`X33`).
    pub pq_key_commitment: PqKeyCommitment,
    /// Canonical JCS DID-document anchor (`decode_receipt`-validated).
    pub did_document_anchor: DidDocumentAnchor,
    /// Explicit monotonic next signed intent nonce (`LC-13`, `X33`).
    pub next_intent_nonce: IntentNonce,
    /// Pre-cutover `Base` or imported `HARD` `B_freeze` continuity posture.
    pub b_freeze_continuity: BFreezeContinuityPosture,
    /// Non-empty distinct device signers with at least one active control-branch signer (`1..=MAX_ACCOUNT_DEVICE_SIGNERS`).
    pub device_signers: Vec<AccountDeviceSignerEntry>,
    /// Suite-distinct registered recipient envelope keys (`0..=MAX_ACCOUNT_REGISTERED_ENVELOPE_KEYS`).
    pub registered_envelope_keys: Vec<RegisteredEnvelopeKeyRecordView>,
}

/// Two-arm boundary constructor return type for [`ChainAccountStateView::try_new`].
pub type ChainAccountStateViewTryNewReturn = Result<ChainAccountStateView, ChainLedgerViewError>;

/// Complete on-chain `IdentityAccount` and `Binding` state view (`LC-01`, `LC-08`, `LC-13`, `LC04`, `LC09`, `BS29`, `S43`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainAccountStateView {
    pub(super) settlement_reference: SettlementReference,
    pub(super) account_principal: PrincipalId,
    pub(super) primary_handshake_key: HandshakeKeyCommitment,
    pub(super) pq_key_commitment: PqKeyCommitment,
    pub(super) did_document_anchor: DidDocumentAnchor,
    pub(super) next_intent_nonce: IntentNonce,
    pub(super) b_freeze_continuity: BFreezeContinuityPosture,
    pub(super) device_signers: Vec<AccountDeviceSignerEntry>,
    pub(super) registered_envelope_keys: Vec<RegisteredEnvelopeKeyRecordView>,
}
