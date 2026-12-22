//! Validated non-single-use port value objects, explicit-nonce deduplication identity, and port parameter / observation payload structs for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::capsule_and_key_forms::{SidecarEntryFormDescriptor, SidecarEntryProduct};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardProduct, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, IntentNonce, VoucherNonce};
use protocol_products::key_commitment::{HandshakeKeyCommitment, SignatureSchemeId};
use protocol_products::merkle_commitment::{MerkleRootProduct, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorProduct};

use crate::declaration::{
    ClaimStageOperation, ClaimStagePlanParameters, SidecarMutationPolicy, VerifierKeyStatusPolicy,
};

use super::interface_error::ClaimStagePortValidationError;

/// Constructor parameters for [`ClaimVerifierKeyRecord::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClaimVerifierKeyRecordConstructorParams {
    /// Non-zero `64`-byte on-chain verifier attestation key identifier (`PC-07`).
    pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// On-chain verifier key commitment product.
    pub commitment: HandshakeKeyCommitment,
    /// Declared verifier signature scheme admitted by `commitment.form_descriptor()`.
    pub verifier_scheme: SignatureSchemeId,
    /// Active-within-window verifier key status policy (`PC-07`).
    pub status_policy: VerifierKeyStatusPolicy,
    /// Inclusive start of verifier-key validity window in Unix seconds (`>= 1`).
    pub valid_from_unix_seconds: u64,
    /// Inclusive end of verifier-key validity window in Unix seconds (`> valid_from_unix_seconds`).
    pub valid_until_unix_seconds: u64,
}

/// Two-arm boundary admission return alias for [`ClaimVerifierKeyRecord::try_new`].
pub type ClaimVerifierKeyRecordReturn =
    Result<ClaimVerifierKeyRecord, ClaimStagePortValidationError>;

/// Validated on-chain verifier attestation key record binding key identifier, key commitment, signature scheme, active status policy, and strictly positive validity window (`PC-07`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClaimVerifierKeyRecord {
    pub(super) verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) commitment: HandshakeKeyCommitment,
    pub(super) verifier_scheme: SignatureSchemeId,
    pub(super) status_policy: VerifierKeyStatusPolicy,
    pub(super) valid_from_unix_seconds: u64,
    pub(super) valid_until_unix_seconds: u64,
}

/// Constructor parameters for [`ClaimVoucherSpendKey::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVoucherSpendKeyConstructorParams {
    /// Non-zero `64`-byte on-chain verifier key identifier.
    pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Explicit non-zero `VoucherNonce` (`>= MIN_VOUCHER_NONCE_VALUE`, `PC-03`, `X33`).
    pub voucher_nonce: VoucherNonce,
}

/// Two-arm boundary admission return alias for [`ClaimVoucherSpendKey::try_new`].
pub type ClaimVoucherSpendKeyReturn = Result<ClaimVoucherSpendKey, ClaimStagePortValidationError>;

/// Signature-byte-free explicit `(verifier_key_id, VoucherNonce)` voucher anti-replay key (`PC-03`, `PC-07`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-07, X33, BRANCH-VOUCHER-SPEND-KEY-VALID
/// // Contract: ClaimVoucherSpendKey::try_new admits non-zero verifier_key_id paired with a validated VoucherNonce and exposes both via const fn readers.
/// // Arrange: non-zero 64-byte verifier_key_id and VoucherNonce(1).
/// // Act: construct ClaimVoucherSpendKey via try_new and read back fields.
/// // Assert: verifier_key_id and voucher_nonce equal the supplied inputs.
/// use claim_stage_port::port::{
///     ClaimStagePortValidationError, ClaimVoucherSpendKey, ClaimVoucherSpendKeyConstructorParams,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::intent_and_voucher_forms::{VoucherNonce, VoucherNonceConstructorParams};
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// // Arrange
/// let verifier_key_id = [0x11_u8; BYTES64_IDENTIFIER_BYTES];
/// let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
///     nonce: 1,
/// })
/// .expect("non-zero voucher nonce is valid");
///
/// // Act
/// let spend_key = ClaimVoucherSpendKey::try_new(ClaimVoucherSpendKeyConstructorParams {
///     verifier_key_id,
///     voucher_nonce,
/// })?;
///
/// // Assert
/// assert_eq!(spend_key.verifier_key_id(), &verifier_key_id);
/// assert_eq!(spend_key.voucher_nonce(), voucher_nonce);
/// # Ok::<(), ClaimStagePortValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVoucherSpendKey {
    pub(super) verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) voucher_nonce: VoucherNonce,
}

/// Constructor parameters for [`ClaimStageDeduplicationIdentity::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageDeduplicationIdentityConstructorParams {
    /// Target claim-stage operation.
    pub operation: ClaimStageOperation,
    /// Settlement `CAIP-2` chain identifier (`Eip155` or `ChainPq`).
    pub caip2_chain_id: Caip2ChainId,
    /// Acting claimant/account principal aligned with `caip2_chain_id.namespace()`.
    pub acting_identity: PrincipalId,
    /// Explicit monotonic signed-intent replay counter (`X33`).
    pub intent_nonce: IntentNonce,
    /// Explicit `(verifier_key_id, voucher_nonce)` spend key required solely when `operation.requires_claim_voucher()` is `true`.
    pub voucher_spend: Option<ClaimVoucherSpendKey>,
}

/// Two-arm boundary admission return alias for [`ClaimStageDeduplicationIdentity::try_new`].
pub type ClaimStageDeduplicationIdentityReturn =
    Result<ClaimStageDeduplicationIdentity, ClaimStagePortValidationError>;

/// Signature-byte-free explicit-nonce deduplication and reconciliation identity keying anti-replay strictly on `IntentNonce` and `(verifier_key_id, VoucherNonce)` with zero First-Finder dependency (`PC-03`, `PC-04`, `PC-07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageDeduplicationIdentity {
    pub(super) operation: ClaimStageOperation,
    pub(super) caip2_chain_id: Caip2ChainId,
    pub(super) acting_identity: PrincipalId,
    pub(super) intent_nonce: IntentNonce,
    pub(super) voucher_spend: Option<ClaimVoucherSpendKey>,
}

/// Constructor parameters for [`ClaimStageEscrowHashCardSlot::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageEscrowHashCardSlotConstructorParams {
    /// Deployment hash-card product wrapper.
    pub hash_card: DeploymentHashCardProduct,
    /// Closed compatibility statement form descriptor.
    pub statement_form: CompatibilityStatementFormDescriptor,
    /// Closed settlement chain-forms identifier.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Closed piece-geometry form descriptor.
    pub geometry_form: PieceGeometryForm,
    /// Closed Option C1 plaintext-root disclosure mode admitted by `hash_card.form_descriptor()`.
    pub plaintext_disclosure: PlaintextRootDisclosureMode,
}

/// Two-arm boundary admission return alias for [`ClaimStageEscrowHashCardSlot::try_new`].
pub type ClaimStageEscrowHashCardSlotReturn =
    Result<ClaimStageEscrowHashCardSlot, ClaimStagePortValidationError>;

/// Validated escrow deployment hash-card slot pairing a [`DeploymentHashCardProduct`] with closed form descriptors so [`crate::declaration::ClaimStageInputFormDescriptor::EscrowHashCard`] is computable without decoding runtime hash-card bytes (`PC-05`, `CD-06`, `LC-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageEscrowHashCardSlot {
    pub(super) hash_card: DeploymentHashCardProduct,
    pub(super) statement_form: CompatibilityStatementFormDescriptor,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) geometry_form: PieceGeometryForm,
    pub(super) plaintext_disclosure: PlaintextRootDisclosureMode,
}

/// Constructor parameters for [`ClaimStageSidecarBundle::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageSidecarBundleConstructorParams {
    /// Target live parameter-set digest bound to this sidecar bundle.
    pub parameter_set_digest: ParameterSetDigest,
    /// Sidecar Merkle root product carrying [`protocol_products::merkle_commitment::MerkleObjectRole::Sidecar`].
    pub sidecar_root: MerkleRootProduct,
    /// Bounded (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`), uniform-form, duplicate-free `DeploymentSidecar` swarm locators.
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Bounded (`1..=MAX_SIDECAR_ENTRIES_PER_BUNDLE`), uniform-form sidecar entry products.
    pub sidecar_entries: Vec<SidecarEntryProduct>,
    /// Declared sidecar mutation policy (`AppendForNewlyLiveSet`, `FullLiveSetCoverage`, or `Unchanged`).
    pub mutation_policy: SidecarMutationPolicy,
}

/// Two-arm boundary admission return alias for [`ClaimStageSidecarBundle::try_new`].
pub type ClaimStageSidecarBundleReturn =
    Result<ClaimStageSidecarBundle, ClaimStagePortValidationError>;

/// Validated bounded zero-re-encryption sidecar bundle projecting [`crate::declaration::ClaimStageInputFormDescriptor::SidecarBundle`] without decoding runtime sidecar bytes (`LC-09`, `PC-05`, `CD-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStageSidecarBundle {
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) sidecar_root: MerkleRootProduct,
    pub(super) sidecar_locators: Vec<SwarmLocatorProduct>,
    pub(super) sidecar_entries: Vec<SidecarEntryProduct>,
    pub(super) mutation_policy: SidecarMutationPolicy,
    pub(super) sidecar_locator_form: SwarmLocatorForm,
    pub(super) sidecar_entry_form: SidecarEntryFormDescriptor,
}

/// Port invocation parameters passed into [`super::IClaimStagePort::invoke`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStagePortParams {
    /// Validated stage plan parameters from the admitted execution plan.
    pub plan_params: ClaimStagePlanParameters,
}

/// Settlement-observation parameters passed into [`super::IClaimStagePort::observe_settlement`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageObservationParams {
    /// Validated stage plan parameters from the admitted execution plan.
    pub plan_params: ClaimStagePlanParameters,
}

/// Settlement-observation payload passed into [`super::IClaimStagePort::observe_settlement`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimStageObservationPayload {
    /// Non-`SagaRun` durable execution idempotency key for the observed stage attempt.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Signature-byte-free explicit-nonce deduplication identity for the observed stage attempt (`X33`).
    pub deduplication_identity: ClaimStageDeduplicationIdentity,
}
