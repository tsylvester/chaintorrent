//! Move-only bounded recovered piece-group key container, overflow error, unconsumed single-use input bundles, and closed form-descriptor summary for [`super`].

use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SingleUsePieceGroupKeyProduct,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct, SingleUseCredentialProduct,
};
use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, SingleUseDeploymentId};
use protocol_products::envelope_and_pop_forms::{WrapCoinsFormDescriptor, WrapCoinsProduct};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, SignedIntentFormDescriptor,
    SignedIntentProduct,
};

/// Move-only boundary constructor parameters for [`BoundedRecoveredPieceGroupKeys::try_new`].
pub struct BoundedRecoveredPieceGroupKeysConstructorParams {
    /// Unconsumed [`SingleUsePieceGroupKeyProduct`] wrappers in caller piece-group submission order.
    pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
}

/// Move-only single-element constructor parameters for infallible [`BoundedRecoveredPieceGroupKeys::from_single`].
pub struct SingleRecoveredPieceGroupKeyParams {
    /// Single unconsumed [`SingleUsePieceGroupKeyProduct`] wrapper.
    pub piece_group_key: SingleUsePieceGroupKeyProduct,
}

/// Two-arm boundary admission return alias for [`BoundedRecoveredPieceGroupKeys::try_new`].
pub type BoundedRecoveredPieceGroupKeysReturn =
    Result<BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysOverflowError>;

/// Move-only bounded container of `0..=MAX_RECOVERED_PIECE_GROUP_KEYS` unconsumed [`SingleUsePieceGroupKeyProduct`] wrappers returned on `PublishSuccessor` pre-effect refusal (`PC-05`, `CD-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PC-05, CD-06, XA-04, BRANCH-RECOVERED-KEYS-EMPTY-AND-SINGLE
/// // Contract: BoundedRecoveredPieceGroupKeys::empty constructs an admitted zero-length bounded container with empty form_descriptors and empty into_vec.
/// // Arrange: call BoundedRecoveredPieceGroupKeys::empty().
/// // Act: inspect len, is_empty, as_slice, form_descriptors, and consume via into_vec.
/// // Assert: len is 0, is_empty is true, as_slice and form_descriptors are empty, and into_vec yields an empty vector.
/// use claim_stage_port::error::BoundedRecoveredPieceGroupKeys;
///
/// // Arrange
/// let keys = BoundedRecoveredPieceGroupKeys::empty();
///
/// // Act
/// let len = keys.len();
/// let empty = keys.is_empty();
/// let slice_len = keys.as_slice().len();
/// let forms = keys.form_descriptors();
/// let recovered = keys.into_vec();
///
/// // Assert
/// assert_eq!(len, 0);
/// assert!(empty);
/// assert_eq!(slice_len, 0);
/// assert!(forms.is_empty());
/// assert!(recovered.is_empty());
/// ```
pub struct BoundedRecoveredPieceGroupKeys {
    pub(super) piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
}

/// Move-only overflow error returned by [`BoundedRecoveredPieceGroupKeys::try_new`] when `piece_group_keys.len() > MAX_RECOVERED_PIECE_GROUP_KEYS`, preserving every moved single-use wrapper for lossless caller recovery.
pub struct BoundedRecoveredPieceGroupKeysOverflowError {
    pub(super) actual_count: usize,
    pub(super) max_count: usize,
    pub(super) unconsumed_piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
}

/// Move-only unconsumed single-use input bundle for `ClaimEscrow` pre-effect refusal (`PC-03`, `PC-06`, `PC-07`, `CD-06`, `X33`).
pub struct ClaimEscrowUnconsumedInputs {
    /// Unconsumed `CT-CLAIM-VOUCHER-V1` claim voucher returned by move.
    pub voucher: ClaimVoucherProduct,
    /// Unconsumed signed claim intent returned by move.
    pub intent: SignedIntentProduct,
    /// Optional unconsumed escrow issuance secret returned by move when handover was requested.
    pub handover_secret: Option<IssuanceSecretProduct>,
}

/// Move-only unconsumed single-use input bundle for `PublishSuccessor` pre-effect refusal (`PC-05`, `CD-06`).
pub struct PublishSuccessorUnconsumedInputs {
    /// Unconsumed signed successor-deployment intent returned by move.
    pub intent: SignedIntentProduct,
    /// Unconsumed single-use successor deployment identifier allocation returned by move.
    pub deployment_id: SingleUseDeploymentId,
    /// Bounded unconsumed piece-group key wrappers in caller submission order.
    pub piece_group_keys: BoundedRecoveredPieceGroupKeys,
}

/// Move-only unconsumed single-use input bundle for `ReplaceCredential` pre-effect refusal (`CD-06`).
pub struct ReplaceCredentialUnconsumedInputs {
    /// Unconsumed signed voluntary-replacement intent returned by move.
    pub intent: SignedIntentProduct,
    /// Unconsumed single-use credential product returned by move.
    pub credential: SingleUseCredentialProduct,
    /// Unconsumed single-use reissue witness returned by move.
    pub witness: ReissueWitnessProduct,
    /// Unconsumed single-use envelope wrap-coins returned by move.
    pub wrap_coins: WrapCoinsProduct,
}

/// Move-only container returning unconsumed single-use claim-stage inputs by move on `ValueRefusal` or `PreEffectFailure`, boxing populated arms so [`super::ClaimStageError`] stays word-sized (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
pub enum ClaimStageUnconsumedInputs {
    /// Zero unconsumed single-use inputs (always used on `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, and non-single-use pre-effect refusals).
    None,
    /// Unconsumed `ClaimEscrow` voucher, signed intent, and optional handover secret.
    ClaimEscrow(Box<ClaimEscrowUnconsumedInputs>),
    /// Unconsumed `SignedIntentProduct` alone (for `AddSidecar` or `RetireParameterSet`).
    SignedIntentOnly(Box<SignedIntentProduct>),
    /// Unconsumed `PublishSuccessor` intent, deployment allocation, and bounded piece-group keys.
    PublishSuccessor(Box<PublishSuccessorUnconsumedInputs>),
    /// Unconsumed `ReplaceCredential` intent, single-use credential, reissue witness, and wrap coins.
    ReplaceCredential(Box<ReplaceCredentialUnconsumedInputs>),
}

/// Closed secret-free form-descriptor projection of [`ClaimStageUnconsumedInputs`] used for production outer equality and diagnostics without reading secret or single-use payload bytes.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-UNCONSUMED-INPUTS-FORM-SUMMARY-NONE
/// // Contract: ClaimStageUnconsumedInputs::None projects to ClaimStageUnconsumedInputForm::None with is_empty() == true and recovered_count() == 0.
/// // Arrange: ClaimStageUnconsumedInputs::None.
/// // Act: inspect form_summary, ClaimStageUnconsumedInputForm::from_unconsumed_inputs, is_empty, and recovered_count.
/// // Assert: both form projections equal ClaimStageUnconsumedInputForm::None, is_empty is true on both, and recovered_count is 0.
/// use claim_stage_port::error::{ClaimStageUnconsumedInputForm, ClaimStageUnconsumedInputs};
///
/// // Arrange
/// let inputs = ClaimStageUnconsumedInputs::None;
///
/// // Act
/// let summary = inputs.form_summary();
/// let projected = ClaimStageUnconsumedInputForm::from_unconsumed_inputs(&inputs);
///
/// // Assert
/// assert_eq!(summary, ClaimStageUnconsumedInputForm::None);
/// assert_eq!(projected, ClaimStageUnconsumedInputForm::None);
/// assert!(inputs.is_empty());
/// assert!(summary.is_empty());
/// assert_eq!(inputs.recovered_count(), 0);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageUnconsumedInputForm {
    /// Zero unconsumed single-use inputs.
    None,
    /// Form descriptors of an unconsumed `ClaimEscrow` bundle.
    ClaimEscrow {
        /// Closed form descriptor of the unconsumed `CT-CLAIM-VOUCHER-V1` voucher.
        voucher_form: ClaimVoucherFormDescriptor,
        /// Closed form descriptor of the unconsumed signed intent.
        intent_form: SignedIntentFormDescriptor,
        /// Optional closed form descriptor of the unconsumed escrow issuance secret.
        handover_secret_form: Option<IssuanceSecretFormDescriptor>,
    },
    /// Form descriptor of an unconsumed signed intent alone.
    SignedIntentOnly {
        /// Closed form descriptor of the unconsumed signed intent.
        intent_form: SignedIntentFormDescriptor,
    },
    /// Form descriptors of an unconsumed `PublishSuccessor` bundle (preserving piece-group submission order and permitting repeated descriptors across distinct groups).
    PublishSuccessor {
        /// Closed form descriptor of the unconsumed signed intent.
        intent_form: SignedIntentFormDescriptor,
        /// Closed form descriptor of the unconsumed deployment-ID allocation.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Ordered closed form descriptors of the unconsumed piece-group keys.
        piece_group_key_forms: Vec<PieceGroupKeyFormDescriptor>,
    },
    /// Form descriptors of an unconsumed `ReplaceCredential` bundle.
    ReplaceCredential {
        /// Closed form descriptor of the unconsumed signed intent.
        intent_form: SignedIntentFormDescriptor,
        /// Closed form descriptor of the unconsumed single-use credential.
        credential_form: CredentialProductFormDescriptor,
        /// Closed form descriptor of the unconsumed reissue witness.
        witness_form: ReissueWitnessFormDescriptor,
        /// Closed form descriptor of the unconsumed wrap coins.
        wrap_coins_form: WrapCoinsFormDescriptor,
    },
}
