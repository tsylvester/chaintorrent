//! Move-only bounded/non-empty recovered single-use collections, validated non-empty unconsumed-inputs parameters, parts, secret-free summary, and [`FirstFinderStageUnconsumedInputs`] for [`super`].

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SingleUseEncapsulatedKeyProduct,
    SingleUsePieceGroupKeyProduct,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProduct, ReissueWitnessFormDescriptor,
    ReissueWitnessProduct,
};
use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, SingleUseDeploymentId};
use protocol_products::envelope_and_pop_forms::{WrapCoinsFormDescriptor, WrapCoinsProduct};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};

use super::interface_refusal::FirstFinderStageErrorValidationError;

/// Boundary constructor parameters for [`BoundedRecoveredPieceGroupKeys::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct BoundedRecoveredPieceGroupKeysConstructorParams {
    /// Caller-ordered move-only piece-group keys bounded to `0..=MAX_RECOVERED_PIECE_GROUP_KEYS`.
    pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
}

/// Two-arm boundary constructor return alias for [`BoundedRecoveredPieceGroupKeys::try_new`].
pub type BoundedRecoveredPieceGroupKeysReturn =
    Result<BoundedRecoveredPieceGroupKeys, FirstFinderStageErrorValidationError>;

/// Move-only bounded (`0..=MAX_RECOVERED_PIECE_GROUP_KEYS`) recovered piece-group key collection preserving submission order (`FF-04`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct BoundedRecoveredPieceGroupKeys {
    pub(super) piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
}

/// Boundary constructor parameters for [`NonEmptyRecoveredPieceGroupKeys::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NonEmptyRecoveredPieceGroupKeysConstructorParams {
    /// Caller-ordered non-empty move-only piece-group keys bounded to `1..=MAX_RECOVERED_PIECE_GROUP_KEYS`.
    pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
}

/// Two-arm boundary constructor return alias for [`NonEmptyRecoveredPieceGroupKeys::try_new`].
pub type NonEmptyRecoveredPieceGroupKeysReturn =
    Result<NonEmptyRecoveredPieceGroupKeys, FirstFinderStageErrorValidationError>;

/// Infallible single-element constructor parameters for [`NonEmptyRecoveredPieceGroupKeys::from_single`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleRecoveredPieceGroupKeyParams {
    /// Single move-only unconsumed piece-group key product.
    pub piece_group_key: SingleUsePieceGroupKeyProduct,
}

/// Move-only non-empty (`1..=MAX_RECOVERED_PIECE_GROUP_KEYS`) recovered piece-group key collection preserving submission order (`FF-04`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NonEmptyRecoveredPieceGroupKeys {
    pub(super) piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
}

/// Closed consuming narrowing sum returned by [`BoundedRecoveredPieceGroupKeys::into_non_empty`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum BoundedRecoveredPieceGroupKeysNarrowing {
    /// Collection held zero piece-group keys.
    Vacant,
    /// Collection held at least one piece-group key, narrowed to [`NonEmptyRecoveredPieceGroupKeys`].
    Populated(NonEmptyRecoveredPieceGroupKeys),
}

/// Boundary constructor parameters for [`BoundedRecoveredEncapsulatedKeys::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct BoundedRecoveredEncapsulatedKeysConstructorParams {
    /// Caller-ordered move-only encapsulated keys bounded to `0..=MAX_RECOVERED_ENCAPSULATED_KEYS`.
    pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>,
}

/// Two-arm boundary constructor return alias for [`BoundedRecoveredEncapsulatedKeys::try_new`].
pub type BoundedRecoveredEncapsulatedKeysReturn =
    Result<BoundedRecoveredEncapsulatedKeys, FirstFinderStageErrorValidationError>;

/// Move-only bounded (`0..=MAX_RECOVERED_ENCAPSULATED_KEYS`) recovered encapsulated-key collection preserving submission order (`FF-04`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct BoundedRecoveredEncapsulatedKeys {
    pub(super) encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>,
}

/// Boundary constructor parameters for [`NonEmptyRecoveredEncapsulatedKeys::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NonEmptyRecoveredEncapsulatedKeysConstructorParams {
    /// Caller-ordered non-empty move-only encapsulated keys bounded to `1..=MAX_RECOVERED_ENCAPSULATED_KEYS`.
    pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>,
}

/// Two-arm boundary constructor return alias for [`NonEmptyRecoveredEncapsulatedKeys::try_new`].
pub type NonEmptyRecoveredEncapsulatedKeysReturn =
    Result<NonEmptyRecoveredEncapsulatedKeys, FirstFinderStageErrorValidationError>;

/// Infallible single-element constructor parameters for [`NonEmptyRecoveredEncapsulatedKeys::from_single`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleRecoveredEncapsulatedKeyParams {
    /// Single move-only unconsumed encapsulated-key product.
    pub encapsulated_key: SingleUseEncapsulatedKeyProduct,
}

/// Move-only non-empty (`1..=MAX_RECOVERED_ENCAPSULATED_KEYS`) recovered encapsulated-key collection preserving submission order (`FF-04`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NonEmptyRecoveredEncapsulatedKeys {
    pub(super) encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>,
}

/// Closed consuming narrowing sum returned by [`BoundedRecoveredEncapsulatedKeys::into_non_empty`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum BoundedRecoveredEncapsulatedKeysNarrowing {
    /// Collection held zero encapsulated keys.
    Vacant,
    /// Collection held at least one encapsulated key, narrowed to [`NonEmptyRecoveredEncapsulatedKeys`].
    Populated(NonEmptyRecoveredEncapsulatedKeys),
}

/// Boundary constructor parameters for [`BoundedRecoveredSignedIntents::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct BoundedRecoveredSignedIntentsConstructorParams {
    /// Caller-ordered move-only signed intents bounded to `0..=MAX_RECOVERED_SIGNED_INTENTS`.
    pub signed_intents: Vec<SignedIntentProduct>,
}

/// Two-arm boundary constructor return alias for [`BoundedRecoveredSignedIntents::try_new`].
pub type BoundedRecoveredSignedIntentsReturn =
    Result<BoundedRecoveredSignedIntents, FirstFinderStageErrorValidationError>;

/// Move-only bounded (`0..=MAX_RECOVERED_SIGNED_INTENTS`) recovered signed-intent collection preserving submission order (`FF-05`, `FF-07`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct BoundedRecoveredSignedIntents {
    pub(super) signed_intents: Vec<SignedIntentProduct>,
}

/// Boundary constructor parameters for [`NonEmptyRecoveredSignedIntents::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NonEmptyRecoveredSignedIntentsConstructorParams {
    /// Caller-ordered non-empty move-only signed intents bounded to `1..=MAX_RECOVERED_SIGNED_INTENTS`.
    pub signed_intents: Vec<SignedIntentProduct>,
}

/// Two-arm boundary constructor return alias for [`NonEmptyRecoveredSignedIntents::try_new`].
pub type NonEmptyRecoveredSignedIntentsReturn =
    Result<NonEmptyRecoveredSignedIntents, FirstFinderStageErrorValidationError>;

/// Infallible single-element constructor parameters for [`NonEmptyRecoveredSignedIntents::from_single`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleRecoveredSignedIntentParams {
    /// Single move-only unconsumed signed-intent product.
    pub signed_intent: SignedIntentProduct,
}

/// Move-only non-empty (`1..=MAX_RECOVERED_SIGNED_INTENTS`) recovered signed-intent collection preserving submission order (`FF-05`, `FF-07`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct NonEmptyRecoveredSignedIntents {
    pub(super) signed_intents: Vec<SignedIntentProduct>,
}

/// Closed consuming narrowing sum returned by [`BoundedRecoveredSignedIntents::into_non_empty`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum BoundedRecoveredSignedIntentsNarrowing {
    /// Collection held zero signed intents.
    Vacant,
    /// Collection held at least one signed intent, narrowed to [`NonEmptyRecoveredSignedIntents`].
    Populated(NonEmptyRecoveredSignedIntents),
}

/// Move-only validated payload whose leading required single-use input is `deployment_id_allocation` (`FF-04`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DeploymentIdAllocationUnconsumedInputs {
    /// Required unconsumed registry-assigned single-use deployment ID allocation (`FF-04`).
    pub deployment_id_allocation: SingleUseDeploymentId,
    /// Optional unconsumed payload cipher IV single-use wrapper (`FF-04`, `CR-05`).
    pub payload_cipher_iv: Option<SingleUseWrapper>,
    /// Optional unconsumed escrow issuance secret product (`FF-04`, `FF-06`, `CR-05`).
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional unconsumed self-grant mint reissue witness (`FF-07`).
    pub mint_reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional unconsumed self-grant wrap coins (`FF-07`, `CR-05`).
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Bounded caller-ordered recovered piece-group keys.
    pub piece_group_keys: BoundedRecoveredPieceGroupKeys,
    /// Bounded caller-ordered recovered encapsulated keys.
    pub encapsulated_keys: BoundedRecoveredEncapsulatedKeys,
    /// Bounded caller-ordered recovered signed intents.
    pub signed_intents: BoundedRecoveredSignedIntents,
}

/// Move-only validated payload whose leading required single-use input is `payload_cipher_iv` (`FF-04`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PayloadCipherIvUnconsumedInputs {
    /// Required unconsumed payload cipher IV single-use wrapper (`FF-04`, `CR-05`).
    pub payload_cipher_iv: SingleUseWrapper,
    /// Optional unconsumed escrow issuance secret product (`FF-04`, `FF-06`, `CR-05`).
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional unconsumed self-grant mint reissue witness (`FF-07`).
    pub mint_reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional unconsumed self-grant wrap coins (`FF-07`, `CR-05`).
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Bounded caller-ordered recovered piece-group keys.
    pub piece_group_keys: BoundedRecoveredPieceGroupKeys,
    /// Bounded caller-ordered recovered encapsulated keys.
    pub encapsulated_keys: BoundedRecoveredEncapsulatedKeys,
    /// Bounded caller-ordered recovered signed intents.
    pub signed_intents: BoundedRecoveredSignedIntents,
}

/// Move-only validated payload whose leading required single-use input is `issuance_secret` (`FF-04`, `FF-06`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IssuanceSecretUnconsumedInputs {
    /// Required unconsumed escrow issuance secret product (`FF-04`, `FF-06`, `CR-05`).
    pub issuance_secret: IssuanceSecretProduct,
    /// Optional unconsumed self-grant mint reissue witness (`FF-07`).
    pub mint_reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional unconsumed self-grant wrap coins (`FF-07`, `CR-05`).
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Bounded caller-ordered recovered piece-group keys.
    pub piece_group_keys: BoundedRecoveredPieceGroupKeys,
    /// Bounded caller-ordered recovered encapsulated keys.
    pub encapsulated_keys: BoundedRecoveredEncapsulatedKeys,
    /// Bounded caller-ordered recovered signed intents.
    pub signed_intents: BoundedRecoveredSignedIntents,
}

/// Move-only validated payload whose leading required single-use input is `mint_reissue_witness` (`FF-07`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct MintReissueWitnessUnconsumedInputs {
    /// Required unconsumed self-grant mint reissue witness (`FF-07`).
    pub mint_reissue_witness: ReissueWitnessProduct,
    /// Optional unconsumed self-grant wrap coins (`FF-07`, `CR-05`).
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Bounded caller-ordered recovered piece-group keys.
    pub piece_group_keys: BoundedRecoveredPieceGroupKeys,
    /// Bounded caller-ordered recovered encapsulated keys.
    pub encapsulated_keys: BoundedRecoveredEncapsulatedKeys,
    /// Bounded caller-ordered recovered signed intents.
    pub signed_intents: BoundedRecoveredSignedIntents,
}

/// Move-only validated payload whose leading required single-use input is `self_grant_wrap_coins` (`FF-07`, `CR-05`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SelfGrantWrapCoinsUnconsumedInputs {
    /// Required unconsumed self-grant wrap coins (`FF-07`, `CR-05`).
    pub self_grant_wrap_coins: WrapCoinsProduct,
    /// Bounded caller-ordered recovered piece-group keys.
    pub piece_group_keys: BoundedRecoveredPieceGroupKeys,
    /// Bounded caller-ordered recovered encapsulated keys.
    pub encapsulated_keys: BoundedRecoveredEncapsulatedKeys,
    /// Bounded caller-ordered recovered signed intents.
    pub signed_intents: BoundedRecoveredSignedIntents,
}

/// Closed move-only validated sum fixing the first present recovery slot in canonical order so empty and oversized bundles are unrepresentable.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum FirstFinderValidatedUnconsumedInputsParams {
    /// First present single-use input is `deployment_id_allocation` (boxed to avoid stack inflation).
    DeploymentIdAllocation(Box<DeploymentIdAllocationUnconsumedInputs>),
    /// First present single-use input is `payload_cipher_iv` (boxed to avoid stack inflation).
    PayloadCipherIv(Box<PayloadCipherIvUnconsumedInputs>),
    /// First present single-use input is `issuance_secret` (boxed to avoid stack inflation).
    IssuanceSecret(Box<IssuanceSecretUnconsumedInputs>),
    /// First present single-use input is `mint_reissue_witness` (boxed to avoid stack inflation).
    MintReissueWitness(Box<MintReissueWitnessUnconsumedInputs>),
    /// First present single-use input is `self_grant_wrap_coins` (boxed to avoid stack inflation).
    SelfGrantWrapCoins(Box<SelfGrantWrapCoinsUnconsumedInputs>),
    /// First present single-use input is in non-empty `piece_group_keys`.
    PieceGroupKeys {
        /// Non-empty bounded caller-ordered recovered piece-group keys.
        piece_group_keys: NonEmptyRecoveredPieceGroupKeys,
        /// Bounded caller-ordered recovered encapsulated keys.
        encapsulated_keys: BoundedRecoveredEncapsulatedKeys,
        /// Bounded caller-ordered recovered signed intents.
        signed_intents: BoundedRecoveredSignedIntents,
    },
    /// First present single-use input is in non-empty `encapsulated_keys`.
    EncapsulatedKeys {
        /// Non-empty bounded caller-ordered recovered encapsulated keys.
        encapsulated_keys: NonEmptyRecoveredEncapsulatedKeys,
        /// Bounded caller-ordered recovered signed intents.
        signed_intents: BoundedRecoveredSignedIntents,
    },
    /// First present single-use input is in non-empty `signed_intents`.
    SignedIntents {
        /// Non-empty bounded caller-ordered recovered signed intents.
        signed_intents: NonEmptyRecoveredSignedIntents,
    },
}

/// Boundary constructor parameters for [`FirstFinderStageUnconsumedInputs::try_new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirstFinderStageUnconsumedInputsConstructorParams {
    /// Optional unconsumed registry-assigned single-use deployment ID allocation (`FF-04`).
    pub deployment_id_allocation: Option<SingleUseDeploymentId>,
    /// Optional unconsumed payload cipher IV single-use wrapper (`FF-04`, `CR-05`).
    pub payload_cipher_iv: Option<SingleUseWrapper>,
    /// Optional unconsumed escrow issuance secret product (`FF-04`, `FF-06`, `CR-05`).
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional unconsumed self-grant mint reissue witness (`FF-07`).
    pub mint_reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional unconsumed self-grant wrap coins (`FF-07`, `CR-05`).
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Caller-ordered unconsumed piece-group keys (`0..=MAX_RECOVERED_PIECE_GROUP_KEYS`).
    pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
    /// Caller-ordered unconsumed encapsulated keys (`0..=MAX_RECOVERED_ENCAPSULATED_KEYS`).
    pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>,
    /// Caller-ordered unconsumed signed intents (`0..=MAX_RECOVERED_SIGNED_INTENTS`).
    pub signed_intents: Vec<SignedIntentProduct>,
}

/// Two-arm boundary constructor return alias for [`FirstFinderStageUnconsumedInputs::try_new`].
pub type FirstFinderStageUnconsumedInputsReturn =
    Result<FirstFinderStageUnconsumedInputs, FirstFinderStageErrorValidationError>;

/// Named destructuring record returned by [`FirstFinderStageUnconsumedInputs::into_parts`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirstFinderStageUnconsumedInputsParts {
    /// Recovered registry-assigned single-use deployment ID allocation (`FF-04`).
    pub deployment_id_allocation: Option<SingleUseDeploymentId>,
    /// Recovered payload cipher IV single-use wrapper (`FF-04`, `CR-05`).
    pub payload_cipher_iv: Option<SingleUseWrapper>,
    /// Recovered escrow issuance secret product (`FF-04`, `FF-06`, `CR-05`).
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Recovered self-grant mint reissue witness (`FF-07`).
    pub mint_reissue_witness: Option<ReissueWitnessProduct>,
    /// Recovered self-grant wrap coins (`FF-07`, `CR-05`).
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Caller-ordered recovered piece-group keys.
    pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
    /// Caller-ordered recovered encapsulated keys.
    pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>,
    /// Caller-ordered recovered signed intents.
    pub signed_intents: Vec<SignedIntentProduct>,
}

/// Secret-free form-descriptor projection of [`FirstFinderStageUnconsumedInputs`] omitting all raw secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageUnconsumedInputsSummary {
    /// Form descriptor of the recovered single-use deployment ID allocation, if present.
    pub deployment_id_allocation: Option<DeploymentIdFormDescriptor>,
    /// Form descriptor of the recovered payload cipher IV wrapper, if present.
    pub payload_cipher_iv: Option<SingleUseFormDescriptor>,
    /// Form descriptor of the recovered escrow issuance secret, if present.
    pub issuance_secret: Option<IssuanceSecretFormDescriptor>,
    /// Form descriptor of the recovered self-grant mint reissue witness, if present.
    pub mint_reissue_witness: Option<ReissueWitnessFormDescriptor>,
    /// Form descriptor of the recovered self-grant wrap coins, if present.
    pub self_grant_wrap_coins: Option<WrapCoinsFormDescriptor>,
    /// Caller-ordered form descriptors of recovered piece-group keys.
    pub piece_group_keys: Vec<PieceGroupKeyFormDescriptor>,
    /// Caller-ordered form descriptors of recovered encapsulated keys.
    pub encapsulated_keys: Vec<EncapsulatedKeyFormDescriptor>,
    /// Caller-ordered form descriptors of recovered signed intents.
    pub signed_intents: Vec<SignedIntentFormDescriptor>,
}

/// Move-only pre-effect single-use recovery bundle holding at least one unconsumed First Finder single-use input behind a uniquely owned `Box` (`FF-04` to `FF-07`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: FF-04, FF-05, FF-06, FF-07, CR-05, BRANCH-UNCONSUMED-INPUTS-VALID-AND-FROM-VALIDATED, BRANCH-UNCONSUMED-INPUTS-SUMMARY-AND-EXTRACT
/// // Contract: FirstFinderStageUnconsumedInputs stores unconsumed single-use inputs by move, exposes a secret-free form-descriptor summary and total_count, and transfers ownership back via into_parts.
/// // Arrange: a validated SingleUseDeploymentId passed through FirstFinderStageUnconsumedInputs::try_new.
/// // Act: inspect summary(), total_count(), Display formatting, and destructure via into_parts().
/// // Assert: summary records CanonicalBytes64 with total_count == 1, Display omits secret bytes, and into_parts returns the deployment allocation by move.
/// use first_finder_stage_port::error::{
///     FirstFinderStageUnconsumedInputs, FirstFinderStageUnconsumedInputsConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView,
///     SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
/// };
///
/// // Arrange
/// let allocation = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x5A_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let bundle = FirstFinderStageUnconsumedInputs::try_new(
///     FirstFinderStageUnconsumedInputsConstructorParams {
///         deployment_id_allocation: Some(allocation),
///         payload_cipher_iv: None,
///         issuance_secret: None,
///         mint_reissue_witness: None,
///         self_grant_wrap_coins: None,
///         piece_group_keys: Vec::new(),
///         encapsulated_keys: Vec::new(),
///         signed_intents: Vec::new(),
///     },
/// )?;
///
/// // Act
/// let summary = bundle.summary();
/// let count = bundle.total_count();
/// let rendered = format!("{bundle}");
/// let parts = bundle.into_parts();
///
/// // Assert
/// assert_eq!(
///     summary.deployment_id_allocation,
///     Some(DeploymentIdFormDescriptor::CanonicalBytes64)
/// );
/// assert_eq!(summary.total_count(), 1);
/// assert_eq!(count, 1);
/// assert!(rendered.contains("CanonicalBytes64"));
/// assert!(parts.deployment_id_allocation.is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct FirstFinderStageUnconsumedInputs {
    pub(super) inner: Box<FirstFinderStageUnconsumedInputsParts>,
}
