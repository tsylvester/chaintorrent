//! Move-only [`BoundedRecoveredPieceGroupKeys`], [`BoundedRecoveredPieceGroupKeysOverflowError`], [`ClaimStageUnconsumedInputs`], and [`ClaimStageUnconsumedInputForm`] implementations, form-descriptor-only formatting, and `test-support` constant-time equality for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SingleUsePieceGroupKeyProduct,
};

#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use super::interface_identifiers::MAX_RECOVERED_PIECE_GROUP_KEYS;
use super::interface_inputs::{
    BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysConstructorParams,
    BoundedRecoveredPieceGroupKeysOverflowError, BoundedRecoveredPieceGroupKeysReturn,
    ClaimEscrowUnconsumedInputs, ClaimStageUnconsumedInputForm, ClaimStageUnconsumedInputs,
    PublishSuccessorUnconsumedInputs, ReplaceCredentialUnconsumedInputs,
    SingleRecoveredPieceGroupKeyParams,
};

fn project_piece_group_key_forms(
    keys: &[SingleUsePieceGroupKeyProduct],
) -> Vec<PieceGroupKeyFormDescriptor> {
    keys.iter()
        .map(SingleUsePieceGroupKeyProduct::form_descriptor)
        .collect()
}

impl BoundedRecoveredPieceGroupKeys {
    /// Admits `0..=MAX_RECOVERED_PIECE_GROUP_KEYS` unconsumed [`SingleUsePieceGroupKeyProduct`] wrappers into bounded custody, or returns every moved wrapper intact inside [`BoundedRecoveredPieceGroupKeysOverflowError`].
    pub fn try_new(
        params: BoundedRecoveredPieceGroupKeysConstructorParams,
    ) -> BoundedRecoveredPieceGroupKeysReturn {
        let actual_count = params.piece_group_keys.len();
        if actual_count > MAX_RECOVERED_PIECE_GROUP_KEYS {
            return Err(BoundedRecoveredPieceGroupKeysOverflowError {
                actual_count,
                max_count: MAX_RECOVERED_PIECE_GROUP_KEYS,
                unconsumed_piece_group_keys: params.piece_group_keys,
            });
        }
        Ok(Self {
            piece_group_keys: params.piece_group_keys,
        })
    }

    /// Infallibly constructs an empty `0`-key [`BoundedRecoveredPieceGroupKeys`] container.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            piece_group_keys: Vec::new(),
        }
    }

    /// Infallibly constructs a `1`-key [`BoundedRecoveredPieceGroupKeys`] container from [`SingleRecoveredPieceGroupKeyParams`].
    #[must_use]
    pub fn from_single(params: SingleRecoveredPieceGroupKeyParams) -> Self {
        Self {
            piece_group_keys: vec![params.piece_group_key],
        }
    }

    /// Returns the number of held unconsumed piece-group key wrappers (`0..=MAX_RECOVERED_PIECE_GROUP_KEYS`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.piece_group_keys.len()
    }

    /// Returns `true` when zero unconsumed piece-group key wrappers are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.piece_group_keys.is_empty()
    }

    /// Borrows the held unconsumed [`SingleUsePieceGroupKeyProduct`] slice in caller submission order.
    #[must_use]
    pub fn as_slice(&self) -> &[SingleUsePieceGroupKeyProduct] {
        &self.piece_group_keys
    }

    /// Projects the closed [`PieceGroupKeyFormDescriptor`] of every held wrapper in caller piece-group submission order (permitting repeated descriptors across distinct piece groups) without reading secret bytes.
    #[must_use]
    pub fn form_descriptors(&self) -> Vec<PieceGroupKeyFormDescriptor> {
        project_piece_group_key_forms(&self.piece_group_keys)
    }

    /// Consumes `self` by value and returns the intact [`SingleUsePieceGroupKeyProduct`] vector by move.
    #[must_use]
    pub fn into_vec(self) -> Vec<SingleUsePieceGroupKeyProduct> {
        self.piece_group_keys
    }
}

impl Debug for BoundedRecoveredPieceGroupKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedRecoveredPieceGroupKeys")
            .field("count", &self.piece_group_keys.len())
            .field("form_descriptors", &self.form_descriptors())
            .finish()
    }
}

impl Display for BoundedRecoveredPieceGroupKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BoundedRecoveredPieceGroupKeys(count={}, forms={:?})",
            self.piece_group_keys.len(),
            self.form_descriptors()
        )
    }
}

impl BoundedRecoveredPieceGroupKeysOverflowError {
    /// Returns the rejected piece-group key count (`> MAX_RECOVERED_PIECE_GROUP_KEYS`).
    #[must_use]
    pub const fn actual_count(&self) -> usize {
        self.actual_count
    }

    /// Returns the inclusive recovery bound (`MAX_RECOVERED_PIECE_GROUP_KEYS`).
    #[must_use]
    pub const fn max_count(&self) -> usize {
        self.max_count
    }

    /// Projects the closed [`PieceGroupKeyFormDescriptor`] of every preserved wrapper in caller piece-group submission order without reading secret bytes.
    #[must_use]
    pub fn form_descriptors(&self) -> Vec<PieceGroupKeyFormDescriptor> {
        project_piece_group_key_forms(&self.unconsumed_piece_group_keys)
    }

    /// Consumes this overflow error by value and returns every moved [`SingleUsePieceGroupKeyProduct`] wrapper intact.
    #[must_use]
    pub fn into_unconsumed_piece_group_keys(self) -> Vec<SingleUsePieceGroupKeyProduct> {
        self.unconsumed_piece_group_keys
    }
}

impl PartialEq for BoundedRecoveredPieceGroupKeysOverflowError {
    fn eq(&self, other: &Self) -> bool {
        self.actual_count == other.actual_count
            && self.max_count == other.max_count
            && self.form_descriptors() == other.form_descriptors()
    }
}

impl Eq for BoundedRecoveredPieceGroupKeysOverflowError {}

impl Debug for BoundedRecoveredPieceGroupKeysOverflowError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedRecoveredPieceGroupKeysOverflowError")
            .field("actual_count", &self.actual_count)
            .field("max_count", &self.max_count)
            .field("form_descriptors", &self.form_descriptors())
            .finish()
    }
}

impl Display for BoundedRecoveredPieceGroupKeysOverflowError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "recovered piece-group key count {} exceeds maximum {} (forms={:?})",
            self.actual_count,
            self.max_count,
            self.form_descriptors()
        )
    }
}

impl Error for BoundedRecoveredPieceGroupKeysOverflowError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for ClaimEscrowUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimEscrowUnconsumedInputs")
            .field("voucher_form", &self.voucher.form_descriptor())
            .field("intent_form", &self.intent.form_descriptor())
            .field(
                "handover_secret_form",
                &self.handover_secret.as_ref().map(
                    protocol_products::credential_forms::IssuanceSecretProduct::form_descriptor,
                ),
            )
            .finish()
    }
}

impl Display for ClaimEscrowUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClaimEscrowUnconsumedInputs(voucher_form={:?}, intent_form={:?}, handover_secret_form={:?})",
            self.voucher.form_descriptor(),
            self.intent.form_descriptor(),
            self.handover_secret
                .as_ref()
                .map(protocol_products::credential_forms::IssuanceSecretProduct::form_descriptor)
        )
    }
}

impl Debug for PublishSuccessorUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishSuccessorUnconsumedInputs")
            .field("intent_form", &self.intent.form_descriptor())
            .field("deployment_id_form", &self.deployment_id.form_descriptor())
            .field(
                "piece_group_key_forms",
                &self.piece_group_keys.form_descriptors(),
            )
            .finish()
    }
}

impl Display for PublishSuccessorUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublishSuccessorUnconsumedInputs(intent_form={:?}, deployment_id_form={:?}, piece_group_key_forms={:?})",
            self.intent.form_descriptor(),
            self.deployment_id.form_descriptor(),
            self.piece_group_keys.form_descriptors()
        )
    }
}

impl Debug for ReplaceCredentialUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplaceCredentialUnconsumedInputs")
            .field("intent_form", &self.intent.form_descriptor())
            .field("credential_form", &self.credential.form_descriptor())
            .field("witness_form", &self.witness.form_descriptor())
            .field("wrap_coins_form", &self.wrap_coins.form_descriptor())
            .finish()
    }
}

impl Display for ReplaceCredentialUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReplaceCredentialUnconsumedInputs(intent_form={:?}, credential_form={:?}, witness_form={:?}, wrap_coins_form={:?})",
            self.intent.form_descriptor(),
            self.credential.form_descriptor(),
            self.witness.form_descriptor(),
            self.wrap_coins.form_descriptor()
        )
    }
}

impl ClaimStageUnconsumedInputs {
    /// Projects this move-only single-use bundle onto its closed secret-free [`ClaimStageUnconsumedInputForm`] summary.
    #[must_use]
    pub fn form_summary(&self) -> ClaimStageUnconsumedInputForm {
        ClaimStageUnconsumedInputForm::from_unconsumed_inputs(self)
    }

    /// Returns `true` solely on [`ClaimStageUnconsumedInputs::None`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        match self {
            Self::None => true,
            Self::ClaimEscrow(_)
            | Self::SignedIntentOnly(_)
            | Self::PublishSuccessor(_)
            | Self::ReplaceCredential(_) => false,
        }
    }

    /// Returns the total number of recovered single-use wrappers carried by `self` using explicit saturating arithmetic (`usize::saturating_add`), exact across `0..=MAX_RECOVERED_PIECE_GROUP_KEYS`.
    #[must_use]
    pub fn recovered_count(&self) -> usize {
        match self {
            Self::None => 0_usize,
            Self::ClaimEscrow(bundle) => {
                2_usize.saturating_add(usize::from(bundle.handover_secret.is_some()))
            }
            Self::SignedIntentOnly(_) => 1_usize,
            Self::PublishSuccessor(bundle) => 2_usize.saturating_add(bundle.piece_group_keys.len()),
            Self::ReplaceCredential(_) => 4_usize,
        }
    }
}

impl Debug for ClaimStageUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ClaimStageUnconsumedInputs")
            .field(&self.form_summary())
            .finish()
    }
}

impl Display for ClaimStageUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.form_summary())
    }
}

impl ClaimStageUnconsumedInputForm {
    /// Projects [`ClaimStageUnconsumedInputs`] onto its closed form-descriptor summary without reading secret or single-use payload bytes.
    #[must_use]
    pub fn from_unconsumed_inputs(inputs: &ClaimStageUnconsumedInputs) -> Self {
        match inputs {
            ClaimStageUnconsumedInputs::None => Self::None,
            ClaimStageUnconsumedInputs::ClaimEscrow(bundle) => Self::ClaimEscrow {
                voucher_form: bundle.voucher.form_descriptor(),
                intent_form: bundle.intent.form_descriptor(),
                handover_secret_form: bundle.handover_secret.as_ref().map(
                    protocol_products::credential_forms::IssuanceSecretProduct::form_descriptor,
                ),
            },
            ClaimStageUnconsumedInputs::SignedIntentOnly(intent) => Self::SignedIntentOnly {
                intent_form: intent.form_descriptor(),
            },
            ClaimStageUnconsumedInputs::PublishSuccessor(bundle) => Self::PublishSuccessor {
                intent_form: bundle.intent.form_descriptor(),
                deployment_id_form: bundle.deployment_id.form_descriptor(),
                piece_group_key_forms: bundle.piece_group_keys.form_descriptors(),
            },
            ClaimStageUnconsumedInputs::ReplaceCredential(bundle) => Self::ReplaceCredential {
                intent_form: bundle.intent.form_descriptor(),
                credential_form: bundle.credential.form_descriptor(),
                witness_form: bundle.witness.form_descriptor(),
                wrap_coins_form: bundle.wrap_coins.form_descriptor(),
            },
        }
    }

    /// Returns `true` solely on [`ClaimStageUnconsumedInputForm::None`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        match self {
            Self::None => true,
            Self::ClaimEscrow { .. }
            | Self::SignedIntentOnly { .. }
            | Self::PublishSuccessor { .. }
            | Self::ReplaceCredential { .. } => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn ct_slice_eq<T: ConstantTimeEq>(left: &[T], right: &[T]) -> Choice {
    if left.len() != right.len() {
        return Choice::from(0_u8);
    }
    let mut equal = Choice::from(1_u8);
    for (left_item, right_item) in left.iter().zip(right.iter()) {
        equal &= left_item.ct_eq(right_item);
    }
    equal
}

#[cfg(any(test, feature = "test-support"))]
fn ct_option_eq<T: ConstantTimeEq>(left: Option<&T>, right: Option<&T>) -> Choice {
    match (left, right) {
        (None, None) => Choice::from(1_u8),
        (Some(lhs), Some(rhs)) => lhs.ct_eq(rhs),
        (Some(_), None) | (None, Some(_)) => Choice::from(0_u8),
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for BoundedRecoveredPieceGroupKeys {
    fn eq(&self, other: &Self) -> bool {
        bool::from(ct_slice_eq(&self.piece_group_keys, &other.piece_group_keys))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for BoundedRecoveredPieceGroupKeys {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ClaimEscrowUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        let equal = self.voucher.ct_eq(&other.voucher)
            & self.intent.ct_eq(&other.intent)
            & ct_option_eq(
                self.handover_secret.as_ref(),
                other.handover_secret.as_ref(),
            );
        bool::from(equal)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ClaimEscrowUnconsumedInputs {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PublishSuccessorUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        let equal = self.intent.ct_eq(&other.intent)
            & self.deployment_id.ct_eq(&other.deployment_id)
            & ct_slice_eq(
                &self.piece_group_keys.piece_group_keys,
                &other.piece_group_keys.piece_group_keys,
            );
        bool::from(equal)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PublishSuccessorUnconsumedInputs {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ReplaceCredentialUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        let equal = self.intent.ct_eq(&other.intent)
            & self.credential.ct_eq(&other.credential)
            & self.witness.ct_eq(&other.witness)
            & self.wrap_coins.ct_eq(&other.wrap_coins);
        bool::from(equal)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ReplaceCredentialUnconsumedInputs {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ClaimStageUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::None, Self::None) => true,
            (Self::ClaimEscrow(lhs), Self::ClaimEscrow(rhs)) => lhs == rhs,
            (Self::SignedIntentOnly(lhs), Self::SignedIntentOnly(rhs)) => {
                bool::from(lhs.ct_eq(rhs))
            }
            (Self::PublishSuccessor(lhs), Self::PublishSuccessor(rhs)) => lhs == rhs,
            (Self::ReplaceCredential(lhs), Self::ReplaceCredential(rhs)) => lhs == rhs,
            (
                Self::None,
                Self::ClaimEscrow(_)
                | Self::SignedIntentOnly(_)
                | Self::PublishSuccessor(_)
                | Self::ReplaceCredential(_),
            )
            | (
                Self::ClaimEscrow(_),
                Self::None
                | Self::SignedIntentOnly(_)
                | Self::PublishSuccessor(_)
                | Self::ReplaceCredential(_),
            )
            | (
                Self::SignedIntentOnly(_),
                Self::None
                | Self::ClaimEscrow(_)
                | Self::PublishSuccessor(_)
                | Self::ReplaceCredential(_),
            )
            | (
                Self::PublishSuccessor(_),
                Self::None
                | Self::ClaimEscrow(_)
                | Self::SignedIntentOnly(_)
                | Self::ReplaceCredential(_),
            )
            | (
                Self::ReplaceCredential(_),
                Self::None
                | Self::ClaimEscrow(_)
                | Self::SignedIntentOnly(_)
                | Self::PublishSuccessor(_),
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ClaimStageUnconsumedInputs {}
