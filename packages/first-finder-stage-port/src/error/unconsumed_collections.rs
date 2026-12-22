//! Bounded and non-empty move-only recovered single-use collection wrappers for [`super`].

use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use super::interface_identifiers::{
    MAX_RECOVERED_ENCAPSULATED_KEYS, MAX_RECOVERED_PIECE_GROUP_KEYS, MAX_RECOVERED_SIGNED_INTENTS,
};
use super::interface_refusal::FirstFinderStageErrorValidationError;
use super::interface_unconsumed::{
    BoundedRecoveredEncapsulatedKeys, BoundedRecoveredEncapsulatedKeysConstructorParams,
    BoundedRecoveredEncapsulatedKeysNarrowing, BoundedRecoveredEncapsulatedKeysReturn,
    BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysConstructorParams,
    BoundedRecoveredPieceGroupKeysNarrowing, BoundedRecoveredPieceGroupKeysReturn,
    BoundedRecoveredSignedIntents, BoundedRecoveredSignedIntentsConstructorParams,
    BoundedRecoveredSignedIntentsNarrowing, BoundedRecoveredSignedIntentsReturn,
    NonEmptyRecoveredEncapsulatedKeys, NonEmptyRecoveredEncapsulatedKeysConstructorParams,
    NonEmptyRecoveredEncapsulatedKeysReturn, NonEmptyRecoveredPieceGroupKeys,
    NonEmptyRecoveredPieceGroupKeysConstructorParams, NonEmptyRecoveredPieceGroupKeysReturn,
    NonEmptyRecoveredSignedIntents, NonEmptyRecoveredSignedIntentsConstructorParams,
    NonEmptyRecoveredSignedIntentsReturn, SingleRecoveredEncapsulatedKeyParams,
    SingleRecoveredPieceGroupKeyParams, SingleRecoveredSignedIntentParams,
};

impl BoundedRecoveredPieceGroupKeys {
    /// Validates `piece_group_keys.len() <= MAX_RECOVERED_PIECE_GROUP_KEYS` and moves keys into bounded custody.
    pub fn try_new(
        params: BoundedRecoveredPieceGroupKeysConstructorParams,
    ) -> BoundedRecoveredPieceGroupKeysReturn {
        if params.piece_group_keys.len() > MAX_RECOVERED_PIECE_GROUP_KEYS {
            return Err(
                FirstFinderStageErrorValidationError::RecoveredPieceGroupKeyCountExceedsMaximum {
                    actual_count: params.piece_group_keys.len(),
                    max_count: MAX_RECOVERED_PIECE_GROUP_KEYS,
                },
            );
        }
        Ok(Self {
            piece_group_keys: params.piece_group_keys,
        })
    }

    /// Constructs an empty bounded piece-group key collection infallibly.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            piece_group_keys: Vec::new(),
        }
    }

    /// Consumes `self`, narrowing empty collections to `Vacant` and non-empty collections to `Populated`.
    #[must_use]
    pub fn into_non_empty(self) -> BoundedRecoveredPieceGroupKeysNarrowing {
        if self.piece_group_keys.is_empty() {
            BoundedRecoveredPieceGroupKeysNarrowing::Vacant
        } else {
            BoundedRecoveredPieceGroupKeysNarrowing::Populated(NonEmptyRecoveredPieceGroupKeys {
                piece_group_keys: self.piece_group_keys,
            })
        }
    }

    /// Returns the number of held piece-group keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.piece_group_keys.len()
    }

    /// Returns `true` iff zero piece-group keys are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.piece_group_keys.is_empty()
    }

    /// Borrows the held piece-group keys in caller submission order.
    #[must_use]
    pub fn as_slice(&self) -> &[SingleUsePieceGroupKeyProduct] {
        self.piece_group_keys.as_slice()
    }

    /// Consumes `self` and returns the underlying caller-ordered vector by move.
    #[must_use]
    pub fn into_vec(self) -> Vec<SingleUsePieceGroupKeyProduct> {
        self.piece_group_keys
    }
}

impl NonEmptyRecoveredPieceGroupKeys {
    /// Validates `1..=MAX_RECOVERED_PIECE_GROUP_KEYS` and moves keys into non-empty bounded custody.
    pub fn try_new(
        params: NonEmptyRecoveredPieceGroupKeysConstructorParams,
    ) -> NonEmptyRecoveredPieceGroupKeysReturn {
        if params.piece_group_keys.is_empty() {
            return Err(FirstFinderStageErrorValidationError::EmptyRecoveredPieceGroupKeys);
        }
        if params.piece_group_keys.len() > MAX_RECOVERED_PIECE_GROUP_KEYS {
            return Err(
                FirstFinderStageErrorValidationError::RecoveredPieceGroupKeyCountExceedsMaximum {
                    actual_count: params.piece_group_keys.len(),
                    max_count: MAX_RECOVERED_PIECE_GROUP_KEYS,
                },
            );
        }
        Ok(Self {
            piece_group_keys: params.piece_group_keys,
        })
    }

    /// Constructs a single-element non-empty recovered piece-group key collection infallibly.
    #[must_use]
    pub fn from_single(params: SingleRecoveredPieceGroupKeyParams) -> Self {
        Self {
            piece_group_keys: vec![params.piece_group_key],
        }
    }

    /// Widens `self` infallibly into [`BoundedRecoveredPieceGroupKeys`] without re-checking bounds.
    #[must_use]
    pub fn into_bounded(self) -> BoundedRecoveredPieceGroupKeys {
        BoundedRecoveredPieceGroupKeys {
            piece_group_keys: self.piece_group_keys,
        }
    }

    /// Returns the positive number of held piece-group keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.piece_group_keys.len()
    }

    /// Always returns `false` because [`NonEmptyRecoveredPieceGroupKeys`] is non-empty by construction.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Borrows the held piece-group keys in caller submission order.
    #[must_use]
    pub fn as_slice(&self) -> &[SingleUsePieceGroupKeyProduct] {
        self.piece_group_keys.as_slice()
    }

    /// Consumes `self` and returns the underlying caller-ordered vector by move.
    #[must_use]
    pub fn into_vec(self) -> Vec<SingleUsePieceGroupKeyProduct> {
        self.piece_group_keys
    }
}

impl BoundedRecoveredEncapsulatedKeys {
    /// Validates `encapsulated_keys.len() <= MAX_RECOVERED_ENCAPSULATED_KEYS` and moves keys into bounded custody.
    pub fn try_new(
        params: BoundedRecoveredEncapsulatedKeysConstructorParams,
    ) -> BoundedRecoveredEncapsulatedKeysReturn {
        if params.encapsulated_keys.len() > MAX_RECOVERED_ENCAPSULATED_KEYS {
            return Err(
                FirstFinderStageErrorValidationError::RecoveredEncapsulatedKeyCountExceedsMaximum {
                    actual_count: params.encapsulated_keys.len(),
                    max_count: MAX_RECOVERED_ENCAPSULATED_KEYS,
                },
            );
        }
        Ok(Self {
            encapsulated_keys: params.encapsulated_keys,
        })
    }

    /// Constructs an empty bounded encapsulated-key collection infallibly.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            encapsulated_keys: Vec::new(),
        }
    }

    /// Consumes `self`, narrowing empty collections to `Vacant` and non-empty collections to `Populated`.
    #[must_use]
    pub fn into_non_empty(self) -> BoundedRecoveredEncapsulatedKeysNarrowing {
        if self.encapsulated_keys.is_empty() {
            BoundedRecoveredEncapsulatedKeysNarrowing::Vacant
        } else {
            BoundedRecoveredEncapsulatedKeysNarrowing::Populated(
                NonEmptyRecoveredEncapsulatedKeys {
                    encapsulated_keys: self.encapsulated_keys,
                },
            )
        }
    }

    /// Returns the number of held encapsulated keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.encapsulated_keys.len()
    }

    /// Returns `true` iff zero encapsulated keys are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.encapsulated_keys.is_empty()
    }

    /// Borrows the held encapsulated keys in caller submission order.
    #[must_use]
    pub fn as_slice(&self) -> &[SingleUseEncapsulatedKeyProduct] {
        self.encapsulated_keys.as_slice()
    }

    /// Consumes `self` and returns the underlying caller-ordered vector by move.
    #[must_use]
    pub fn into_vec(self) -> Vec<SingleUseEncapsulatedKeyProduct> {
        self.encapsulated_keys
    }
}

impl NonEmptyRecoveredEncapsulatedKeys {
    /// Validates `1..=MAX_RECOVERED_ENCAPSULATED_KEYS` and moves keys into non-empty bounded custody.
    pub fn try_new(
        params: NonEmptyRecoveredEncapsulatedKeysConstructorParams,
    ) -> NonEmptyRecoveredEncapsulatedKeysReturn {
        if params.encapsulated_keys.is_empty() {
            return Err(FirstFinderStageErrorValidationError::EmptyRecoveredEncapsulatedKeys);
        }
        if params.encapsulated_keys.len() > MAX_RECOVERED_ENCAPSULATED_KEYS {
            return Err(
                FirstFinderStageErrorValidationError::RecoveredEncapsulatedKeyCountExceedsMaximum {
                    actual_count: params.encapsulated_keys.len(),
                    max_count: MAX_RECOVERED_ENCAPSULATED_KEYS,
                },
            );
        }
        Ok(Self {
            encapsulated_keys: params.encapsulated_keys,
        })
    }

    /// Constructs a single-element non-empty recovered encapsulated-key collection infallibly.
    #[must_use]
    pub fn from_single(params: SingleRecoveredEncapsulatedKeyParams) -> Self {
        Self {
            encapsulated_keys: vec![params.encapsulated_key],
        }
    }

    /// Widens `self` infallibly into [`BoundedRecoveredEncapsulatedKeys`] without re-checking bounds.
    #[must_use]
    pub fn into_bounded(self) -> BoundedRecoveredEncapsulatedKeys {
        BoundedRecoveredEncapsulatedKeys {
            encapsulated_keys: self.encapsulated_keys,
        }
    }

    /// Returns the positive number of held encapsulated keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.encapsulated_keys.len()
    }

    /// Always returns `false` because [`NonEmptyRecoveredEncapsulatedKeys`] is non-empty by construction.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Borrows the held encapsulated keys in caller submission order.
    #[must_use]
    pub fn as_slice(&self) -> &[SingleUseEncapsulatedKeyProduct] {
        self.encapsulated_keys.as_slice()
    }

    /// Consumes `self` and returns the underlying caller-ordered vector by move.
    #[must_use]
    pub fn into_vec(self) -> Vec<SingleUseEncapsulatedKeyProduct> {
        self.encapsulated_keys
    }
}

impl BoundedRecoveredSignedIntents {
    /// Validates `signed_intents.len() <= MAX_RECOVERED_SIGNED_INTENTS` and moves intents into bounded custody.
    pub fn try_new(
        params: BoundedRecoveredSignedIntentsConstructorParams,
    ) -> BoundedRecoveredSignedIntentsReturn {
        if params.signed_intents.len() > MAX_RECOVERED_SIGNED_INTENTS {
            return Err(
                FirstFinderStageErrorValidationError::RecoveredSignedIntentCountExceedsMaximum {
                    actual_count: params.signed_intents.len(),
                    max_count: MAX_RECOVERED_SIGNED_INTENTS,
                },
            );
        }
        Ok(Self {
            signed_intents: params.signed_intents,
        })
    }

    /// Constructs an empty bounded signed-intent collection infallibly.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            signed_intents: Vec::new(),
        }
    }

    /// Consumes `self`, narrowing empty collections to `Vacant` and non-empty collections to `Populated`.
    #[must_use]
    pub fn into_non_empty(self) -> BoundedRecoveredSignedIntentsNarrowing {
        if self.signed_intents.is_empty() {
            BoundedRecoveredSignedIntentsNarrowing::Vacant
        } else {
            BoundedRecoveredSignedIntentsNarrowing::Populated(NonEmptyRecoveredSignedIntents {
                signed_intents: self.signed_intents,
            })
        }
    }

    /// Returns the number of held signed intents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.signed_intents.len()
    }

    /// Returns `true` iff zero signed intents are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.signed_intents.is_empty()
    }

    /// Borrows the held signed intents in caller submission order.
    #[must_use]
    pub fn as_slice(&self) -> &[SignedIntentProduct] {
        self.signed_intents.as_slice()
    }

    /// Consumes `self` and returns the underlying caller-ordered vector by move.
    #[must_use]
    pub fn into_vec(self) -> Vec<SignedIntentProduct> {
        self.signed_intents
    }
}

impl NonEmptyRecoveredSignedIntents {
    /// Validates `1..=MAX_RECOVERED_SIGNED_INTENTS` and moves intents into non-empty bounded custody.
    pub fn try_new(
        params: NonEmptyRecoveredSignedIntentsConstructorParams,
    ) -> NonEmptyRecoveredSignedIntentsReturn {
        if params.signed_intents.is_empty() {
            return Err(FirstFinderStageErrorValidationError::EmptyRecoveredSignedIntents);
        }
        if params.signed_intents.len() > MAX_RECOVERED_SIGNED_INTENTS {
            return Err(
                FirstFinderStageErrorValidationError::RecoveredSignedIntentCountExceedsMaximum {
                    actual_count: params.signed_intents.len(),
                    max_count: MAX_RECOVERED_SIGNED_INTENTS,
                },
            );
        }
        Ok(Self {
            signed_intents: params.signed_intents,
        })
    }

    /// Constructs a single-element non-empty recovered signed-intent collection infallibly.
    #[must_use]
    pub fn from_single(params: SingleRecoveredSignedIntentParams) -> Self {
        Self {
            signed_intents: vec![params.signed_intent],
        }
    }

    /// Widens `self` infallibly into [`BoundedRecoveredSignedIntents`] without re-checking bounds.
    #[must_use]
    pub fn into_bounded(self) -> BoundedRecoveredSignedIntents {
        BoundedRecoveredSignedIntents {
            signed_intents: self.signed_intents,
        }
    }

    /// Returns the positive number of held signed intents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.signed_intents.len()
    }

    /// Always returns `false` because [`NonEmptyRecoveredSignedIntents`] is non-empty by construction.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Borrows the held signed intents in caller submission order.
    #[must_use]
    pub fn as_slice(&self) -> &[SignedIntentProduct] {
        self.signed_intents.as_slice()
    }

    /// Consumes `self` and returns the underlying caller-ordered vector by move.
    #[must_use]
    pub fn into_vec(self) -> Vec<SignedIntentProduct> {
        self.signed_intents
    }
}
