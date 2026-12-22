//! Secret-free form-descriptor-only `Debug` and `Display` implementations for bounded and non-empty recovered single-use collections in [`super`].

use std::fmt::{self, Debug, Display, Formatter};

use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SingleUseEncapsulatedKeyProduct,
    SingleUsePieceGroupKeyProduct,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};

use super::interface_unconsumed::{
    BoundedRecoveredEncapsulatedKeys, BoundedRecoveredEncapsulatedKeysConstructorParams,
    BoundedRecoveredEncapsulatedKeysNarrowing, BoundedRecoveredPieceGroupKeys,
    BoundedRecoveredPieceGroupKeysConstructorParams, BoundedRecoveredPieceGroupKeysNarrowing,
    BoundedRecoveredSignedIntents, BoundedRecoveredSignedIntentsConstructorParams,
    BoundedRecoveredSignedIntentsNarrowing, NonEmptyRecoveredEncapsulatedKeys,
    NonEmptyRecoveredEncapsulatedKeysConstructorParams, NonEmptyRecoveredPieceGroupKeys,
    NonEmptyRecoveredPieceGroupKeysConstructorParams, NonEmptyRecoveredSignedIntents,
    NonEmptyRecoveredSignedIntentsConstructorParams, SingleRecoveredEncapsulatedKeyParams,
    SingleRecoveredPieceGroupKeyParams, SingleRecoveredSignedIntentParams,
};

fn piece_group_key_descriptors(
    items: &[SingleUsePieceGroupKeyProduct],
) -> Vec<PieceGroupKeyFormDescriptor> {
    items
        .iter()
        .map(SingleUsePieceGroupKeyProduct::form_descriptor)
        .collect()
}

fn encapsulated_key_descriptors(
    items: &[SingleUseEncapsulatedKeyProduct],
) -> Vec<EncapsulatedKeyFormDescriptor> {
    items
        .iter()
        .map(SingleUseEncapsulatedKeyProduct::form_descriptor)
        .collect()
}

fn signed_intent_descriptors(items: &[SignedIntentProduct]) -> Vec<SignedIntentFormDescriptor> {
    items
        .iter()
        .map(SignedIntentProduct::form_descriptor)
        .collect()
}

impl Debug for BoundedRecoveredPieceGroupKeysConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedRecoveredPieceGroupKeysConstructorParams")
            .field(
                "piece_group_keys",
                &piece_group_key_descriptors(&self.piece_group_keys),
            )
            .finish()
    }
}

impl Debug for BoundedRecoveredPieceGroupKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedRecoveredPieceGroupKeys")
            .field(
                "piece_group_keys",
                &piece_group_key_descriptors(&self.piece_group_keys),
            )
            .finish()
    }
}

impl Display for BoundedRecoveredPieceGroupKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BoundedRecoveredPieceGroupKeys({:?})",
            piece_group_key_descriptors(&self.piece_group_keys)
        )
    }
}

impl Debug for NonEmptyRecoveredPieceGroupKeysConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonEmptyRecoveredPieceGroupKeysConstructorParams")
            .field(
                "piece_group_keys",
                &piece_group_key_descriptors(&self.piece_group_keys),
            )
            .finish()
    }
}

impl Debug for SingleRecoveredPieceGroupKeyParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleRecoveredPieceGroupKeyParams")
            .field("piece_group_key", &self.piece_group_key.form_descriptor())
            .finish()
    }
}

impl Debug for NonEmptyRecoveredPieceGroupKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonEmptyRecoveredPieceGroupKeys")
            .field(
                "piece_group_keys",
                &piece_group_key_descriptors(&self.piece_group_keys),
            )
            .finish()
    }
}

impl Display for NonEmptyRecoveredPieceGroupKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NonEmptyRecoveredPieceGroupKeys({:?})",
            piece_group_key_descriptors(&self.piece_group_keys)
        )
    }
}

impl Debug for BoundedRecoveredPieceGroupKeysNarrowing {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vacant => f.write_str("Vacant"),
            Self::Populated(non_empty) => f.debug_tuple("Populated").field(non_empty).finish(),
        }
    }
}

impl Debug for BoundedRecoveredEncapsulatedKeysConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedRecoveredEncapsulatedKeysConstructorParams")
            .field(
                "encapsulated_keys",
                &encapsulated_key_descriptors(&self.encapsulated_keys),
            )
            .finish()
    }
}

impl Debug for BoundedRecoveredEncapsulatedKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedRecoveredEncapsulatedKeys")
            .field(
                "encapsulated_keys",
                &encapsulated_key_descriptors(&self.encapsulated_keys),
            )
            .finish()
    }
}

impl Display for BoundedRecoveredEncapsulatedKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BoundedRecoveredEncapsulatedKeys({:?})",
            encapsulated_key_descriptors(&self.encapsulated_keys)
        )
    }
}

impl Debug for NonEmptyRecoveredEncapsulatedKeysConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonEmptyRecoveredEncapsulatedKeysConstructorParams")
            .field(
                "encapsulated_keys",
                &encapsulated_key_descriptors(&self.encapsulated_keys),
            )
            .finish()
    }
}

impl Debug for SingleRecoveredEncapsulatedKeyParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleRecoveredEncapsulatedKeyParams")
            .field("encapsulated_key", &self.encapsulated_key.form_descriptor())
            .finish()
    }
}

impl Debug for NonEmptyRecoveredEncapsulatedKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonEmptyRecoveredEncapsulatedKeys")
            .field(
                "encapsulated_keys",
                &encapsulated_key_descriptors(&self.encapsulated_keys),
            )
            .finish()
    }
}

impl Display for NonEmptyRecoveredEncapsulatedKeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NonEmptyRecoveredEncapsulatedKeys({:?})",
            encapsulated_key_descriptors(&self.encapsulated_keys)
        )
    }
}

impl Debug for BoundedRecoveredEncapsulatedKeysNarrowing {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vacant => f.write_str("Vacant"),
            Self::Populated(non_empty) => f.debug_tuple("Populated").field(non_empty).finish(),
        }
    }
}

impl Debug for BoundedRecoveredSignedIntentsConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedRecoveredSignedIntentsConstructorParams")
            .field(
                "signed_intents",
                &signed_intent_descriptors(&self.signed_intents),
            )
            .finish()
    }
}

impl Debug for BoundedRecoveredSignedIntents {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedRecoveredSignedIntents")
            .field(
                "signed_intents",
                &signed_intent_descriptors(&self.signed_intents),
            )
            .finish()
    }
}

impl Display for BoundedRecoveredSignedIntents {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BoundedRecoveredSignedIntents({:?})",
            signed_intent_descriptors(&self.signed_intents)
        )
    }
}

impl Debug for NonEmptyRecoveredSignedIntentsConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonEmptyRecoveredSignedIntentsConstructorParams")
            .field(
                "signed_intents",
                &signed_intent_descriptors(&self.signed_intents),
            )
            .finish()
    }
}

impl Debug for SingleRecoveredSignedIntentParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleRecoveredSignedIntentParams")
            .field("signed_intent", &self.signed_intent.form_descriptor())
            .finish()
    }
}

impl Debug for NonEmptyRecoveredSignedIntents {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonEmptyRecoveredSignedIntents")
            .field(
                "signed_intents",
                &signed_intent_descriptors(&self.signed_intents),
            )
            .finish()
    }
}

impl Display for NonEmptyRecoveredSignedIntents {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NonEmptyRecoveredSignedIntents({:?})",
            signed_intent_descriptors(&self.signed_intents)
        )
    }
}

impl Debug for BoundedRecoveredSignedIntentsNarrowing {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vacant => f.write_str("Vacant"),
            Self::Populated(non_empty) => f.debug_tuple("Populated").field(non_empty).finish(),
        }
    }
}
