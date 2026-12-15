//! `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` implementations across secret/single-use products, secret-bearing views, and `*CommitError` types.

use subtle::{Choice, ConstantTimeEq};

use super::interface_keys_and_error::{
    PieceGroupKeyProduct, PieceGroupKeyView, SingleUsePieceGroupKeyCommitError,
    SingleUsePieceGroupKeyProduct,
};
use super::interface_products::{
    EncapsulatedKeyProduct, EncapsulatedKeyView, SingleUseEncapsulatedKeyCommitError,
    SingleUseEncapsulatedKeyProduct,
};

impl ConstantTimeEq for EncapsulatedKeyProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for EncapsulatedKeyProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for EncapsulatedKeyProduct {}

impl ConstantTimeEq for SingleUseEncapsulatedKeyProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for SingleUseEncapsulatedKeyProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SingleUseEncapsulatedKeyProduct {}

impl ConstantTimeEq for PieceGroupKeyProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for PieceGroupKeyProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PieceGroupKeyProduct {}

impl ConstantTimeEq for SingleUsePieceGroupKeyProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for SingleUsePieceGroupKeyProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SingleUsePieceGroupKeyProduct {}

impl ConstantTimeEq for EncapsulatedKeyView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let digest_choice = Choice::from(u8::from(
            self.parameter_set_digest == other.parameter_set_digest,
        ));
        let key_choice = self.key_material.ct_eq(&other.key_material);
        form_choice & digest_choice & key_choice
    }
}

impl PartialEq for EncapsulatedKeyView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for EncapsulatedKeyView {}

impl ConstantTimeEq for PieceGroupKeyView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let layout_choice = self
            .counter_layout
            .wire_code()
            .ct_eq(&other.counter_layout.wire_code());
        let dep_choice = Choice::from(u8::from(self.deployment_id == other.deployment_id));
        let group_choice = self.group_index.index().ct_eq(&other.group_index.index());
        let key_choice = self.key_material.ct_eq(&other.key_material);
        layout_choice & dep_choice & group_choice & key_choice
    }
}

impl PartialEq for PieceGroupKeyView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PieceGroupKeyView {}

impl ConstantTimeEq for SingleUseEncapsulatedKeyCommitError {
    fn ct_eq(&self, other: &Self) -> Choice {
        let reason_choice = Choice::from(u8::from(self.reason == other.reason));
        let unconsumed_choice = self.unconsumed.as_ref().ct_eq(other.unconsumed.as_ref());
        reason_choice & unconsumed_choice
    }
}

impl PartialEq for SingleUseEncapsulatedKeyCommitError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SingleUseEncapsulatedKeyCommitError {}

impl ConstantTimeEq for SingleUsePieceGroupKeyCommitError {
    fn ct_eq(&self, other: &Self) -> Choice {
        let reason_choice = Choice::from(u8::from(self.reason == other.reason));
        let unconsumed_choice = self.unconsumed.as_ref().ct_eq(other.unconsumed.as_ref());
        reason_choice & unconsumed_choice
    }
}

impl PartialEq for SingleUsePieceGroupKeyCommitError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SingleUsePieceGroupKeyCommitError {}
