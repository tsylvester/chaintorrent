//! `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq` implementations for all secret- and single-use-bearing boundary carriers in [`super`].

use subtle::{Choice, ConstantTimeEq};

use super::interface::{
    BuildHeaderSidecarInput, BuildHeaderSidecarPayload, SidecarBuildSourceInput,
    SidecarEncapsulateGroupBuildInput, SidecarKeyedVerificationBuildInput, SidecarStageInput,
    SidecarStageOutput, UnwrapPieceGroupKeyInput, UnwrapPieceGroupKeyOutput,
    UnwrapPieceGroupKeyPayload, WrapPieceGroupKeyInput, WrapPieceGroupKeyPayload,
};

fn ct_option_eq<T: ConstantTimeEq>(left: &Option<T>, right: &Option<T>) -> Choice {
    match (left, right) {
        (Some(a), Some(b)) => a.ct_eq(b),
        (None, None) => Choice::from(1_u8),
        (Some(_), None) | (None, Some(_)) => Choice::from(0_u8),
    }
}

fn ct_slice_eq<T: ConstantTimeEq>(left: &[T], right: &[T]) -> Choice {
    if left.len() != right.len() {
        return Choice::from(0_u8);
    }
    let mut equal = Choice::from(1_u8);
    for (a, b) in left.iter().zip(right.iter()) {
        equal &= a.ct_eq(b);
    }
    equal
}

impl ConstantTimeEq for WrapPieceGroupKeyInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        let public_match = Choice::from(u8::from(
            self.wrap_context == other.wrap_context
                && self.deployment_id == other.deployment_id
                && self.parameter_set_digest == other.parameter_set_digest
                && self.group_index == other.group_index
                && self.capsule == other.capsule,
        ));
        public_match
            & self.encapsulated_key.ct_eq(&other.encapsulated_key)
            & self.piece_group_key.ct_eq(&other.piece_group_key)
    }
}

impl PartialEq for WrapPieceGroupKeyInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for WrapPieceGroupKeyInput {}

impl ConstantTimeEq for WrapPieceGroupKeyPayload {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.idempotency_key == other.idempotency_key))
            & self.input.ct_eq(&other.input)
    }
}

impl PartialEq for WrapPieceGroupKeyPayload {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for WrapPieceGroupKeyPayload {}

impl ConstantTimeEq for UnwrapPieceGroupKeyInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        let public_match = Choice::from(u8::from(
            self.wrap_context == other.wrap_context
                && self.unwrap_source == other.unwrap_source
                && self.deployment_id == other.deployment_id
                && self.parameter_set_digest == other.parameter_set_digest
                && self.group_index == other.group_index,
        ));
        public_match & self.encapsulated_key.ct_eq(&other.encapsulated_key)
    }
}

impl PartialEq for UnwrapPieceGroupKeyInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for UnwrapPieceGroupKeyInput {}

impl ConstantTimeEq for UnwrapPieceGroupKeyPayload {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.idempotency_key == other.idempotency_key))
            & self.input.ct_eq(&other.input)
    }
}

impl PartialEq for UnwrapPieceGroupKeyPayload {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for UnwrapPieceGroupKeyPayload {}

impl ConstantTimeEq for UnwrapPieceGroupKeyOutput {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.piece_group_key.ct_eq(&other.piece_group_key)
    }
}

impl PartialEq for UnwrapPieceGroupKeyOutput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for UnwrapPieceGroupKeyOutput {}

impl ConstantTimeEq for SidecarEncapsulateGroupBuildInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        let public_match = Choice::from(u8::from(
            self.group_index == other.group_index
                && self.wrap_context == other.wrap_context
                && self.kem_encapsulation_context == other.kem_encapsulation_context,
        ));
        public_match
            & self.piece_group_key.ct_eq(&other.piece_group_key)
            & ct_option_eq(&self.capsule_coins, &other.capsule_coins)
    }
}

impl PartialEq for SidecarEncapsulateGroupBuildInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SidecarEncapsulateGroupBuildInput {}

impl ConstantTimeEq for SidecarKeyedVerificationBuildInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(
            self.verification_secret == other.verification_secret,
        )) & ct_option_eq(&self.capsule_coins, &other.capsule_coins)
    }
}

impl PartialEq for SidecarKeyedVerificationBuildInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SidecarKeyedVerificationBuildInput {}

impl ConstantTimeEq for SidecarBuildSourceInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (
                Self::EncapsulateAndWrap {
                    wrap_context_form: l_wrap,
                    kem_encapsulation_context_form: l_kem,
                    group_index_form: l_idx,
                    piece_group_key_slot: l_slot,
                    groups: l_groups,
                    keyed_verification: l_kv,
                },
                Self::EncapsulateAndWrap {
                    wrap_context_form: r_wrap,
                    kem_encapsulation_context_form: r_kem,
                    group_index_form: r_idx,
                    piece_group_key_slot: r_slot,
                    groups: r_groups,
                    keyed_verification: r_kv,
                },
            ) => {
                let meta_match = Choice::from(u8::from(
                    l_wrap == r_wrap && l_kem == r_kem && l_idx == r_idx && l_slot == r_slot,
                ));
                meta_match & ct_slice_eq(l_groups, r_groups) & ct_option_eq(l_kv, r_kv)
            }
            (
                Self::PreWrappedEntries {
                    wrap_context_form: l_wrap,
                    kem_encapsulation_context_form: l_kem,
                    group_index_form: l_idx,
                    entry_form: l_entry_form,
                    entries: l_entries,
                    keyed_verification_entry: l_kv_entry,
                    keyed_verification_secret: l_kv_secret,
                },
                Self::PreWrappedEntries {
                    wrap_context_form: r_wrap,
                    kem_encapsulation_context_form: r_kem,
                    group_index_form: r_idx,
                    entry_form: r_entry_form,
                    entries: r_entries,
                    keyed_verification_entry: r_kv_entry,
                    keyed_verification_secret: r_kv_secret,
                },
            ) => {
                let public_match = Choice::from(u8::from(
                    l_wrap == r_wrap
                        && l_kem == r_kem
                        && l_idx == r_idx
                        && l_entry_form == r_entry_form
                        && l_entries == r_entries
                        && l_kv_entry == r_kv_entry,
                ));
                let secret_match = Choice::from(u8::from(l_kv_secret == r_kv_secret));
                public_match & secret_match
            }
            (Self::EncapsulateAndWrap { .. }, Self::PreWrappedEntries { .. })
            | (Self::PreWrappedEntries { .. }, Self::EncapsulateAndWrap { .. }) => {
                Choice::from(0_u8)
            }
        }
    }
}

impl PartialEq for SidecarBuildSourceInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SidecarBuildSourceInput {}

impl ConstantTimeEq for BuildHeaderSidecarInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        let public_match = Choice::from(u8::from(
            self.compatibility_statement == other.compatibility_statement
                && self.parameter_set == other.parameter_set
                && self.piece_geometry == other.piece_geometry
                && self.initialization_vector == other.initialization_vector
                && self.ciphertext_root == other.ciphertext_root
                && self.plaintext_commitment == other.plaintext_commitment,
        ));
        public_match
            & self.deployment_id.ct_eq(&other.deployment_id)
            & self.build_source.ct_eq(&other.build_source)
    }
}

impl PartialEq for BuildHeaderSidecarInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BuildHeaderSidecarInput {}

impl ConstantTimeEq for BuildHeaderSidecarPayload {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(self.idempotency_key == other.idempotency_key))
            & self.input.ct_eq(&other.input)
    }
}

impl PartialEq for BuildHeaderSidecarPayload {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BuildHeaderSidecarPayload {}

impl ConstantTimeEq for SidecarStageInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::WrapPieceGroupKey(a), Self::WrapPieceGroupKey(b)) => a.ct_eq(b),
            (Self::UnwrapPieceGroupKey(a), Self::UnwrapPieceGroupKey(b)) => a.ct_eq(b),
            (Self::BuildHeaderSidecar(a), Self::BuildHeaderSidecar(b)) => a.ct_eq(b),
            (Self::ValidateManifestAndSidecar(a), Self::ValidateManifestAndSidecar(b)) => {
                Choice::from(u8::from(a == b))
            }
            (
                Self::WrapPieceGroupKey(_),
                Self::UnwrapPieceGroupKey(_)
                | Self::BuildHeaderSidecar(_)
                | Self::ValidateManifestAndSidecar(_),
            )
            | (
                Self::UnwrapPieceGroupKey(_),
                Self::WrapPieceGroupKey(_)
                | Self::BuildHeaderSidecar(_)
                | Self::ValidateManifestAndSidecar(_),
            )
            | (
                Self::BuildHeaderSidecar(_),
                Self::WrapPieceGroupKey(_)
                | Self::UnwrapPieceGroupKey(_)
                | Self::ValidateManifestAndSidecar(_),
            )
            | (
                Self::ValidateManifestAndSidecar(_),
                Self::WrapPieceGroupKey(_)
                | Self::UnwrapPieceGroupKey(_)
                | Self::BuildHeaderSidecar(_),
            ) => Choice::from(0_u8),
        }
    }
}

impl PartialEq for SidecarStageInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SidecarStageInput {}

impl ConstantTimeEq for SidecarStageOutput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::WrapPieceGroupKey(a), Self::WrapPieceGroupKey(b)) => {
                Choice::from(u8::from(a == b))
            }
            (Self::UnwrapPieceGroupKey(a), Self::UnwrapPieceGroupKey(b)) => a.ct_eq(b),
            (Self::BuildHeaderSidecar(a), Self::BuildHeaderSidecar(b)) => {
                Choice::from(u8::from(a == b))
            }
            (Self::ValidateManifestAndSidecar(a), Self::ValidateManifestAndSidecar(b)) => {
                Choice::from(u8::from(a == b))
            }
            (
                Self::WrapPieceGroupKey(_),
                Self::UnwrapPieceGroupKey(_)
                | Self::BuildHeaderSidecar(_)
                | Self::ValidateManifestAndSidecar(_),
            )
            | (
                Self::UnwrapPieceGroupKey(_),
                Self::WrapPieceGroupKey(_)
                | Self::BuildHeaderSidecar(_)
                | Self::ValidateManifestAndSidecar(_),
            )
            | (
                Self::BuildHeaderSidecar(_),
                Self::WrapPieceGroupKey(_)
                | Self::UnwrapPieceGroupKey(_)
                | Self::ValidateManifestAndSidecar(_),
            )
            | (
                Self::ValidateManifestAndSidecar(_),
                Self::WrapPieceGroupKey(_)
                | Self::UnwrapPieceGroupKey(_)
                | Self::BuildHeaderSidecar(_),
            ) => Choice::from(0_u8),
        }
    }
}

impl PartialEq for SidecarStageOutput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SidecarStageOutput {}
