//! Pre-decode collection slot-form validation (`validate_slot_forms`) for [`BuildHeaderSidecarInput`], [`BuildHeaderSidecarPayload`], [`ValidateManifestAndSidecarInput`], [`ValidateManifestAndSidecarPayload`], and [`SidecarStageInput`].

use protocol_products::compatibility_suite::MAX_LOCATORS_PER_SWARM_OBJECT;
use protocol_products::swarm_locators::SwarmLocatorScope;

use crate::declaration::{SidecarInputSlot, SidecarStageInputForm};

use super::interface::{
    BuildHeaderSidecarInput, BuildHeaderSidecarPayload, BuildHeaderSidecarSlotCheckReturn,
    SidecarBuildSourceInput, SidecarStageInput, SidecarStageSlotCheckReturn,
    SidecarVerificationCarrierInput, ValidateManifestAndSidecarInput,
    ValidateManifestAndSidecarPayload, ValidateManifestAndSidecarSlotCheckReturn,
};

impl BuildHeaderSidecarInput {
    /// Verifies that every element in `self.build_source` conforms to the batch slot form descriptors ahead of receipt decoding or single-use commit.
    pub fn validate_slot_forms(&self) -> BuildHeaderSidecarSlotCheckReturn {
        match &self.build_source {
            SidecarBuildSourceInput::EncapsulateAndWrap {
                wrap_context_form,
                kem_encapsulation_context_form,
                group_index_form,
                piece_group_key_slot,
                groups,
                keyed_verification: _,
            } => {
                for group in groups {
                    if group.group_index.form() != *group_index_form {
                        return Err(SidecarInputSlot::GroupIndex);
                    }
                    if group.wrap_context.form() != *wrap_context_form {
                        return Err(SidecarInputSlot::WrapContext);
                    }
                    if group.kem_encapsulation_context.form() != *kem_encapsulation_context_form {
                        return Err(SidecarInputSlot::KemEncapsulationContext);
                    }
                    if group.piece_group_key_slot_form() != *piece_group_key_slot {
                        return Err(SidecarInputSlot::PieceGroupKey);
                    }
                }
            }
            SidecarBuildSourceInput::PreWrappedEntries {
                wrap_context_form: _,
                kem_encapsulation_context_form: _,
                group_index_form: _,
                entry_form,
                entries,
                keyed_verification_entry,
                keyed_verification_secret: _,
            } => {
                for entry in entries {
                    if entry.form_descriptor() != *entry_form {
                        return Err(SidecarInputSlot::Capsule);
                    }
                }
                if let Some(keyed_entry) = keyed_verification_entry
                    && keyed_entry.form() != *entry_form
                {
                    return Err(SidecarInputSlot::KeyedVerificationSecret);
                }
            }
        }
        Ok(self.received_input_form())
    }
}

impl BuildHeaderSidecarPayload {
    /// Delegates pre-decode collection slot-form verification to [`BuildHeaderSidecarInput::validate_slot_forms`].
    pub fn validate_slot_forms(&self) -> BuildHeaderSidecarSlotCheckReturn {
        self.input.validate_slot_forms()
    }
}

impl ValidateManifestAndSidecarInput {
    /// Enforces bounded non-empty sidecar-locator descriptors and `Keyed` verification-entry descriptor parity ahead of receipt decoding and credential exercise (`CR-06`, `EC-01`).
    pub fn validate_slot_forms(&self) -> ValidateManifestAndSidecarSlotCheckReturn {
        if self.sidecar_locators.is_empty()
            || self.sidecar_locators.len() > MAX_LOCATORS_PER_SWARM_OBJECT
        {
            return Err(SidecarInputSlot::SidecarLocator);
        }
        let expected_scheme = self.expected_sidecar_root.form().scheme_id();
        for locator in &self.sidecar_locators {
            let loc_form = locator.form();
            if loc_form.scope() != SwarmLocatorScope::DeploymentSidecar
                || loc_form.codec_kind() != self.swarm_codec_kind
                || !self
                    .locator_set_kind
                    .admits_locator_kind(loc_form.locator_kind())
                || Some(loc_form.scheme_id()) != expected_scheme
            {
                return Err(SidecarInputSlot::SidecarLocator);
            }
        }
        match &self.verification_carrier {
            SidecarVerificationCarrierInput::FullBundle(_) => {}
            SidecarVerificationCarrierInput::VerifiedGroupSlice {
                verified_slice: _,
                candidate_entry,
                candidate_keyed_verification_entry,
            } => {
                if let Some(keyed_entry) = candidate_keyed_verification_entry
                    && keyed_entry.form() != candidate_entry.form_descriptor()
                {
                    return Err(SidecarInputSlot::KeyedVerificationSecret);
                }
            }
        }
        Ok(self.received_input_form())
    }
}

impl ValidateManifestAndSidecarPayload {
    /// Delegates pre-decode sidecar-locator and `Keyed` entry slot-form verification to [`ValidateManifestAndSidecarInput::validate_slot_forms`].
    pub fn validate_slot_forms(&self) -> ValidateManifestAndSidecarSlotCheckReturn {
        self.input.validate_slot_forms()
    }
}

impl SidecarStageInput {
    /// Verifies collection element and sidecar-locator slot-form consistency across any operation variant without consuming single-use wrappers.
    pub fn validate_slot_forms(&self) -> SidecarStageSlotCheckReturn {
        match self {
            Self::WrapPieceGroupKey(input) => Ok(SidecarStageInputForm::WrapPieceGroupKey(
                input.received_input_form(),
            )),
            Self::UnwrapPieceGroupKey(input) => Ok(SidecarStageInputForm::UnwrapPieceGroupKey(
                input.received_input_form(),
            )),
            Self::BuildHeaderSidecar(input) => input
                .validate_slot_forms()
                .map(SidecarStageInputForm::BuildHeaderSidecar),
            Self::ValidateManifestAndSidecar(input) => input
                .validate_slot_forms()
                .map(SidecarStageInputForm::ValidateManifestAndSidecar),
        }
    }
}
