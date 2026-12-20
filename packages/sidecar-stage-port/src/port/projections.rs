//! Non-consuming custody-slot, source/carrier, and per-operation/unified form-descriptor projections for [`super`].

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleVerificationSecretForm;
use protocol_products::piece_geometry::GroupIndexForm;

use crate::declaration::{
    HeaderSidecarBundleForm, KeyCustodyLifecycleMode, SidecarBuildInputForm,
    SidecarBuildSourceMode, SidecarBuildSourceSlotForm, SidecarDeploymentIdentityInput,
    SidecarEncapsulatedKeyInput, SidecarKeySlotForm, SidecarPieceGroupKeyInput,
    SidecarPieceGroupKeyOutput, SidecarPieceGroupKeySlotForm, SidecarStageInputForm,
    SidecarStageOperationKind, SidecarStageOutputForm, SidecarUnwrapInputForm,
    SidecarUnwrapOutputForm, SidecarUnwrapSourceKind, SidecarUnwrapSourceSlotForm,
    SidecarValidateInputForm, SidecarValidationTargetScope, SidecarVerificationCarrierForm,
    SidecarWrapInputForm, SidecarWrapOutputForm, ValidatedSidecarGateForm,
};
use crate::derivation_context::DerivationContextForm;

use super::interface::{
    BuildHeaderSidecarInput, BuildHeaderSidecarOutput, BuildHeaderSidecarPayload,
    SidecarBuildSourceInput, SidecarEncapsulateGroupBuildInput, SidecarStageInput,
    SidecarStageOutput, SidecarUnwrapSourceInput, SidecarVerificationCarrierInput,
    UnwrapPieceGroupKeyInput, UnwrapPieceGroupKeyOutput, UnwrapPieceGroupKeyPayload,
    ValidateManifestAndSidecarInput, ValidateManifestAndSidecarOutput,
    ValidateManifestAndSidecarPayload, WrapPieceGroupKeyInput, WrapPieceGroupKeyOutput,
    WrapPieceGroupKeyPayload,
};

const fn project_encapsulated_key_slot_form(
    carrier: &SidecarEncapsulatedKeyInput,
) -> SidecarKeySlotForm {
    match carrier {
        SidecarEncapsulatedKeyInput::MultiUseInMemory(key) => SidecarKeySlotForm {
            credential_form: key.form_descriptor().credential_form(),
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        },
        SidecarEncapsulatedKeyInput::SingleUseMoveOnly(key) => SidecarKeySlotForm {
            credential_form: key.form_descriptor().credential_form(),
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        },
    }
}

const fn project_piece_group_key_input_slot_form(
    carrier: &SidecarPieceGroupKeyInput,
) -> SidecarPieceGroupKeySlotForm {
    match carrier {
        SidecarPieceGroupKeyInput::MultiUseInMemory(key) => SidecarPieceGroupKeySlotForm {
            counter_layout: key.form_descriptor().counter_layout(),
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        },
        SidecarPieceGroupKeyInput::SingleUseMoveOnly(key) => SidecarPieceGroupKeySlotForm {
            counter_layout: key.form_descriptor().counter_layout(),
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        },
    }
}

const fn project_piece_group_key_output_slot_form(
    carrier: &SidecarPieceGroupKeyOutput,
) -> SidecarPieceGroupKeySlotForm {
    match carrier {
        SidecarPieceGroupKeyOutput::MultiUseInMemory(key) => SidecarPieceGroupKeySlotForm {
            counter_layout: key.form_descriptor().counter_layout(),
            custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
        },
        SidecarPieceGroupKeyOutput::SingleUseMoveOnly(key) => SidecarPieceGroupKeySlotForm {
            counter_layout: key.form_descriptor().counter_layout(),
            custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
        },
    }
}

impl WrapPieceGroupKeyInput {
    /// Projects the closed [`SidecarKeySlotForm`] of `self.encapsulated_key` without consuming single-use custody or reading secret bytes.
    #[must_use]
    pub const fn encapsulated_key_slot_form(&self) -> SidecarKeySlotForm {
        project_encapsulated_key_slot_form(&self.encapsulated_key)
    }

    /// Projects the closed [`SidecarPieceGroupKeySlotForm`] of `self.piece_group_key` without consuming single-use custody or reading secret bytes.
    #[must_use]
    pub const fn piece_group_key_slot_form(&self) -> SidecarPieceGroupKeySlotForm {
        project_piece_group_key_input_slot_form(&self.piece_group_key)
    }

    /// Projects the closed [`SidecarWrapInputForm`] across all seven input slots without decoding payloads or touching secret bytes.
    #[must_use]
    pub const fn received_input_form(&self) -> SidecarWrapInputForm {
        SidecarWrapInputForm {
            wrap_context_form: self.wrap_context.form(),
            encapsulated_key_slot: self.encapsulated_key_slot_form(),
            piece_group_key_slot: self.piece_group_key_slot_form(),
            deployment_id_form: self.deployment_id.form_descriptor(),
            parameter_set_digest_form: self.parameter_set_digest.form_descriptor(),
            group_index_form: self.group_index.form(),
            capsule_form: self.capsule.form_descriptor(),
        }
    }
}

impl WrapPieceGroupKeyPayload {
    /// Projects the closed [`SidecarWrapInputForm`] of `self.input`.
    #[must_use]
    pub const fn received_input_form(&self) -> SidecarWrapInputForm {
        self.input.received_input_form()
    }
}

impl WrapPieceGroupKeyOutput {
    /// Projects the closed [`SidecarWrapOutputForm`] emitted by piece-group key wrapping.
    #[must_use]
    pub const fn emitted_output_form(&self) -> SidecarWrapOutputForm {
        SidecarWrapOutputForm {
            wrapped_piece_group_key_form: self.wrapped_piece_group_key.form_descriptor(),
            sidecar_entry_form: self.sidecar_entry.form_descriptor(),
        }
    }
}

impl SidecarUnwrapSourceInput {
    /// Projects the closed [`SidecarUnwrapSourceKind`] classifying this unwrap source carrier.
    #[must_use]
    pub const fn source_kind(&self) -> SidecarUnwrapSourceKind {
        match self {
            Self::SidecarEntry(_) => SidecarUnwrapSourceKind::SidecarEntry,
            Self::StandaloneWrappedKey { .. } => SidecarUnwrapSourceKind::StandaloneWrappedKey,
        }
    }

    /// Projects the closed [`SidecarUnwrapSourceSlotForm`] without decoding payload bytes.
    #[must_use]
    pub const fn slot_form(&self) -> SidecarUnwrapSourceSlotForm {
        match self {
            Self::SidecarEntry(entry) => {
                SidecarUnwrapSourceSlotForm::SidecarEntry(entry.form_descriptor())
            }
            Self::StandaloneWrappedKey {
                wrapped_key,
                credential_form,
            } => SidecarUnwrapSourceSlotForm::StandaloneWrappedKey {
                wrapped_key_form: wrapped_key.form_descriptor(),
                credential_form: *credential_form,
            },
        }
    }
}

impl UnwrapPieceGroupKeyInput {
    /// Projects the closed [`SidecarKeySlotForm`] of `self.encapsulated_key` without consuming single-use custody or reading secret bytes.
    #[must_use]
    pub const fn encapsulated_key_slot_form(&self) -> SidecarKeySlotForm {
        project_encapsulated_key_slot_form(&self.encapsulated_key)
    }

    /// Projects the closed [`SidecarUnwrapInputForm`] across all six input slots without decoding payloads or touching secret bytes.
    #[must_use]
    pub const fn received_input_form(&self) -> SidecarUnwrapInputForm {
        SidecarUnwrapInputForm {
            wrap_context_form: self.wrap_context.form(),
            encapsulated_key_slot: self.encapsulated_key_slot_form(),
            unwrap_source_slot: self.unwrap_source.slot_form(),
            deployment_id_form: self.deployment_id.form_descriptor(),
            parameter_set_digest_form: self.parameter_set_digest.form_descriptor(),
            group_index_form: self.group_index.form(),
        }
    }
}

impl UnwrapPieceGroupKeyPayload {
    /// Projects the closed [`SidecarUnwrapInputForm`] of `self.input`.
    #[must_use]
    pub const fn received_input_form(&self) -> SidecarUnwrapInputForm {
        self.input.received_input_form()
    }
}

impl UnwrapPieceGroupKeyOutput {
    /// Projects the closed [`SidecarPieceGroupKeySlotForm`] of `self.piece_group_key` without consuming single-use custody or reading secret bytes.
    #[must_use]
    pub const fn piece_group_key_slot_form(&self) -> SidecarPieceGroupKeySlotForm {
        project_piece_group_key_output_slot_form(&self.piece_group_key)
    }

    /// Projects the closed [`SidecarUnwrapOutputForm`] emitted by piece-group key unwrapping.
    #[must_use]
    pub const fn emitted_output_form(&self) -> SidecarUnwrapOutputForm {
        SidecarUnwrapOutputForm {
            emitted_piece_group_key_slot: self.piece_group_key_slot_form(),
        }
    }
}

impl SidecarEncapsulateGroupBuildInput {
    /// Projects the closed [`SidecarPieceGroupKeySlotForm`] of `self.piece_group_key` without consuming single-use custody or reading secret bytes.
    #[must_use]
    pub const fn piece_group_key_slot_form(&self) -> SidecarPieceGroupKeySlotForm {
        project_piece_group_key_input_slot_form(&self.piece_group_key)
    }
}

impl SidecarBuildSourceInput {
    /// Projects the closed [`SidecarBuildSourceMode`] classifying this header-sidecar build source.
    #[must_use]
    pub const fn source_mode(&self) -> SidecarBuildSourceMode {
        match self {
            Self::EncapsulateAndWrap { .. } => SidecarBuildSourceMode::EncapsulateAndWrap,
            Self::PreWrappedEntries { .. } => SidecarBuildSourceMode::PreWrappedEntries,
        }
    }

    /// Projects the closed [`SidecarBuildSourceSlotForm`] of this build source.
    #[must_use]
    pub const fn build_source_slot_form(&self) -> SidecarBuildSourceSlotForm {
        match self {
            Self::EncapsulateAndWrap {
                piece_group_key_slot,
                ..
            } => SidecarBuildSourceSlotForm::EncapsulateAndWrap {
                piece_group_key_slot: *piece_group_key_slot,
            },
            Self::PreWrappedEntries { entry_form, .. } => {
                SidecarBuildSourceSlotForm::PreWrappedEntries {
                    entry_form: *entry_form,
                }
            }
        }
    }

    /// Projects the declared batch `SidecarKeyWrap` [`DerivationContextForm`].
    #[must_use]
    pub const fn wrap_context_form(&self) -> DerivationContextForm {
        match self {
            Self::EncapsulateAndWrap {
                wrap_context_form, ..
            }
            | Self::PreWrappedEntries {
                wrap_context_form, ..
            } => *wrap_context_form,
        }
    }

    /// Projects the declared optional capsule-coin / KEM-encapsulation [`DerivationContextForm`].
    #[must_use]
    pub const fn kem_encapsulation_context_form(&self) -> Option<DerivationContextForm> {
        match self {
            Self::EncapsulateAndWrap {
                kem_encapsulation_context_form,
                ..
            } => Some(*kem_encapsulation_context_form),
            Self::PreWrappedEntries {
                kem_encapsulation_context_form,
                ..
            } => *kem_encapsulation_context_form,
        }
    }

    /// Projects the declared batch [`GroupIndexForm`].
    #[must_use]
    pub const fn group_index_form(&self) -> GroupIndexForm {
        match self {
            Self::EncapsulateAndWrap {
                group_index_form, ..
            }
            | Self::PreWrappedEntries {
                group_index_form, ..
            } => *group_index_form,
        }
    }

    /// Projects the optional [`MerkleVerificationSecretForm`] when Option C1 `Keyed` verification secret material is carried.
    #[must_use]
    pub const fn keyed_verification_secret_form(&self) -> Option<MerkleVerificationSecretForm> {
        match self {
            Self::EncapsulateAndWrap {
                keyed_verification, ..
            } => match keyed_verification {
                Some(kv) => Some(kv.verification_secret.form()),
                None => None,
            },
            Self::PreWrappedEntries {
                keyed_verification_secret,
                ..
            } => match keyed_verification_secret {
                Some(secret) => Some(secret.form()),
                None => None,
            },
        }
    }
}

impl BuildHeaderSidecarInput {
    /// Projects the closed [`DeploymentIdFormDescriptor`] of `self.deployment_id` without consuming single-use custody.
    #[must_use]
    pub const fn deployment_identity_form_descriptor(&self) -> DeploymentIdFormDescriptor {
        match &self.deployment_id {
            SidecarDeploymentIdentityInput::MultiUseInMemory(id) => id.form_descriptor(),
            SidecarDeploymentIdentityInput::SingleUseMoveOnly(id) => id.form_descriptor(),
        }
    }

    /// Projects the closed [`SidecarBuildInputForm`] across all twelve input slots without decoding payloads or touching secret bytes.
    #[must_use]
    pub const fn received_input_form(&self) -> SidecarBuildInputForm {
        SidecarBuildInputForm {
            wrap_context_form: self.build_source.wrap_context_form(),
            kem_encapsulation_context_form: self.build_source.kem_encapsulation_context_form(),
            compatibility_statement_form: self.compatibility_statement.form_descriptor(),
            deployment_id_form: self.deployment_identity_form_descriptor(),
            deployment_id_custody: self.deployment_id.custody_mode(),
            parameter_set_form: self.parameter_set.form_descriptor(),
            piece_geometry_form: self.piece_geometry.form(),
            group_index_form: self.build_source.group_index_form(),
            ciphertext_root_form: self.ciphertext_root.form(),
            plaintext_commitment_form: self.plaintext_commitment.form(),
            build_source_slot: self.build_source.build_source_slot_form(),
            keyed_verification_secret_form: self.build_source.keyed_verification_secret_form(),
        }
    }
}

impl BuildHeaderSidecarPayload {
    /// Projects the closed [`SidecarBuildInputForm`] of `self.input`.
    #[must_use]
    pub const fn received_input_form(&self) -> SidecarBuildInputForm {
        self.input.received_input_form()
    }
}

impl BuildHeaderSidecarOutput {
    /// Projects the closed [`HeaderSidecarBundleForm`] emitted by header-sidecar construction.
    #[must_use]
    pub const fn emitted_output_form(&self) -> HeaderSidecarBundleForm {
        self.sidecar_bundle.form()
    }
}

impl SidecarVerificationCarrierInput {
    /// Projects the closed [`SidecarValidationTargetScope`] classifying this verification carrier.
    #[must_use]
    pub const fn target_scope(&self) -> SidecarValidationTargetScope {
        match self {
            Self::FullBundle(_) => SidecarValidationTargetScope::FullSidecarBundle,
            Self::VerifiedGroupSlice { .. } => {
                SidecarValidationTargetScope::SingleGroupVerifiedSlice
            }
        }
    }

    /// Projects the closed [`SidecarVerificationCarrierForm`] without decoding payload bytes.
    #[must_use]
    pub const fn carrier_form(&self) -> SidecarVerificationCarrierForm {
        match self {
            Self::FullBundle(bundle) => SidecarVerificationCarrierForm::FullBundle(bundle.form()),
            Self::VerifiedGroupSlice {
                verified_slice,
                candidate_entry,
                candidate_keyed_verification_entry: _,
            } => SidecarVerificationCarrierForm::VerifiedGroupSlice {
                slice_form: verified_slice.form(),
                entry_form: candidate_entry.form_descriptor(),
            },
        }
    }
}

impl ValidateManifestAndSidecarInput {
    /// Projects the closed [`SidecarValidateInputForm`] across all eleven pre-decapsulation validation slots.
    #[must_use]
    pub const fn received_input_form(&self) -> SidecarValidateInputForm {
        let release_compatibility_set_form = match &self.release_compatibility_set {
            Some(release_set) => Some(release_set.form_descriptor()),
            None => None,
        };
        let group_index_form = match &self.target_group_index {
            Some(group_index) => Some(group_index.form()),
            None => None,
        };
        SidecarValidateInputForm {
            hash_card_form: self.hash_card.form_descriptor(),
            release_compatibility_set_form,
            compatibility_statement_form: self.compatibility_statement.form_descriptor(),
            deployment_id_form: self.deployment_id.form_descriptor(),
            parameter_set_form: self.parameter_set.form_descriptor(),
            piece_geometry_form: self.piece_geometry.form(),
            group_index_form,
            sidecar_root_form: self.expected_sidecar_root.form(),
            locator_set_kind: self.locator_set_kind,
            swarm_codec_kind: self.swarm_codec_kind,
            verification_carrier_form: self.verification_carrier.carrier_form(),
        }
    }
}

impl ValidateManifestAndSidecarPayload {
    /// Projects the closed [`SidecarValidateInputForm`] of `self.input`.
    #[must_use]
    pub const fn received_input_form(&self) -> SidecarValidateInputForm {
        self.input.received_input_form()
    }
}

impl ValidateManifestAndSidecarOutput {
    /// Projects the closed [`ValidatedSidecarGateForm`] emitted by pre-decapsulation validation.
    #[must_use]
    pub const fn emitted_output_form(&self) -> ValidatedSidecarGateForm {
        self.validated_gate.form()
    }
}

impl SidecarStageInput {
    /// Projects the closed [`SidecarStageOperationKind`] identifying the active boundary operation.
    #[must_use]
    pub const fn operation_kind(&self) -> SidecarStageOperationKind {
        match self {
            Self::WrapPieceGroupKey(_) => SidecarStageOperationKind::WrapPieceGroupKey,
            Self::UnwrapPieceGroupKey(_) => SidecarStageOperationKind::UnwrapPieceGroupKey,
            Self::BuildHeaderSidecar(_) => SidecarStageOperationKind::BuildHeaderSidecar,
            Self::ValidateManifestAndSidecar(_) => {
                SidecarStageOperationKind::ValidateManifestAndSidecar
            }
        }
    }

    /// Projects the closed [`SidecarStageInputForm`] without decoding payloads or consuming single-use wrappers.
    #[must_use]
    pub const fn received_input_form(&self) -> SidecarStageInputForm {
        match self {
            Self::WrapPieceGroupKey(input) => {
                SidecarStageInputForm::WrapPieceGroupKey(input.received_input_form())
            }
            Self::UnwrapPieceGroupKey(input) => {
                SidecarStageInputForm::UnwrapPieceGroupKey(input.received_input_form())
            }
            Self::BuildHeaderSidecar(input) => {
                SidecarStageInputForm::BuildHeaderSidecar(input.received_input_form())
            }
            Self::ValidateManifestAndSidecar(input) => {
                SidecarStageInputForm::ValidateManifestAndSidecar(input.received_input_form())
            }
        }
    }
}

impl SidecarStageOutput {
    /// Projects the closed [`SidecarStageOperationKind`] identifying the completed boundary operation.
    #[must_use]
    pub const fn operation_kind(&self) -> SidecarStageOperationKind {
        match self {
            Self::WrapPieceGroupKey(_) => SidecarStageOperationKind::WrapPieceGroupKey,
            Self::UnwrapPieceGroupKey(_) => SidecarStageOperationKind::UnwrapPieceGroupKey,
            Self::BuildHeaderSidecar(_) => SidecarStageOperationKind::BuildHeaderSidecar,
            Self::ValidateManifestAndSidecar(_) => {
                SidecarStageOperationKind::ValidateManifestAndSidecar
            }
        }
    }

    /// Projects the closed [`SidecarStageOutputForm`] emitted by this boundary operation.
    #[must_use]
    pub const fn emitted_output_form(&self) -> SidecarStageOutputForm {
        match self {
            Self::WrapPieceGroupKey(output) => {
                SidecarStageOutputForm::WrapPieceGroupKey(output.emitted_output_form())
            }
            Self::UnwrapPieceGroupKey(output) => {
                SidecarStageOutputForm::UnwrapPieceGroupKey(output.emitted_output_form())
            }
            Self::BuildHeaderSidecar(output) => {
                SidecarStageOutputForm::BuildHeaderSidecar(output.emitted_output_form())
            }
            Self::ValidateManifestAndSidecar(output) => {
                SidecarStageOutputForm::ValidateManifestAndSidecar(output.emitted_output_form())
            }
        }
    }
}
