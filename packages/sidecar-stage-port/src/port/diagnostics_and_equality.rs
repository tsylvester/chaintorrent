//! Form-descriptor-only secret-free `Debug` and `Display` implementations for [`super`].

use std::fmt::{self, Debug, Display, Formatter};

use super::interface::{
    BuildHeaderSidecarInput, BuildHeaderSidecarPayload, SidecarBuildSourceInput,
    SidecarEncapsulateGroupBuildInput, SidecarKeyedVerificationBuildInput, SidecarStageInput,
    SidecarStageOutput, UnwrapPieceGroupKeyInput, UnwrapPieceGroupKeyOutput,
    UnwrapPieceGroupKeyPayload, WrapPieceGroupKeyInput, WrapPieceGroupKeyPayload,
};

impl Debug for WrapPieceGroupKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrapPieceGroupKeyInput")
            .field("received_input_form", &self.received_input_form())
            .finish()
    }
}

impl Display for WrapPieceGroupKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "WrapPieceGroupKeyInput(encapsulated_key={}, piece_group_key={}, capsule={})",
            self.encapsulated_key,
            self.piece_group_key,
            self.capsule.form_descriptor().name()
        )
    }
}

impl Debug for WrapPieceGroupKeyPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrapPieceGroupKeyPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("input", &self.input)
            .finish()
    }
}

impl Display for WrapPieceGroupKeyPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "WrapPieceGroupKeyPayload({})", self.input)
    }
}

impl Debug for UnwrapPieceGroupKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnwrapPieceGroupKeyInput")
            .field("received_input_form", &self.received_input_form())
            .finish()
    }
}

impl Display for UnwrapPieceGroupKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UnwrapPieceGroupKeyInput(encapsulated_key={}, unwrap_source_kind={})",
            self.encapsulated_key,
            self.unwrap_source.source_kind().name()
        )
    }
}

impl Debug for UnwrapPieceGroupKeyPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnwrapPieceGroupKeyPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("input", &self.input)
            .finish()
    }
}

impl Display for UnwrapPieceGroupKeyPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "UnwrapPieceGroupKeyPayload({})", self.input)
    }
}

impl Debug for UnwrapPieceGroupKeyOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnwrapPieceGroupKeyOutput")
            .field("emitted_output_form", &self.emitted_output_form())
            .finish()
    }
}

impl Display for UnwrapPieceGroupKeyOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UnwrapPieceGroupKeyOutput(piece_group_key={})",
            self.piece_group_key
        )
    }
}

impl Debug for SidecarEncapsulateGroupBuildInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarEncapsulateGroupBuildInput")
            .field("group_index_form", &self.group_index.form())
            .field("wrap_context_form", &self.wrap_context.form())
            .field(
                "kem_encapsulation_context_form",
                &self.kem_encapsulation_context.form(),
            )
            .field("piece_group_key_slot", &self.piece_group_key_slot_form())
            .field("capsule_coins", &self.capsule_coins)
            .finish()
    }
}

impl Display for SidecarEncapsulateGroupBuildInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SidecarEncapsulateGroupBuildInput(piece_group_key={}, has_capsule_coins={})",
            self.piece_group_key,
            self.capsule_coins.is_some()
        )
    }
}

impl Debug for SidecarKeyedVerificationBuildInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarKeyedVerificationBuildInput")
            .field("verification_secret_form", &self.verification_secret.form())
            .field("capsule_coins", &self.capsule_coins)
            .finish()
    }
}

impl Display for SidecarKeyedVerificationBuildInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SidecarKeyedVerificationBuildInput(verification_secret={}, has_capsule_coins={})",
            self.verification_secret,
            self.capsule_coins.is_some()
        )
    }
}

impl Debug for SidecarBuildSourceInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncapsulateAndWrap {
                wrap_context_form,
                kem_encapsulation_context_form,
                group_index_form,
                piece_group_key_slot,
                groups,
                keyed_verification,
            } => f
                .debug_struct("SidecarBuildSourceInput::EncapsulateAndWrap")
                .field("wrap_context_form", wrap_context_form)
                .field(
                    "kem_encapsulation_context_form",
                    kem_encapsulation_context_form,
                )
                .field("group_index_form", group_index_form)
                .field("piece_group_key_slot", piece_group_key_slot)
                .field("group_count", &groups.len())
                .field("keyed_verification", keyed_verification)
                .finish(),
            Self::PreWrappedEntries {
                wrap_context_form,
                kem_encapsulation_context_form,
                group_index_form,
                entry_form,
                entries,
                keyed_verification_entry,
                keyed_verification_secret,
            } => f
                .debug_struct("SidecarBuildSourceInput::PreWrappedEntries")
                .field("wrap_context_form", wrap_context_form)
                .field(
                    "kem_encapsulation_context_form",
                    kem_encapsulation_context_form,
                )
                .field("group_index_form", group_index_form)
                .field("entry_form", entry_form)
                .field("entry_count", &entries.len())
                .field(
                    "has_keyed_verification_entry",
                    &keyed_verification_entry.is_some(),
                )
                .field(
                    "keyed_verification_secret_form",
                    &keyed_verification_secret.as_ref().map(|s| s.form()),
                )
                .finish(),
        }
    }
}

impl Display for SidecarBuildSourceInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncapsulateAndWrap {
                groups,
                keyed_verification,
                ..
            } => write!(
                f,
                "SidecarBuildSourceInput(mode={}, group_count={}, has_keyed_verification={})",
                self.source_mode().name(),
                groups.len(),
                keyed_verification.is_some()
            ),
            Self::PreWrappedEntries {
                entries,
                keyed_verification_entry,
                ..
            } => write!(
                f,
                "SidecarBuildSourceInput(mode={}, entry_count={}, has_keyed_verification_entry={})",
                self.source_mode().name(),
                entries.len(),
                keyed_verification_entry.is_some()
            ),
        }
    }
}

impl Debug for BuildHeaderSidecarInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuildHeaderSidecarInput")
            .field("received_input_form", &self.received_input_form())
            .field("build_source", &self.build_source)
            .finish()
    }
}

impl Display for BuildHeaderSidecarInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BuildHeaderSidecarInput(deployment_id={}, build_source={})",
            self.deployment_id, self.build_source
        )
    }
}

impl Debug for BuildHeaderSidecarPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuildHeaderSidecarPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("input", &self.input)
            .finish()
    }
}

impl Display for BuildHeaderSidecarPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "BuildHeaderSidecarPayload({})", self.input)
    }
}

impl Debug for SidecarStageInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageInput")
            .field("operation_kind", &self.operation_kind())
            .field("received_input_form", &self.received_input_form())
            .finish()
    }
}

impl Display for SidecarStageInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrapPieceGroupKey(input) => write!(f, "SidecarStageInput({input})"),
            Self::UnwrapPieceGroupKey(input) => write!(f, "SidecarStageInput({input})"),
            Self::BuildHeaderSidecar(input) => write!(f, "SidecarStageInput({input})"),
            Self::ValidateManifestAndSidecar(input) => write!(
                f,
                "SidecarStageInput(ValidateManifestAndSidecar(scope={}, locator_count={}))",
                input.verification_carrier.target_scope().name(),
                input.sidecar_locators.len()
            ),
        }
    }
}

impl Debug for SidecarStageOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageOutput")
            .field("operation_kind", &self.operation_kind())
            .field("emitted_output_form", &self.emitted_output_form())
            .finish()
    }
}

impl Display for SidecarStageOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrapPieceGroupKey(output) => write!(
                f,
                "SidecarStageOutput(WrapPieceGroupKey(entry_form={}))",
                output.sidecar_entry.form_descriptor().name()
            ),
            Self::UnwrapPieceGroupKey(output) => write!(f, "SidecarStageOutput({output})"),
            Self::BuildHeaderSidecar(output) => write!(
                f,
                "SidecarStageOutput(BuildHeaderSidecar(entry_form={}))",
                output.sidecar_bundle.form().entry_form.name()
            ),
            Self::ValidateManifestAndSidecar(output) => write!(
                f,
                "SidecarStageOutput(ValidateManifestAndSidecar(scope={}))",
                output.validated_gate.form().target_scope.name()
            ),
        }
    }
}
