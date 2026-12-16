//! Non-zero `CipherProvenanceId` constructor/projection and secret-free `Display`/`Error` formatting for [`CipherCompositionRefusal`].

use std::num::NonZeroU64;

use super::interface::{
    CipherCompositionRefusal, CipherProvenanceId, CipherProvenanceIdConstructorParams,
    CipherProvenanceIdTryNewReturn,
};

impl CipherProvenanceId {
    /// Admits a non-zero upstream DAG provenance identifier, refusing `0_u64` with [`CipherCompositionRefusal::ZeroProvenanceIdentifier`].
    pub fn try_new(params: CipherProvenanceIdConstructorParams) -> CipherProvenanceIdTryNewReturn {
        match NonZeroU64::new(params.raw_id) {
            Some(id) => Ok(Self { id }),
            None => Err(CipherCompositionRefusal::ZeroProvenanceIdentifier),
        }
    }

    /// Projects the validated non-zero `u64` provenance token.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.id.get()
    }
}

impl std::fmt::Display for CipherCompositionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroProvenanceIdentifier => {
                write!(f, "cipher provenance identifier must be non-zero (got 0)")
            }
            Self::PlanCounterLayoutUnsupportedByMember {
                member,
                declared_layout,
                planned_layout,
            } => write!(
                f,
                "cipher member `{}` declares counter layout `{}` and refuses planned layout `{}`",
                member.name(),
                declared_layout.name(),
                planned_layout.name()
            ),
            Self::SuiteGeometryCodecConflict {
                expected_codec,
                actual_geometry_form,
            } => write!(
                f,
                "compatibility suite expects geometry codec `{}` but piece_geometry slot received `{}`",
                expected_codec.name(),
                actual_geometry_form.name()
            ),
            Self::SuiteGeometryExtentWidthConflict {
                expected_extent_width,
                actual_geometry_form,
            } => write!(
                f,
                "compatibility suite expects geometry extent width `{}` but piece_geometry slot received `{}`",
                expected_extent_width.name(),
                actual_geometry_form.name()
            ),
            Self::SlotCounterLayoutConflict {
                slot,
                relation,
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "cipher input slot `{}` violated `{}`: expected counter layout `{}`, got `{}`",
                slot.name(),
                relation.name(),
                expected_layout.name(),
                actual_layout.name()
            ),
            Self::UnacceptedPieceGeometryForm {
                member,
                slot,
                actual_form,
            } => write!(
                f,
                "cipher member `{}` refuses piece geometry form `{}` on slot `{}`",
                member.name(),
                actual_form.name(),
                slot.name()
            ),
            Self::IvCustodyUnsupportedForOperation {
                operation,
                slot,
                relation,
                custody_mode,
            } => write!(
                f,
                "cipher operation `{}` violated `{}` on slot `{}`: custody mode `{}` is disallowed",
                operation.name(),
                relation.name(),
                slot.name(),
                custody_mode.name()
            ),
            Self::IvSlotDescriptorDisagreement {
                slot,
                iv_slot_form,
                iv_form,
            } => write!(
                f,
                "cipher input slot `{}` received inconsistent IV descriptors: slot form `{}` vs IV form `{}`",
                slot.name(),
                iv_slot_form.name(),
                iv_form.name()
            ),
            Self::IvCustodyConflict {
                slot,
                relation,
                expected_custody,
                actual_custody,
            } => write!(
                f,
                "cipher input slot `{}` violated `{}`: expected IV custody `{}`, got `{}`",
                slot.name(),
                relation.name(),
                expected_custody.name(),
                actual_custody.name()
            ),
            Self::UnacceptedIvSlotForm {
                member,
                operation,
                slot,
                actual_form,
            } => write!(
                f,
                "cipher member `{}` refuses IV slot form `{}` for operation `{}` on slot `{}`",
                member.name(),
                actual_form.name(),
                operation.name(),
                slot.name()
            ),
            Self::UnexpectedSingleUseIvWrapper {
                slot,
                custody_mode,
                actual_single_use_form,
            } => write!(
                f,
                "cipher input slot `{}` under IV custody `{}` received unexpected single-use wrapper `{actual_single_use_form}`",
                slot.name(),
                custody_mode.name()
            ),
            Self::MissingSingleUseIvWrapper {
                slot,
                custody_mode,
                expected_single_use_form,
            } => write!(
                f,
                "cipher input slot `{}` under IV custody `{}` requires single-use wrapper `{expected_single_use_form}`",
                slot.name(),
                custody_mode.name()
            ),
            Self::IvSingleUseWrapperFormMismatch {
                slot,
                expected_single_use_form,
                actual_single_use_form,
            } => write!(
                f,
                "cipher input slot `{}` expected single-use IV wrapper `{expected_single_use_form}`, got `{actual_single_use_form}`",
                slot.name()
            ),
            Self::KeySlotDescriptorDisagreement {
                slot,
                key_slot_form,
                piece_group_key_form,
            } => write!(
                f,
                "cipher input slot `{}` received inconsistent key descriptors: slot form `{}` vs key form `{}`",
                slot.name(),
                key_slot_form.name(),
                piece_group_key_form.name()
            ),
            Self::KeyCustodyConflict {
                slot,
                relation,
                expected_custody,
                actual_custody,
            } => write!(
                f,
                "cipher input slot `{}` violated `{}`: expected key custody `{}`, got `{}`",
                slot.name(),
                relation.name(),
                expected_custody.name(),
                actual_custody.name()
            ),
            Self::UnacceptedKeySlotForm {
                member,
                slot,
                actual_form,
            } => write!(
                f,
                "cipher member `{}` refuses key slot form `{}` on slot `{}`",
                member.name(),
                actual_form.name(),
                slot.name()
            ),
            Self::KeySecretWrapperFormMismatch {
                slot,
                expected_secret_form,
                actual_secret_form,
            } => write!(
                f,
                "cipher input slot `{}` expected secret wrapper `{expected_secret_form}`, got `{actual_secret_form}`",
                slot.name()
            ),
            Self::UnexpectedSingleUseKeyWrapper {
                slot,
                custody_mode,
                actual_single_use_form,
            } => write!(
                f,
                "cipher input slot `{}` under key custody `{}` received unexpected single-use wrapper `{actual_single_use_form}`",
                slot.name(),
                custody_mode.name()
            ),
            Self::KeySingleUseWrapperFormMismatch {
                slot,
                expected_single_use_form,
                actual_single_use_form,
            } => write!(
                f,
                "cipher input slot `{}` expected single-use key wrapper `{expected_single_use_form}`, got `{actual_single_use_form}`",
                slot.name()
            ),
            Self::InputSlicePayloadKindConflict {
                operation,
                slot,
                relation,
                expected_kind,
                actual_kind,
                actual_form,
            } => write!(
                f,
                "cipher operation `{}` violated `{}` on slot `{}`: expected slice payload kind `{}`, got `{}` (`{}`)",
                operation.name(),
                relation.name(),
                slot.name(),
                expected_kind.name(),
                actual_kind.name(),
                actual_form.name()
            ),
            Self::DeploymentProvenanceConflict {
                relation,
                deployment_id_form,
                iv_source,
                key_source,
                slice_source,
            } => write!(
                f,
                "cipher cross-slot relation `{}` failed for `{}`: iv={}, key={}, slice={}",
                relation.name(),
                deployment_id_form.name(),
                iv_source.get(),
                key_source.get(),
                slice_source.get()
            ),
            Self::GroupIndexProvenanceConflict {
                relation,
                group_index_form,
                key_group_source,
                slice_group_source,
            } => write!(
                f,
                "cipher cross-slot relation `{}` failed for `{}`: key_group={}, slice_group={}",
                relation.name(),
                group_index_form.name(),
                key_group_source.get(),
                slice_group_source.get()
            ),
            Self::GeometryWindowProvenanceConflict {
                relation,
                piece_geometry_form,
                geometry_slot_source,
                slice_window_source,
            } => write!(
                f,
                "cipher cross-slot relation `{}` failed for `{}`: geometry_slot={}, slice_window={}",
                relation.name(),
                piece_geometry_form.name(),
                geometry_slot_source.get(),
                slice_window_source.get()
            ),
        }
    }
}

impl std::error::Error for CipherCompositionRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ZeroProvenanceIdentifier
            | Self::PlanCounterLayoutUnsupportedByMember { .. }
            | Self::SuiteGeometryCodecConflict { .. }
            | Self::SuiteGeometryExtentWidthConflict { .. }
            | Self::SlotCounterLayoutConflict { .. }
            | Self::UnacceptedPieceGeometryForm { .. }
            | Self::IvCustodyUnsupportedForOperation { .. }
            | Self::IvSlotDescriptorDisagreement { .. }
            | Self::IvCustodyConflict { .. }
            | Self::UnacceptedIvSlotForm { .. }
            | Self::UnexpectedSingleUseIvWrapper { .. }
            | Self::MissingSingleUseIvWrapper { .. }
            | Self::IvSingleUseWrapperFormMismatch { .. }
            | Self::KeySlotDescriptorDisagreement { .. }
            | Self::KeyCustodyConflict { .. }
            | Self::UnacceptedKeySlotForm { .. }
            | Self::KeySecretWrapperFormMismatch { .. }
            | Self::UnexpectedSingleUseKeyWrapper { .. }
            | Self::KeySingleUseWrapperFormMismatch { .. }
            | Self::InputSlicePayloadKindConflict { .. }
            | Self::DeploymentProvenanceConflict { .. }
            | Self::GroupIndexProvenanceConflict { .. }
            | Self::GeometryWindowProvenanceConflict { .. } => None,
        }
    }
}
