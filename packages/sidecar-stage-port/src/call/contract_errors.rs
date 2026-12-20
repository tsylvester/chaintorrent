//! `test-support` closed identifier `ALL`/`name`/`wire_code`, secret-free `Debug`/`Display`, constant-time `PartialEq`/`Eq`, and `std::error::Error::source` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use subtle::{Choice, ConstantTimeEq};

use super::interface_contract::{
    SidecarConsumerContractCheck, SidecarConsumerRefusalCategory, SidecarNegativeCallCase,
    SidecarProducerContractCheck, SidecarStageCallCase, SidecarStageConsumerContractError,
    SidecarStageConsumerContractPayload, SidecarStageProducerContractError,
    SidecarStageProducerContractPayload,
};

impl SidecarProducerContractCheck {
    /// Complete ordered slice of all six closed [`SidecarProducerContractCheck`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::RegisteredDeclarationValid,
        Self::WrapOutputReceiptDecode,
        Self::UnwrapOutputKeyReceipt,
        Self::BuildBundleAndOutboard,
        Self::ValidateGateAndPhases,
        Self::EmittedSecretCustody,
    ];

    /// Total canonical lowercase snake-case spelling for this producer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegisteredDeclarationValid => "registered_declaration_valid",
            Self::WrapOutputReceiptDecode => "wrap_output_receipt_decode",
            Self::UnwrapOutputKeyReceipt => "unwrap_output_key_receipt",
            Self::BuildBundleAndOutboard => "build_bundle_and_outboard",
            Self::ValidateGateAndPhases => "validate_gate_and_phases",
            Self::EmittedSecretCustody => "emitted_secret_custody",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RegisteredDeclarationValid => 1_u8,
            Self::WrapOutputReceiptDecode => 2_u8,
            Self::UnwrapOutputKeyReceipt => 3_u8,
            Self::BuildBundleAndOutboard => 4_u8,
            Self::ValidateGateAndPhases => 5_u8,
            Self::EmittedSecretCustody => 6_u8,
        }
    }
}

impl SidecarConsumerRefusalCategory {
    /// Complete ordered slice of all seven closed [`SidecarConsumerRefusalCategory`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::UnacceptedFormDescriptor,
        Self::BoundaryJustOutside,
        Self::PreDecapsulationHashCardOrRelease,
        Self::PreDecapsulationGeometryOrCounterBounds,
        Self::PreDecapsulationLiveSetOrSidecarRoot,
        Self::PreDecapsulationEntryOrCapsule,
        Self::MalformedCanonicalEncoding,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer refusal category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnacceptedFormDescriptor => "unaccepted_form_descriptor",
            Self::BoundaryJustOutside => "boundary_just_outside",
            Self::PreDecapsulationHashCardOrRelease => "pre_decapsulation_hash_card_or_release",
            Self::PreDecapsulationGeometryOrCounterBounds => {
                "pre_decapsulation_geometry_or_counter_bounds"
            }
            Self::PreDecapsulationLiveSetOrSidecarRoot => {
                "pre_decapsulation_live_set_or_sidecar_root"
            }
            Self::PreDecapsulationEntryOrCapsule => "pre_decapsulation_entry_or_capsule",
            Self::MalformedCanonicalEncoding => "malformed_canonical_encoding",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnacceptedFormDescriptor => 1_u8,
            Self::BoundaryJustOutside => 2_u8,
            Self::PreDecapsulationHashCardOrRelease => 3_u8,
            Self::PreDecapsulationGeometryOrCounterBounds => 4_u8,
            Self::PreDecapsulationLiveSetOrSidecarRoot => 5_u8,
            Self::PreDecapsulationEntryOrCapsule => 6_u8,
            Self::MalformedCanonicalEncoding => 7_u8,
        }
    }
}

impl SidecarConsumerContractCheck {
    /// Complete ordered slice of all seven closed [`SidecarConsumerContractCheck`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::AcceptedFormsSucceed,
        Self::UnacceptedDescriptorRefused,
        Self::ExactDeclaredBoundsAdmitted,
        Self::OutsideDeclaredBoundsRejected,
        Self::PreDecapsulationPhaseOrder,
        Self::MalformedEncodingValueRefusal,
        Self::PreEffectSingleUseRecovery,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsSucceed => "accepted_forms_succeed",
            Self::UnacceptedDescriptorRefused => "unaccepted_descriptor_refused",
            Self::ExactDeclaredBoundsAdmitted => "exact_declared_bounds_admitted",
            Self::OutsideDeclaredBoundsRejected => "outside_declared_bounds_rejected",
            Self::PreDecapsulationPhaseOrder => "pre_decapsulation_phase_order",
            Self::MalformedEncodingValueRefusal => "malformed_encoding_value_refusal",
            Self::PreEffectSingleUseRecovery => "pre_effect_single_use_recovery",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AcceptedFormsSucceed => 1_u8,
            Self::UnacceptedDescriptorRefused => 2_u8,
            Self::ExactDeclaredBoundsAdmitted => 3_u8,
            Self::OutsideDeclaredBoundsRejected => 4_u8,
            Self::PreDecapsulationPhaseOrder => 5_u8,
            Self::MalformedEncodingValueRefusal => 6_u8,
            Self::PreEffectSingleUseRecovery => 7_u8,
        }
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

impl Debug for SidecarStageCallCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageCallCase")
            .field("params", &self.params)
            .field("payload", &self.payload)
            .field("expected_output_form", &self.expected_output_form)
            .finish()
    }
}

impl Display for SidecarStageCallCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SidecarStageCallCase(member={}, operation={}, payload={})",
            self.params.identifier.name(),
            self.params.operation_kind().name(),
            self.payload,
        )
    }
}

impl ConstantTimeEq for SidecarStageCallCase {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(
            self.params == other.params && self.expected_output_form == other.expected_output_form,
        )) & self.payload.ct_eq(&other.payload)
    }
}

impl PartialEq for SidecarStageCallCase {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SidecarStageCallCase {}

impl Debug for SidecarNegativeCallCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarNegativeCallCase")
            .field("category", &self.category)
            .field("expected_phase", &self.expected_phase)
            .field("params", &self.params)
            .field("payload", &self.payload)
            .field(
                "expected_unconsumed_descriptors",
                &self.expected_unconsumed_descriptors,
            )
            .finish()
    }
}

impl Display for SidecarNegativeCallCase {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SidecarNegativeCallCase(category={}, member={}, operation={}, payload={})",
            self.category.name(),
            self.params.identifier.name(),
            self.params.operation_kind().name(),
            self.payload,
        )
    }
}

impl ConstantTimeEq for SidecarNegativeCallCase {
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice::from(u8::from(
            self.category == other.category
                && self.expected_phase == other.expected_phase
                && self.params == other.params
                && self.expected_unconsumed_descriptors == other.expected_unconsumed_descriptors,
        )) & self.payload.ct_eq(&other.payload)
    }
}

impl PartialEq for SidecarNegativeCallCase {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SidecarNegativeCallCase {}

impl Debug for SidecarStageProducerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageProducerContractPayload")
            .field("explicit_cases", &self.explicit_cases)
            .finish()
    }
}

impl Display for SidecarStageProducerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SidecarStageProducerContractPayload(explicit_cases={})",
            self.explicit_cases.len(),
        )
    }
}

impl ConstantTimeEq for SidecarStageProducerContractPayload {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_slice_eq(&self.explicit_cases, &other.explicit_cases)
    }
}

impl PartialEq for SidecarStageProducerContractPayload {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SidecarStageProducerContractPayload {}

impl Debug for SidecarStageConsumerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarStageConsumerContractPayload")
            .field("explicit_valid_cases", &self.explicit_valid_cases)
            .field("explicit_negative_cases", &self.explicit_negative_cases)
            .finish()
    }
}

impl Display for SidecarStageConsumerContractPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SidecarStageConsumerContractPayload(explicit_valid_cases={}, explicit_negative_cases={})",
            self.explicit_valid_cases.len(),
            self.explicit_negative_cases.len(),
        )
    }
}

impl ConstantTimeEq for SidecarStageConsumerContractPayload {
    fn ct_eq(&self, other: &Self) -> Choice {
        ct_slice_eq(&self.explicit_valid_cases, &other.explicit_valid_cases)
            & ct_slice_eq(
                &self.explicit_negative_cases,
                &other.explicit_negative_cases,
            )
    }
}

impl PartialEq for SidecarStageConsumerContractPayload {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SidecarStageConsumerContractPayload {}

impl Display for SidecarStageProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TargetMemberNotRegistered { target_member } => write!(
                f,
                "producer contract target member `{}` is not registered or misaligned",
                target_member.name(),
            ),
            Self::ZeroCasesPerOperation => {
                f.write_str("producer contract requires nonzero cases_per_operation")
            }
            Self::CaseCountOverflow => {
                f.write_str("producer contract executed_case_count overflowed u32")
            }
            Self::CaseGenerationFailed {
                check,
                operation_kind,
            } => write!(
                f,
                "producer contract check `{}` failed to generate cases for `{}`",
                check.name(),
                operation_kind.name(),
            ),
            Self::AcceptanceRejectedGeneratedCase {
                check,
                refusal,
                regression,
            } => write!(
                f,
                "producer contract check `{}` rejected generated case #{} for `{}` ({}): {refusal}",
                check.name(),
                regression.case_index,
                regression.target_member.name(),
                regression.operation_kind.name(),
            ),
            Self::CallFailed {
                check,
                error,
                regression,
            } => write!(
                f,
                "producer contract check `{}` call failed on case #{} for `{}` ({}): {error}",
                check.name(),
                regression.case_index,
                regression.target_member.name(),
                regression.operation_kind.name(),
            ),
            Self::EmittedFormMismatch {
                check,
                expected_form,
                actual_form,
                regression,
            } => write!(
                f,
                "producer contract check `{}` form mismatch on case #{} for `{}`: expected {:?}, got {:?}",
                check.name(),
                regression.case_index,
                regression.target_member.name(),
                expected_form.operation_kind().name(),
                actual_form.operation_kind().name(),
            ),
            Self::OutputReceiptDecodeFailed {
                check,
                detail,
                regression,
            } => write!(
                f,
                "producer contract check `{}` output receipt decode failed on case #{} for `{}`: {detail}",
                check.name(),
                regression.case_index,
                regression.target_member.name(),
            ),
            Self::CustodyOrDiagnosticViolation {
                check,
                operation_kind,
                regression,
            } => write!(
                f,
                "producer contract check `{}` custody or diagnostic invariant failed on case #{} for `{}` ({})",
                check.name(),
                regression.case_index,
                regression.target_member.name(),
                operation_kind.name(),
            ),
        }
    }
}

impl Error for SidecarStageProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CallFailed { error, .. } => Some(error.as_ref()),
            Self::AcceptanceRejectedGeneratedCase { refusal, .. } => Some(refusal),
            Self::OutputReceiptDecodeFailed { detail, .. } => detail.callee_source(),
            Self::TargetMemberNotRegistered { .. }
            | Self::ZeroCasesPerOperation
            | Self::CaseCountOverflow
            | Self::CaseGenerationFailed { .. }
            | Self::EmittedFormMismatch { .. }
            | Self::CustodyOrDiagnosticViolation { .. } => None,
        }
    }
}

impl Display for SidecarStageConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TargetMemberNotRegistered { target_member } => write!(
                f,
                "consumer contract target member `{}` is not registered or misaligned",
                target_member.name(),
            ),
            Self::ZeroCasesPerCategory => {
                f.write_str("consumer contract requires nonzero cases_per_category")
            }
            Self::CaseCountOverflow => {
                f.write_str("consumer contract executed_case_count overflowed u32")
            }
            Self::CaseGenerationFailed { check, category } => write!(
                f,
                "consumer contract check `{}` failed to generate cases (category={:?})",
                check.name(),
                category.map(SidecarConsumerRefusalCategory::name),
            ),
            Self::AcceptedOrBoundaryCaseRefused {
                check,
                error,
                regression,
            } => write!(
                f,
                "consumer contract check `{}` refused valid/boundary case #{} for `{}`: {error}",
                check.name(),
                regression.case_index,
                regression.target_member.name(),
            ),
            Self::NegativeCaseSucceeded {
                check,
                category,
                emitted_form,
                regression,
            } => write!(
                f,
                "consumer contract check `{}` category `{}` unexpectedly succeeded on case #{} emitting `{}`",
                check.name(),
                category.name(),
                regression.case_index,
                emitted_form.operation_kind().name(),
            ),
            Self::UnexpectedFailureDisposition {
                check,
                category,
                actual_disposition,
                error,
                regression,
            } => write!(
                f,
                "consumer contract check `{}` category `{}` returned `{}` instead of `value_refusal` on case #{}: {error}",
                check.name(),
                category.name(),
                actual_disposition.name(),
                regression.case_index,
            ),
            Self::ValidationPhaseOrderMismatch {
                check,
                expected_phase,
                actual_phase,
                error,
                regression,
            } => write!(
                f,
                "consumer contract check `{}` expected phase `{}` but got {:?} on case #{}: {error}",
                check.name(),
                expected_phase.name(),
                actual_phase.map(crate::declaration::SidecarValidationPhase::name),
                regression.case_index,
            ),
            Self::SingleUseRecoveryMismatch {
                check,
                expected_descriptors,
                actual_descriptors,
                regression,
            } => write!(
                f,
                "consumer contract check `{}` single-use recovery mismatch on case #{}: expected {} descriptors, got {}",
                check.name(),
                regression.case_index,
                expected_descriptors.len(),
                actual_descriptors.len(),
            ),
        }
    }
}

impl Error for SidecarStageConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AcceptedOrBoundaryCaseRefused { error, .. }
            | Self::UnexpectedFailureDisposition { error, .. }
            | Self::ValidationPhaseOrderMismatch { error, .. } => Some(error.as_ref()),
            Self::TargetMemberNotRegistered { .. }
            | Self::ZeroCasesPerCategory
            | Self::CaseCountOverflow
            | Self::CaseGenerationFailed { .. }
            | Self::NegativeCaseSucceeded { .. }
            | Self::SingleUseRecoveryMismatch { .. } => None,
        }
    }
}
