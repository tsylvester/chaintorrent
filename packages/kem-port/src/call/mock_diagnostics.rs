//! Closed-identifier spellings, `Display`, secret-free `Debug`, and `std::error::Error` diagnostics for `test-support` types in [`super`].

use crate::error::KemStdErrorSource;

use super::interface::{
    KemConsumerContractCheck, KemConsumerContractDeps, KemConsumerContractError,
    KemContractCaseKind, KemContractRegressionCase, KemProducerContractCheck,
    KemProducerContractDeps, KemProducerContractError, TestKemFaultMode,
};

impl TestKemFaultMode {
    /// Complete ordered array of all six closed [`TestKemFaultMode`] variants in ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::Healthy,
        Self::ReturnMemberValueRefusal,
        Self::DropSingleUseOnRefusal,
        Self::AdmitUnacceptedInput,
        Self::CorruptEmittedOutputForm,
        Self::MismatchDecapsulatedKey,
    ];

    /// Total canonical lowercase snake-case spelling for this fault-injection mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::ReturnMemberValueRefusal => "return_member_value_refusal",
            Self::DropSingleUseOnRefusal => "drop_single_use_on_refusal",
            Self::AdmitUnacceptedInput => "admit_unaccepted_input",
            Self::CorruptEmittedOutputForm => "corrupt_emitted_output_form",
            Self::MismatchDecapsulatedKey => "mismatch_decapsulated_key",
        }
    }
}

impl std::fmt::Display for TestKemFaultMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl KemContractCaseKind {
    /// Complete ordered array of all seven closed [`KemContractCaseKind`] variants in ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::ValidLifecycleAndRelatedTuples,
        Self::UnsupportedScopeOrEntitlementGrant,
        Self::UnacceptedSlotDescriptor,
        Self::SingleUseWrapperByteBoundExtreme,
        Self::MalformedProductEncoding,
        Self::WrongPublisherSeedMaterialKind,
        Self::CrossSlotParameterSetDigestMismatch,
    ];

    /// Total canonical lowercase snake-case spelling for this contract case classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidLifecycleAndRelatedTuples => "valid_lifecycle_and_related_tuples",
            Self::UnsupportedScopeOrEntitlementGrant => "unsupported_scope_or_entitlement_grant",
            Self::UnacceptedSlotDescriptor => "unaccepted_slot_descriptor",
            Self::SingleUseWrapperByteBoundExtreme => "single_use_wrapper_byte_bound_extreme",
            Self::MalformedProductEncoding => "malformed_product_encoding",
            Self::WrongPublisherSeedMaterialKind => "wrong_publisher_seed_material_kind",
            Self::CrossSlotParameterSetDigestMismatch => "cross_slot_parameter_set_digest_mismatch",
        }
    }
}

impl std::fmt::Display for KemContractCaseKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl KemProducerContractCheck {
    /// Complete ordered array of all five closed [`KemProducerContractCheck`] variants in ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::SetupEmitsConformingProducts,
        Self::IssueEmitsConformingProductsAndRetainsSecret,
        Self::ReissueEmitsConformingProductsAcrossUnboundedHops,
        Self::EncapsulateEmitsSupplyIndependentCapsuleAndKey,
        Self::DecapsulateAgreesAcrossIssuedAndReissuedCredentials,
    ];

    /// Total canonical lowercase snake-case spelling for this producer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SetupEmitsConformingProducts => "setup_emits_conforming_products",
            Self::IssueEmitsConformingProductsAndRetainsSecret => {
                "issue_emits_conforming_products_and_retains_secret"
            }
            Self::ReissueEmitsConformingProductsAcrossUnboundedHops => {
                "reissue_emits_conforming_products_across_unbounded_hops"
            }
            Self::EncapsulateEmitsSupplyIndependentCapsuleAndKey => {
                "encapsulate_emits_supply_independent_capsule_and_key"
            }
            Self::DecapsulateAgreesAcrossIssuedAndReissuedCredentials => {
                "decapsulate_agrees_across_issued_and_reissued_credentials"
            }
        }
    }
}

impl std::fmt::Display for KemProducerContractCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl KemConsumerContractCheck {
    /// Complete ordered array of all five closed [`KemConsumerContractCheck`] variants in ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::AcceptedFormsAndRelatedTuplesSucceed,
        Self::UnsupportedScopeAndEntitlementGrantRefused,
        Self::UnacceptedSlotDescriptorsRefusedWithRecovery,
        Self::DeclaredByteBoundsEnforcedAtAndOutsideExtremes,
        Self::MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedFormsAndRelatedTuplesSucceed => {
                "accepted_forms_and_related_tuples_succeed"
            }
            Self::UnsupportedScopeAndEntitlementGrantRefused => {
                "unsupported_scope_and_entitlement_grant_refused"
            }
            Self::UnacceptedSlotDescriptorsRefusedWithRecovery => {
                "unaccepted_slot_descriptors_refused_with_recovery"
            }
            Self::DeclaredByteBoundsEnforcedAtAndOutsideExtremes => {
                "declared_byte_bounds_enforced_at_and_outside_extremes"
            }
            Self::MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery => {
                "malformed_encodings_and_cross_slot_mismatches_refused_with_recovery"
            }
        }
    }
}

impl std::fmt::Display for KemConsumerContractCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::fmt::Debug for KemProducerContractDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemProducerContractDeps")
            .field("member", &"dyn_kem_port_member")
            .finish()
    }
}

impl std::fmt::Debug for KemConsumerContractDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemConsumerContractDeps")
            .field("member", &"dyn_kem_port_member")
            .finish()
    }
}

fn fmt_regression_summary(
    f: &mut std::fmt::Formatter<'_>,
    regression: &KemContractRegressionCase,
) -> std::fmt::Result {
    let purpose_name = match regression.delivery_purpose {
        Some(purpose) => purpose.name(),
        None => "none",
    };
    let slot_name = match regression.target_slot {
        Some(slot) => slot.name(),
        None => "none",
    };
    write!(
        f,
        "case_kind={}, operation={}, scope={}, purpose={purpose_name}, slot={slot_name}, seed={}, shrink_step={}",
        regression.case_kind.name(),
        regression.operation.name(),
        regression.identity_scope.name(),
        regression.sample_seed,
        regression.shrink_step,
    )
}

impl std::fmt::Display for KemProducerContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroCasesRequested { identifier } => write!(
                f,
                "kem producer contract refused zero cases_per_scope for {}",
                identifier.name()
            ),
            Self::ExecutionCountOverflow { identifier } => write!(
                f,
                "kem producer contract execution count overflowed u32 for {}",
                identifier.name()
            ),
            Self::AcceptanceComputationFailed { check, refusal } => write!(
                f,
                "kem producer contract check {} failed acceptance computation: {refusal}",
                check.name()
            ),
            Self::UnexpectedCallFailure {
                check,
                disposition,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem producer contract check {} observed unexpected call failure ({}): ",
                    check.name(),
                    disposition.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
            Self::OutputReceiptConformanceFailed {
                check,
                output_slot,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem producer contract check {} output slot {} failed receipt conformance: ",
                    check.name(),
                    output_slot.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
            Self::CrossSlotProvenanceViolation {
                check,
                output_slot,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem producer contract check {} output slot {} violated provenance or custody: ",
                    check.name(),
                    output_slot.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
            Self::DecapsulatedKeyAgreementMismatch {
                check,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem producer contract check {} decapsulated key disagreed with encapsulate: ",
                    check.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
        }
    }
}

impl std::error::Error for KemProducerContractError {
    fn source(&self) -> Option<KemStdErrorSource<'_>> {
        match self {
            Self::AcceptanceComputationFailed { refusal, .. } => Some(refusal),
            Self::ZeroCasesRequested { .. }
            | Self::ExecutionCountOverflow { .. }
            | Self::UnexpectedCallFailure { .. }
            | Self::OutputReceiptConformanceFailed { .. }
            | Self::CrossSlotProvenanceViolation { .. }
            | Self::DecapsulatedKeyAgreementMismatch { .. } => None,
        }
    }
}

impl std::fmt::Display for KemConsumerContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroCasesRequested { identifier } => write!(
                f,
                "kem consumer contract refused zero cases_per_check for {}",
                identifier.name()
            ),
            Self::ExecutionCountOverflow { identifier } => write!(
                f,
                "kem consumer contract execution count overflowed u32 for {}",
                identifier.name()
            ),
            Self::AcceptedTupleRejected {
                check,
                disposition,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem consumer contract check {} rejected accepted tuple ({}): ",
                    check.name(),
                    disposition.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
            Self::UnacceptedFormOrGrantAdmitted {
                check,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem consumer contract check {} admitted unaccepted form or entitlement grant: ",
                    check.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
            Self::BoundExtremeViolation {
                check,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem consumer contract check {} violated declared byte-bound extreme: ",
                    check.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
            Self::MalformedOrCrossSlotMismatchAdmitted {
                check,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem consumer contract check {} admitted malformed encoding or cross-slot mismatch: ",
                    check.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
            Self::UnexpectedFailureDisposition {
                check,
                expected,
                actual,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem consumer contract check {} expected disposition {} but observed {}: ",
                    check.name(),
                    expected.name(),
                    actual.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
            Self::SingleUseInputNotRecoveredOnRefusal {
                check,
                operation,
                minimized_regression,
            } => {
                write!(
                    f,
                    "kem consumer contract check {} failed single-use recovery on {}: ",
                    check.name(),
                    operation.name()
                )?;
                fmt_regression_summary(f, minimized_regression)
            }
        }
    }
}

impl std::error::Error for KemConsumerContractError {
    fn source(&self) -> Option<KemStdErrorSource<'_>> {
        match self {
            Self::ZeroCasesRequested { .. }
            | Self::ExecutionCountOverflow { .. }
            | Self::AcceptedTupleRejected { .. }
            | Self::UnacceptedFormOrGrantAdmitted { .. }
            | Self::BoundExtremeViolation { .. }
            | Self::MalformedOrCrossSlotMismatchAdmitted { .. }
            | Self::UnexpectedFailureDisposition { .. }
            | Self::SingleUseInputNotRecoveredOnRefusal { .. } => None,
        }
    }
}
