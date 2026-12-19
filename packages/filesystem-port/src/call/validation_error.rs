//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::FilesystemCallValidationError`] and `test-support` contract-runner errors.

use crate::declaration::FilesystemOutputFormDescriptor;

use super::interface::FilesystemCallValidationError;

pub(super) fn fmt_output_form_summary(
    form: FilesystemOutputFormDescriptor,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "output_form(op={}, scope={}, path_kind={}, permission={}, max_bytes={}, merkle_present={})",
        form.operation_kind().name(),
        form.holder_scope().name(),
        form.committed_path_form().kind().name(),
        form.applied_permission_form().name(),
        form.max_output_bytes(),
        form.verified_merkle_root_form().is_some(),
    )
}

impl std::fmt::Display for FilesystemCallValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReadOnlyStageDisallowsKeyResume { operation_kind } => write!(
                f,
                "read-only filesystem operation {} disallows ResumeByKey invocation",
                operation_kind.name()
            ),
            Self::WritePayloadBytesExceedStageCeiling {
                actual_bytes,
                declared_write_max_bytes,
                stage_max_io_bytes,
            } => write!(
                f,
                "write payload byte length {actual_bytes} exceeds declared write max_payload_bytes {declared_write_max_bytes} or stage max_io_bytes {stage_max_io_bytes}"
            ),
            Self::ResumeExpectedBytesExceedStageCeiling {
                expected_bytes,
                declared_write_max_bytes,
                stage_max_io_bytes,
            } => write!(
                f,
                "resume expected byte length {expected_bytes} exceeds declared write max_payload_bytes {declared_write_max_bytes} or stage max_io_bytes {stage_max_io_bytes}"
            ),
            Self::SingleUseDeploymentValueDisagreement => f.write_str(
                "single-use deployment token 64-byte value disagrees with identity-partitioned deployment path",
            ),
            Self::ContentAddressedMerkleRootDisagreement => f.write_str(
                "decoded MerkleRootProduct commitment disagrees with content-addressed target MerkleRoot",
            ),
            Self::EmittedOutputFormDisagreement { expected, actual } => {
                f.write_str("emitted filesystem output form ")?;
                fmt_output_form_summary(*actual, f)?;
                f.write_str(" disagrees with expected ")?;
                fmt_output_form_summary(*expected, f)
            }
            Self::MerkleCommitment(inner) => {
                write!(f, "filesystem Merkle commitment conformance failure: {inner}")
            }
            Self::SecretWrapper(inner) => {
                write!(f, "filesystem secret-custody conformance failure: {inner}")
            }
        }
    }
}

impl std::error::Error for FilesystemCallValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MerkleCommitment(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
            Self::ReadOnlyStageDisallowsKeyResume { .. }
            | Self::WritePayloadBytesExceedStageCeiling { .. }
            | Self::ResumeExpectedBytesExceedStageCeiling { .. }
            | Self::SingleUseDeploymentValueDisagreement
            | Self::ContentAddressedMerkleRootDisagreement
            | Self::EmittedOutputFormDisagreement { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl std::fmt::Display for super::interface::FilesystemProducerContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnregisteredMember { identifier } => write!(
                f,
                "filesystem producer contract member {} is unregistered or miskeyed",
                identifier.name()
            ),
            Self::SampleCaseCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "filesystem producer contract sample_case_count {actual_count} lies outside {min_count}..={max_count}"
            ),
            Self::EmptyAdmittedStagePlans => {
                f.write_str("filesystem producer contract admitted_stage_plans cannot be empty")
            }
            Self::StagePlanCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "filesystem producer contract stage plan count {actual_count} exceeds maximum {max_count}"
            ),
            Self::PlanNotAdmittedByDeclaration {
                plan_params,
                refusal,
            } => write!(
                f,
                "stage plan ({}, {}) not admitted by member declaration: {refusal}",
                plan_params.holder_scope().name(),
                plan_params.operation_kind().name()
            ),
            Self::StrategyGeneration { check_kind, reason } => write!(
                f,
                "proptest sample generation failed during {}: {reason}",
                check_kind.name()
            ),
            Self::UnexpectedCallFailure {
                check_kind,
                plan_params,
                error,
            } => write!(
                f,
                "unexpected call_filesystem failure during {} on ({}, {}): {error}",
                check_kind.name(),
                plan_params.holder_scope().name(),
                plan_params.operation_kind().name()
            ),
            Self::OutputConformanceViolation {
                check_kind,
                expected_form,
                actual_form,
            } => {
                write!(
                    f,
                    "output conformance violation during {}: actual ",
                    check_kind.name()
                )?;
                fmt_output_form_summary(*actual_form, f)?;
                f.write_str(" disagreed with expected ")?;
                fmt_output_form_summary(*expected_form, f)
            }
            Self::CaseCounterOverflow => {
                f.write_str("filesystem producer contract verified case counter overflowed u32")
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl std::error::Error for super::interface::FilesystemProducerContractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PlanNotAdmittedByDeclaration { refusal, .. } => Some(refusal),
            Self::UnexpectedCallFailure { error, .. } => Some(error.as_ref()),
            Self::UnregisteredMember { .. }
            | Self::SampleCaseCountOutOfBounds { .. }
            | Self::EmptyAdmittedStagePlans
            | Self::StagePlanCountExceedsMaximum { .. }
            | Self::StrategyGeneration { .. }
            | Self::OutputConformanceViolation { .. }
            | Self::CaseCounterOverflow => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl std::fmt::Display for super::interface::FilesystemConsumerContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnregisteredMember { identifier } => write!(
                f,
                "filesystem consumer contract member {} is unregistered or miskeyed",
                identifier.name()
            ),
            Self::SampleCaseCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "filesystem consumer contract sample_case_count {actual_count} lies outside {min_count}..={max_count}"
            ),
            Self::EmptyAdmittedStagePlans => {
                f.write_str("filesystem consumer contract admitted_stage_plans cannot be empty")
            }
            Self::StagePlanCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "filesystem consumer contract stage plan count {actual_count} exceeds maximum {max_count}"
            ),
            Self::PlanNotAdmittedByDeclaration {
                plan_params,
                refusal,
            } => write!(
                f,
                "stage plan ({}, {}) not admitted by member declaration: {refusal}",
                plan_params.holder_scope().name(),
                plan_params.operation_kind().name()
            ),
            Self::StrategyGeneration { check_kind, reason } => write!(
                f,
                "proptest sample generation failed during {}: {reason}",
                check_kind.name()
            ),
            Self::AcceptedInputRejected {
                check_kind,
                plan_params,
                error,
            } => write!(
                f,
                "accepted input rejected during {} on ({}, {}): {error}",
                check_kind.name(),
                plan_params.holder_scope().name(),
                plan_params.operation_kind().name()
            ),
            Self::CaseCounterOverflow => {
                f.write_str("filesystem consumer contract verified case counter overflowed u32")
            }
            Self::UnacceptedDescriptorAdmitted {
                check_kind,
                plan_params,
            } => write!(
                f,
                "unaccepted descriptor admitted during {} on ({}, {})",
                check_kind.name(),
                plan_params.holder_scope().name(),
                plan_params.operation_kind().name()
            ),
            Self::OutsideBoundInputAdmitted {
                check_kind,
                plan_params,
            } => write!(
                f,
                "outside-bound input admitted during {} on ({}, {})",
                check_kind.name(),
                plan_params.holder_scope().name(),
                plan_params.operation_kind().name()
            ),
            Self::MalformedEncodingAdmitted {
                check_kind,
                plan_params,
            } => write!(
                f,
                "malformed product encoding or mismatched value admitted during {} on ({}, {})",
                check_kind.name(),
                plan_params.holder_scope().name(),
                plan_params.operation_kind().name()
            ),
            Self::WrongFailureDisposition {
                check_kind,
                expected,
                actual,
            } => write!(
                f,
                "wrong failure disposition during {}: expected {}, got {}",
                check_kind.name(),
                expected.name(),
                actual.name()
            ),
            Self::MissingSingleUseRecovery {
                check_kind,
                plan_params,
            } => write!(
                f,
                "missing or unexpected single-use/secret recovery during {} on ({}, {})",
                check_kind.name(),
                plan_params.holder_scope().name(),
                plan_params.operation_kind().name()
            ),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl std::error::Error for super::interface::FilesystemConsumerContractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PlanNotAdmittedByDeclaration { refusal, .. } => Some(refusal),
            Self::AcceptedInputRejected { error, .. } => Some(error.as_ref()),
            Self::UnregisteredMember { .. }
            | Self::SampleCaseCountOutOfBounds { .. }
            | Self::EmptyAdmittedStagePlans
            | Self::StagePlanCountExceedsMaximum { .. }
            | Self::StrategyGeneration { .. }
            | Self::CaseCounterOverflow
            | Self::UnacceptedDescriptorAdmitted { .. }
            | Self::OutsideBoundInputAdmitted { .. }
            | Self::MalformedEncodingAdmitted { .. }
            | Self::WrongFailureDisposition { .. }
            | Self::MissingSingleUseRecovery { .. } => None,
        }
    }
}
