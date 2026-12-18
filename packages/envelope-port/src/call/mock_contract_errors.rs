//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`EnvelopeOutputConformanceFailure`], [`EnvelopeProducerContractError`], and [`EnvelopeConsumerContractError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use crate::declaration::{EnvelopeStagePlanParams, VerifiedPopFormDescriptor};

use super::interface::{
    EnvelopeConsumerContractError, EnvelopeOutputConformanceFailure, EnvelopeProducerContractError,
};

fn fmt_verified_pop_descriptor(
    form: VerifiedPopFormDescriptor,
    f: &mut Formatter<'_>,
) -> fmt::Result {
    match form {
        VerifiedPopFormDescriptor::RecipientRegistration {
            algebra,
            principal_form,
            signer_commitment_form,
        } => write!(
            f,
            "recipient_registration(algebra={}, principal={}, signer={})",
            algebra.name(),
            principal_form.name(),
            signer_commitment_form.name()
        ),
        VerifiedPopFormDescriptor::PairwiseDeviceBinding {
            hpke_kem_id,
            reader_anchor_form,
        } => write!(
            f,
            "pairwise_device_binding(hpke_kem_id={}, reader_anchor={})",
            hpke_kem_id.name(),
            reader_anchor_form.name()
        ),
    }
}

fn fmt_stage_plan_params(
    plan_params: EnvelopeStagePlanParams,
    f: &mut Formatter<'_>,
) -> fmt::Result {
    write!(
        f,
        "role={}, operation={}",
        plan_params.channel_role().name(),
        plan_params.operation().name()
    )?;
    match plan_params {
        EnvelopeStagePlanParams::RecipientGenerateKeys(plan) => write!(
            f,
            ", chain_forms={}, signer_commitment_form={}",
            plan.chain_forms.name(),
            plan.signer_commitment_form.name()
        ),
        EnvelopeStagePlanParams::PairwiseGenerateKeys(plan) => {
            write!(f, ", hpke_kem_id={}", plan.hpke_kem_id.name())
        }
        EnvelopeStagePlanParams::RecipientVerifyPop(plan) => write!(
            f,
            ", chain_forms={}, signer_commitment_form={}",
            plan.chain_forms.name(),
            plan.signer_commitment_form.name()
        ),
        EnvelopeStagePlanParams::PairwiseVerifyPop(plan) => {
            write!(f, ", hpke_kem_id={}", plan.hpke_kem_id.name())
        }
        EnvelopeStagePlanParams::RecipientWrap(plan) => write!(
            f,
            ", credential_form={}, commit_mode={}",
            plan.credential_form.name(),
            plan.commit_mode.name()
        ),
        EnvelopeStagePlanParams::PairwiseWrap(plan) => write!(
            f,
            ", hpke_kem_id={}, commit_mode={}",
            plan.hpke_kem_id.name(),
            plan.commit_mode.name()
        ),
        EnvelopeStagePlanParams::RecipientUnwrap(plan) => {
            write!(f, ", credential_form={}", plan.credential_form.name())
        }
        EnvelopeStagePlanParams::PairwiseUnwrap(plan) => {
            write!(f, ", hpke_kem_id={}", plan.hpke_kem_id.name())
        }
    }
}

impl Display for EnvelopeOutputConformanceFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper conformance failure: {inner}"),
            Self::DeploymentIdentity(inner) => {
                write!(f, "deployment identity receipt decode failed: {inner}")
            }
            Self::KeyCommitment(inner) => {
                write!(f, "key commitment receipt decode failed: {inner}")
            }
            Self::CredentialForms(inner) => {
                write!(f, "credential forms receipt decode failed: {inner}")
            }
            Self::EnvelopeForms(inner) => {
                write!(f, "envelope forms receipt decode failed: {inner}")
            }
            Self::VerifiedPopDescriptorDisagreement {
                expected_form,
                actual_form,
            } => {
                f.write_str("verified PoP form descriptor disagreement: expected ")?;
                fmt_verified_pop_descriptor(*expected_form, f)?;
                f.write_str(", received ")?;
                fmt_verified_pop_descriptor(*actual_form, f)
            }
            Self::VerifyPopWitnessProductMismatch { slot } => write!(
                f,
                "verify_pop witness product diverged from verified input slot `{}`",
                slot.name()
            ),
            Self::UnexpectedCustodyPersistenceAdmission {
                output_slot,
                expected_custody_class,
            } => write!(
                f,
                "output slot `{}` admitted persistent custody exposure under required `{}` class",
                output_slot.name(),
                expected_custody_class.name()
            ),
            Self::PairwiseSyncedSecretsDescriptorMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "pairwise synced secrets descriptor mismatch: expected `{}`, received `{}`",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PairwiseSyncedSecretsMaterialOrBoundsViolation {
                actual_material_kind,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "pairwise synced secrets carried material `{}` of length {actual_bytes}B outside `{min_bytes}..={max_bytes}`B",
                actual_material_kind.name()
            ),
            Self::WrapCoinsCommitReceiptMismatch {
                expected_scope,
                actual_scope,
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "wrap coins commit receipt mismatch: expected scope `{}` / mode `{}`, received scope `{}` / mode `{}`",
                expected_scope.name(),
                expected_mode.name(),
                actual_scope.name(),
                actual_mode.name()
            ),
        }
    }
}

impl Error for EnvelopeOutputConformanceFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::EnvelopeForms(inner) => Some(inner),
            Self::VerifiedPopDescriptorDisagreement { .. }
            | Self::VerifyPopWitnessProductMismatch { .. }
            | Self::UnexpectedCustodyPersistenceAdmission { .. }
            | Self::PairwiseSyncedSecretsDescriptorMismatch { .. }
            | Self::PairwiseSyncedSecretsMaterialOrBoundsViolation { .. }
            | Self::WrapCoinsCommitReceiptMismatch { .. } => None,
        }
    }
}

impl Display for EnvelopeProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnregisteredDeclarationMember { member } => write!(
                f,
                "producer contract member `{}` is not registered in call_deps.members",
                member.name()
            ),
            Self::GeneratedCasesCountOutOfBounds {
                requested_cases,
                max_cases,
            } => write!(
                f,
                "producer contract generated_cases_per_plan `{requested_cases}` lies outside `1..={max_cases}`"
            ),
            Self::MissingRequiredAcceptedPlan {
                member,
                missing_plan_params,
            } => {
                write!(
                    f,
                    "producer contract fixtures for `{}` omit required accepted stage plan (",
                    member.name()
                )?;
                fmt_stage_plan_params(*missing_plan_params, f)?;
                f.write_str(")")
            }
            Self::MissingDeclaredBoundFixture {
                member,
                slot,
                expected_byte_length,
                material_kind,
            } => write!(
                f,
                "producer contract fixtures for `{}` omit declared bound `{expected_byte_length}`B `{}` on slot `{}`",
                member.name(),
                material_kind.name(),
                slot.name()
            ),
            Self::FixtureRejectedByAcceptance { check, refusal } => write!(
                f,
                "producer contract check `{}` fixture rejected by accept_envelope: {refusal}",
                check.name()
            ),
            Self::CallFutureDidNotResolve {
                check,
                operation,
                poll_limit,
            } => write!(
                f,
                "producer contract check `{}` call_envelope future for `{}` exceeded `{poll_limit}` polls",
                check.name(),
                operation.name()
            ),
            Self::AcceptedCallFailed { check, error } => write!(
                f,
                "producer contract check `{}` accepted call failed: {error}",
                check.name()
            ),
            Self::OutputOperationOrRoleMismatch {
                check,
                expected_operation,
                actual_operation,
                expected_role,
                actual_role,
            } => write!(
                f,
                "producer contract check `{}` output operation/role mismatch: expected `({}, {})`, received `({}, {})`",
                check.name(),
                expected_role.name(),
                expected_operation.name(),
                actual_role.name(),
                actual_operation.name()
            ),
            Self::EmittedOutputFailedReceiptDecode {
                check,
                minimized_regression,
                detail,
            } => write!(
                f,
                "producer contract check `{}` emitted non-conformant output (has_minimized_regression={}): {detail}",
                check.name(),
                minimized_regression.is_some()
            ),
            Self::CounterOverflow { check } => write!(
                f,
                "producer contract check `{}` verified case counter overflowed",
                check.name()
            ),
        }
    }
}

impl Error for EnvelopeProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FixtureRejectedByAcceptance { refusal, .. } => Some(refusal),
            Self::AcceptedCallFailed { error, .. } => Some(error.as_ref()),
            Self::EmittedOutputFailedReceiptDecode { detail, .. } => Some(detail),
            Self::UnregisteredDeclarationMember { .. }
            | Self::GeneratedCasesCountOutOfBounds { .. }
            | Self::MissingRequiredAcceptedPlan { .. }
            | Self::MissingDeclaredBoundFixture { .. }
            | Self::CallFutureDidNotResolve { .. }
            | Self::OutputOperationOrRoleMismatch { .. }
            | Self::CounterOverflow { .. } => None,
        }
    }
}

impl Display for EnvelopeConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnregisteredDeclarationMember { member } => write!(
                f,
                "consumer contract member `{}` is not registered in call_deps.members",
                member.name()
            ),
            Self::GeneratedCasesCountOutOfBounds {
                requested_cases,
                max_cases,
            } => write!(
                f,
                "consumer contract generated_cases_per_slot `{requested_cases}` lies outside `1..={max_cases}`"
            ),
            Self::MissingRequiredAcceptedPlan {
                member,
                missing_plan_params,
            } => {
                write!(
                    f,
                    "consumer contract fixtures for `{}` omit required accepted stage plan (",
                    member.name()
                )?;
                fmt_stage_plan_params(*missing_plan_params, f)?;
                f.write_str(")")
            }
            Self::MissingDeclaredBoundFixture {
                member,
                slot,
                expected_byte_length,
                material_kind,
            } => write!(
                f,
                "consumer contract fixtures for `{}` omit declared bound `{expected_byte_length}`B `{}` on slot `{}`",
                member.name(),
                material_kind.name(),
                slot.name()
            ),
            Self::FixtureRejectedByAcceptance { check, refusal } => write!(
                f,
                "consumer contract check `{}` fixture violated accept_envelope: {refusal}",
                check.name()
            ),
            Self::CallFutureDidNotResolve {
                check,
                operation,
                poll_limit,
            } => write!(
                f,
                "consumer contract check `{}` call_envelope future for `{}` exceeded `{poll_limit}` polls",
                check.name(),
                operation.name()
            ),
            Self::AcceptedInputRefused { check, error } => write!(
                f,
                "consumer contract check `{}` refused accepted input: {error}",
                check.name()
            ),
            Self::CounterOverflow { check } => write!(
                f,
                "consumer contract check `{}` verified case counter overflowed",
                check.name()
            ),
            Self::NegativeCaseUnexpectedlySucceeded {
                check,
                minimized_regression,
            } => write!(
                f,
                "consumer contract check `{}` negative case unexpectedly succeeded (has_minimized_regression={})",
                check.name(),
                minimized_regression.is_some()
            ),
            Self::UnexpectedFailureDispositionOrCause {
                check,
                expected_disposition,
                actual_disposition,
                expected_refusal_kind,
                actual_refusal_kind,
                minimized_regression,
            } => {
                let expected_refusal = expected_refusal_kind.map_or("member_source", |k| k.name());
                let actual_refusal = actual_refusal_kind.map_or("member_source", |k| k.name());
                write!(
                    f,
                    "consumer contract check `{}` expected `({}, {})` refusal, received `({}, {})` (has_minimized_regression={})",
                    check.name(),
                    expected_disposition.name(),
                    expected_refusal,
                    actual_disposition.name(),
                    actual_refusal,
                    minimized_regression.is_some()
                )
            }
            Self::MissingOrCorruptedRecoveredWrapCoins {
                check,
                expected_form,
                actual_form,
                minimized_regression,
            } => {
                let actual_name = actual_form.map_or("none", |form| form.name());
                write!(
                    f,
                    "consumer contract check `{}` failed single-use wrap coins recovery: expected `{}`, received `{actual_name}` (has_minimized_regression={})",
                    check.name(),
                    expected_form.name(),
                    minimized_regression.is_some()
                )
            }
        }
    }
}

impl Error for EnvelopeConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FixtureRejectedByAcceptance { refusal, .. } => Some(refusal),
            Self::AcceptedInputRefused { error, .. } => Some(error.as_ref()),
            Self::UnregisteredDeclarationMember { .. }
            | Self::GeneratedCasesCountOutOfBounds { .. }
            | Self::MissingRequiredAcceptedPlan { .. }
            | Self::MissingDeclaredBoundFixture { .. }
            | Self::CallFutureDidNotResolve { .. }
            | Self::CounterOverflow { .. }
            | Self::NegativeCaseUnexpectedlySucceeded { .. }
            | Self::UnexpectedFailureDispositionOrCause { .. }
            | Self::MissingOrCorruptedRecoveredWrapCoins { .. } => None,
        }
    }
}
