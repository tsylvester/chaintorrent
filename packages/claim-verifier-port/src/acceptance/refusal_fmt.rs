//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`ClaimVerifierCompositionRefusal`] in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::intent_and_voucher_forms::ClaimVoucherFormDescriptor;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::VerifierKeyFormDescriptor;

use super::interface::{ClaimVerifierCompositionRefusal, ClaimVerifierKeyStatusExpectation};

fn write_scheme_set(
    f: &mut Formatter<'_>,
    schemes: &BTreeSet<SignatureSchemeId>,
) -> std::fmt::Result {
    f.write_str("[")?;
    for (idx, scheme) in schemes.iter().enumerate() {
        if idx > 0 {
            f.write_str(", ")?;
        }
        f.write_str(scheme.name())?;
    }
    f.write_str("]")
}

const fn optional_key_form_name(form: Option<VerifierKeyFormDescriptor>) -> &'static str {
    match form {
        Some(descriptor) => descriptor.name(),
        None => "none",
    }
}

const fn optional_voucher_form_name(form: Option<ClaimVoucherFormDescriptor>) -> &'static str {
    match form {
        Some(descriptor) => descriptor.name(),
        None => "none",
    }
}

fn write_key_status_expectation(
    f: &mut Formatter<'_>,
    expectation: ClaimVerifierKeyStatusExpectation,
) -> std::fmt::Result {
    match expectation {
        ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery => {
            f.write_str("not_applicable_for_key_query")
        }
        ClaimVerifierKeyStatusExpectation::PostQuantumOnly { pq_key_status } => {
            write!(f, "post_quantum_only(pq={})", pq_key_status.name())
        }
        ClaimVerifierKeyStatusExpectation::BaseDualSigned {
            pq_key_status,
            classical_key_status,
        } => write!(
            f,
            "base_dual_signed(pq={}, classical={})",
            pq_key_status.name(),
            classical_key_status.name()
        ),
    }
}

impl Display for ClaimVerifierCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedOperation { operation_kind } => write!(
                f,
                "claim-verifier operation `{}` is not supported by member declaration",
                operation_kind.name()
            ),
            Self::InputOperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "input form operation `{}` disagrees with stage plan operation `{}`",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::MissingSlotRelation {
                operation_kind,
                missing_relation,
            } => write!(
                f,
                "member declaration omits required slot relation `{}` for operation `{}`",
                missing_relation.name(),
                operation_kind.name()
            ),
            Self::CallDeadlineExceedsDeclarationBound {
                planned_millis,
                declared_max_millis,
            } => write!(
                f,
                "planned call deadline {planned_millis}ms exceeds declared maximum {declared_max_millis}ms"
            ),
            Self::RetryAttemptsExceedDeclarationBound {
                planned_attempts,
                declared_max_attempts,
            } => write!(
                f,
                "planned retry attempts {planned_attempts} exceed declared maximum {declared_max_attempts}"
            ),
            Self::SignatureSchemeCollaboratorMismatch {
                missing_schemes,
                unexpected_schemes,
            } => {
                f.write_str(
                    "bound signature-scheme collaborators disagree with declaration: missing=",
                )?;
                write_scheme_set(f, missing_schemes)?;
                f.write_str(", unexpected=")?;
                write_scheme_set(f, unexpected_schemes)
            }
            Self::UnacceptedCaip2Namespace { namespace } => write!(
                f,
                "CAIP-2 chain namespace `{}` is not accepted by member declaration",
                namespace.name()
            ),
            Self::UnacceptedPrincipalForm {
                namespace,
                expected_principal_form,
            } => write!(
                f,
                "member declaration omits required principal form `{}` for CAIP-2 namespace `{}`",
                expected_principal_form.name(),
                namespace.name()
            ),
            Self::InputNamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "input CAIP-2 namespace `{}` disagrees with planned namespace `{}`",
                actual_namespace.name(),
                expected_namespace.name()
            ),
            Self::InputPrincipalFormMismatch {
                expected_principal_form,
                actual_principal_form,
            } => write!(
                f,
                "input principal form `{}` disagrees with required principal form `{}`",
                actual_principal_form.name(),
                expected_principal_form.name()
            ),
            Self::UnacceptedTlsProfileForm { required_form } => write!(
                f,
                "required XA-11 TLS profile form `{}` is not accepted by member declaration",
                required_form.name()
            ),
            Self::InputTlsProfileFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "input XA-11 TLS profile form `{}` disagrees with planned profile `{}`",
                actual_form.name(),
                expected_form.name()
            ),
            Self::UnacceptedVoucherForm {
                namespace,
                expected_voucher_form,
            } => write!(
                f,
                "member declaration omits required voucher form `{}` for CAIP-2 namespace `{}`",
                expected_voucher_form.name(),
                namespace.name()
            ),
            Self::InputVoucherFormMismatch {
                expected_voucher_form,
                actual_voucher_form,
            } => write!(
                f,
                "input voucher form `{}` disagrees with required voucher form `{}`",
                actual_voucher_form.name(),
                expected_voucher_form.name()
            ),
            Self::UnadmittedProofClass { proof_class } => write!(
                f,
                "publisher proof class `{}` is not admitted by stage plan",
                proof_class.name()
            ),
            Self::UnacceptedProofClass { proof_class } => write!(
                f,
                "publisher proof class `{}` is not accepted by member declaration",
                proof_class.name()
            ),
            Self::NonMemoryOnlyProofMaterialForm { form_descriptor } => write!(
                f,
                "proof material form `{form_descriptor}` is not unscoped memory-only verification_secret"
            ),
            Self::ProofMaterialLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "proof material byte length {actual_bytes} lies outside [{min_bytes}, {max_bytes}]"
            ),
            Self::UnacceptedProofMaterialForm { form_descriptor } => write!(
                f,
                "proof material form `{form_descriptor}` is not accepted by member declaration"
            ),
            Self::CoveredRecordLimitOutOfBounds {
                actual_limit,
                min_limit,
                max_limit,
            } => write!(
                f,
                "covered escrow record limit {actual_limit} lies outside [{min_limit}, {max_limit}]"
            ),
            Self::UnadmittedVerifierKeyForm { key_form } => write!(
                f,
                "verifier key form `{}` is not admitted by stage plan",
                key_form.name()
            ),
            Self::UnacceptedVerifierKeyForm { key_form } => write!(
                f,
                "verifier key form `{}` is not accepted by member declaration",
                key_form.name()
            ),
            Self::KeyQueryLimitOutOfBounds {
                actual_limit,
                min_limit,
                max_limit,
            } => write!(
                f,
                "verifier key query limit {actual_limit} lies outside [{min_limit}, {max_limit}]"
            ),
            Self::NonPrimaryPqVerifierKeyForm { actual_form } => write!(
                f,
                "post-quantum verifier key form `{}` must be ml_dsa_87_primary",
                actual_form.name()
            ),
            Self::InvalidClassicalVerifierKeyForm {
                voucher_form,
                actual_form,
            } => write!(
                f,
                "classical verifier key form `{}` is invalid for voucher form `{}`",
                optional_key_form_name(*actual_form),
                voucher_form.name()
            ),
            Self::KeyStatusExpectationShapeMismatch {
                operation_kind,
                expected_voucher_form,
                actual_expectation,
            } => {
                write!(
                    f,
                    "key-status expectation disagrees with operation `{}` (voucher form `{}`): ",
                    operation_kind.name(),
                    optional_voucher_form_name(*expected_voucher_form)
                )?;
                write_key_status_expectation(f, *actual_expectation)
            }
            Self::KeyStatusRefusedForOperation {
                operation_kind,
                key_role,
                status,
                allow_rotated,
            } => write!(
                f,
                "verifier key status `{}` on role `{}` is refused for operation `{}` (allow_rotated={allow_rotated})",
                status.name(),
                key_role.name(),
                operation_kind.name()
            ),
        }
    }
}

impl Error for ClaimVerifierCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
