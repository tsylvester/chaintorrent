//! Secret-free, bypass-free `Debug`, `Display`, and `std::error::Error` implementations for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::IngestInputSlot;

use super::interface::{
    DecomposedIngestError, IngestError, IngestErrorCauseInput, IngestErrorConstructionError,
    IngestErrorConstructorParams, IngestErrorValidationError, IngestRefusalDetail,
    PostCustodyMemberIngestErrorParams, PreEffectMemberIngestErrorParams,
    RecoverableRefusalIngestErrorParams,
};
use super::interface_error::IngestErrorCause;

fn project_single_use_forms(
    inputs: &BTreeMap<IngestInputSlot, SingleUseWrapper>,
) -> BTreeMap<IngestInputSlot, SingleUseFormDescriptor> {
    inputs
        .iter()
        .map(|(&slot, wrapper)| (slot, wrapper.form_descriptor()))
        .collect()
}

fn fmt_single_use_form_map(
    f: &mut Formatter<'_>,
    inputs: &BTreeMap<IngestInputSlot, SingleUseWrapper>,
) -> std::fmt::Result {
    f.write_str("{")?;
    for (index, (slot, wrapper)) in inputs.iter().enumerate() {
        if index > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{}: {}", slot.name(), wrapper.form_descriptor())?;
    }
    f.write_str("}")
}

fn fmt_refusal_detail(f: &mut Formatter<'_>, detail: &IngestRefusalDetail) -> std::fmt::Result {
    match detail {
        IngestRefusalDetail::ReceiptFormRefusal { slot } => {
            write!(f, "receipt_form_refusal(slot={})", slot.name())
        }
        IngestRefusalDetail::DeclarationOrProductValidation { error } => {
            write!(f, "declaration_or_product_validation({error})")
        }
        IngestRefusalDetail::UnselectedIdentifier { identifier } => {
            write!(f, "unselected_identifier(identifier={})", identifier.name())
        }
        IngestRefusalDetail::DisallowedIdempotencyScope { scope_kind } => write!(
            f,
            "disallowed_idempotency_scope(scope_kind={})",
            scope_kind.name()
        ),
        IngestRefusalDetail::ReplayedFailure { outcome } => write!(
            f,
            "replayed_failure(fact_kind={})",
            outcome.observation().fact_kind().name()
        ),
        IngestRefusalDetail::LiveLeaseConflict {
            active_fencing_token,
        } => match active_fencing_token {
            Some(token) => write!(
                f,
                "live_lease_conflict(active_fencing_token={})",
                token.sequence()
            ),
            None => f.write_str("live_lease_conflict"),
        },
        IngestRefusalDetail::KeyPayloadMismatch { .. } => f.write_str("key_payload_mismatch"),
        IngestRefusalDetail::AlreadyClaimedSingleUseOutput => {
            f.write_str("already_claimed_single_use_output")
        }
        IngestRefusalDetail::UpstreamPackageNotFound { source_id } => {
            write!(
                f,
                "upstream_package_not_found(source_id={})",
                source_id.name()
            )
        }
        IngestRefusalDetail::TransientUpstreamExhausted {
            last_failure,
            attempts_made,
            budget,
        } => write!(
            f,
            "transient_upstream_exhausted(last_failure={}, attempts_made={attempts_made}, max_attempts={}, deadline_millis={})",
            last_failure.name(),
            budget.max_attempts(),
            budget.deadline_millis()
        ),
        IngestRefusalDetail::DisallowedTlsProfile { actual_form } => write!(
            f,
            "disallowed_tls_profile(actual_form={})",
            actual_form.name()
        ),
        IngestRefusalDetail::MutableUpstreamResponse { source_id } => write!(
            f,
            "mutable_upstream_response(source_id={})",
            source_id.name()
        ),
        IngestRefusalDetail::TarballByteBoundViolation {
            actual_bytes,
            declared_content_length,
            ceiling,
        } => write!(
            f,
            "tarball_byte_bound_violation(actual_bytes={actual_bytes}, declared_content_length={declared_content_length:?}, ceiling_bytes={})",
            ceiling.max_bytes()
        ),
        IngestRefusalDetail::TarballCommitmentMismatch {
            expected_root,
            required_scheme,
            ..
        } => write!(
            f,
            "tarball_commitment_mismatch(has_expected_root={}, required_scheme={})",
            expected_root.is_some(),
            required_scheme.name()
        ),
        IngestRefusalDetail::DisallowedAttestationScheme { policy, scheme_id } => write!(
            f,
            "disallowed_attestation_scheme(policy={}, scheme_id={})",
            policy.name(),
            scheme_id.name()
        ),
        IngestRefusalDetail::UntrustedOrInactiveSourceKey {
            observed_at_unix_millis,
            ..
        } => write!(
            f,
            "untrusted_or_inactive_source_key(observed_at_unix_millis={observed_at_unix_millis})"
        ),
        IngestRefusalDetail::InvalidReleaseAttestationSignature { scheme_id, .. } => write!(
            f,
            "invalid_release_attestation_signature(scheme_id={})",
            scheme_id.name()
        ),
        IngestRefusalDetail::EscrowDeadRootConflict { .. } => {
            f.write_str("escrow_dead_root_conflict")
        }
        IngestRefusalDetail::EscrowIdentityFormMismatch {
            deployment_id_form,
            parameter_set_form,
        } => write!(
            f,
            "escrow_identity_form_mismatch(deployment_id_form={}, parameter_set_form={})",
            deployment_id_form.name(),
            parameter_set_form.name()
        ),
    }
}

impl Debug for IngestErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource(source) => f.debug_tuple("MemberSource").field(source).finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl Debug for IngestErrorCauseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource(source) => f.debug_tuple("MemberSource").field(source).finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl Debug for PreEffectMemberIngestErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.unconsumed_single_use_inputs);
        f.debug_struct("PreEffectMemberIngestErrorParams")
            .field("source_id", &self.source_id.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "has_stage_idempotency_key",
                &self.stage_idempotency_key.is_some(),
            )
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("member_source", &self.member_source)
            .field("unconsumed_single_use_forms", &forms)
            .finish()
    }
}

impl Debug for PostCustodyMemberIngestErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostCustodyMemberIngestErrorParams")
            .field("source_id", &self.source_id.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "has_stage_idempotency_key",
                &self.stage_idempotency_key.is_some(),
            )
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("member_source", &self.member_source)
            .finish()
    }
}

impl Debug for RecoverableRefusalIngestErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.unconsumed_single_use_inputs);
        f.debug_struct("RecoverableRefusalIngestErrorParams")
            .field("source_id", &self.source_id.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "has_stage_idempotency_key",
                &self.stage_idempotency_key.is_some(),
            )
            .field("detail", &self.detail)
            .field("unconsumed_single_use_forms", &forms)
            .finish()
    }
}

impl Debug for IngestErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.unconsumed_single_use_inputs);
        f.debug_struct("IngestErrorConstructorParams")
            .field("source_id", &self.source_id.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "has_stage_idempotency_key",
                &self.stage_idempotency_key.is_some(),
            )
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("cause", &self.cause)
            .field("unconsumed_single_use_forms", &forms)
            .finish()
    }
}

impl Debug for DecomposedIngestError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = project_single_use_forms(&self.unconsumed_single_use_inputs);
        f.debug_struct("DecomposedIngestError")
            .field("source_id", &self.source_id.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "has_stage_idempotency_key",
                &self.stage_idempotency_key.is_some(),
            )
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("cause", &self.cause)
            .field("unconsumed_single_use_forms", &forms)
            .finish()
    }
}

impl Debug for IngestError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let single_use_forms = self.unconsumed_single_use_forms();
        let secret_forms = self.unconsumed_secret_forms();
        f.debug_struct("IngestError")
            .field("source_id", &self.inner.source_id.name())
            .field("operation_kind", &self.inner.operation_kind.name())
            .field(
                "has_stage_idempotency_key",
                &self.inner.stage_idempotency_key.is_some(),
            )
            .field("disposition", &self.inner.disposition.name())
            .field("failed_capability", &self.inner.failed_capability.name())
            .field("recovery_action", &self.inner.recovery_action.name())
            .field("cause", &self.inner.cause)
            .field("unconsumed_single_use_forms", &single_use_forms)
            .field("unconsumed_secret_forms", &secret_forms)
            .finish()
    }
}

impl Display for IngestError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ingest error (source={}, operation={}, disposition={}, capability={}, recovery={})",
            self.inner.source_id.name(),
            self.inner.operation_kind.name(),
            self.inner.disposition.name(),
            self.inner.failed_capability.name(),
            self.inner.recovery_action.name()
        )?;
        match &self.inner.cause {
            IngestErrorCause::MemberSource(source) => {
                write!(f, "; member_source={source}")?;
            }
            IngestErrorCause::RefusalDetail(detail) => {
                f.write_str("; refusal=")?;
                fmt_refusal_detail(f, detail)?;
            }
        }
        if !self.inner.unconsumed_single_use_inputs.is_empty() {
            f.write_str("; unconsumed_single_use_forms=")?;
            fmt_single_use_form_map(f, &self.inner.unconsumed_single_use_inputs)?;
        }
        Ok(())
    }
}

impl Error for IngestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            IngestErrorCause::MemberSource(source) => {
                let err: &(dyn Error + 'static) = source.as_ref();
                Some(err)
            }
            IngestErrorCause::RefusalDetail(detail) => match detail {
                IngestRefusalDetail::DeclarationOrProductValidation { error } => Some(error),
                IngestRefusalDetail::ReceiptFormRefusal { .. }
                | IngestRefusalDetail::UnselectedIdentifier { .. }
                | IngestRefusalDetail::DisallowedIdempotencyScope { .. }
                | IngestRefusalDetail::ReplayedFailure { .. }
                | IngestRefusalDetail::LiveLeaseConflict { .. }
                | IngestRefusalDetail::KeyPayloadMismatch { .. }
                | IngestRefusalDetail::AlreadyClaimedSingleUseOutput
                | IngestRefusalDetail::UpstreamPackageNotFound { .. }
                | IngestRefusalDetail::TransientUpstreamExhausted { .. }
                | IngestRefusalDetail::DisallowedTlsProfile { .. }
                | IngestRefusalDetail::MutableUpstreamResponse { .. }
                | IngestRefusalDetail::TarballByteBoundViolation { .. }
                | IngestRefusalDetail::TarballCommitmentMismatch { .. }
                | IngestRefusalDetail::DisallowedAttestationScheme { .. }
                | IngestRefusalDetail::UntrustedOrInactiveSourceKey { .. }
                | IngestRefusalDetail::InvalidReleaseAttestationSignature { .. }
                | IngestRefusalDetail::EscrowDeadRootConflict { .. }
                | IngestRefusalDetail::EscrowIdentityFormMismatch { .. } => None,
            },
        }
    }
}

impl Display for IngestErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown ingest error identifier spelling '{unrecognized_name}' for domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown ingest error wire code {wire_code} for domain {}",
                domain.name()
            ),
            Self::SingleUseInputsForbiddenForDisposition {
                disposition,
                slot_count,
            } => write!(
                f,
                "cannot attach {slot_count} unconsumed single-use input slot(s) to post-custody disposition {}",
                disposition.name()
            ),
            Self::SingleUseInputsForbiddenForRefusalDetail { slot_count } => write!(
                f,
                "cannot attach {slot_count} unconsumed single-use input slot(s) to non-recoverable ingest refusal detail"
            ),
            Self::RefusalDetailMetadataMismatch {
                expected_disposition,
                actual_disposition,
                expected_capability,
                actual_capability,
                expected_recovery,
                actual_recovery,
            } => write!(
                f,
                "ingest refusal detail metadata mismatch: expected (disposition={}, capability={}, recovery={}), got (disposition={}, capability={}, recovery={})",
                expected_disposition.name(),
                expected_capability.name(),
                expected_recovery.name(),
                actual_disposition.name(),
                actual_capability.name(),
                actual_recovery.name()
            ),
        }
    }
}

impl Error for IngestErrorValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for IngestErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let forms = self.unconsumed_single_use_forms();
        f.debug_struct("IngestErrorConstructionError")
            .field("reason", &self.reason)
            .field("unconsumed_single_use_forms", &forms)
            .finish()
    }
}

impl Display for IngestErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "ingest error construction refused: {}", self.reason)?;
        if !self.unconsumed_single_use_inputs.is_empty() {
            f.write_str("; unconsumed_single_use_forms=")?;
            fmt_single_use_form_map(f, &self.unconsumed_single_use_inputs)?;
        }
        Ok(())
    }
}

impl Error for IngestErrorConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}
