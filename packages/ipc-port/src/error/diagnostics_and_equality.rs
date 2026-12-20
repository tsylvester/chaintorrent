//! Secret-free `Display`, form-descriptor-only `Debug`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use super::interface::SampleIpcMemberError;
use super::interface::{
    IpcError, IpcErrorAdmissionError, IpcErrorCause, IpcErrorCauseParams,
    IpcErrorConstructionError, IpcErrorConstructionErrorParams, IpcErrorConstructorParams,
    IpcErrorParts, IpcErrorValidationReason, IpcLiveRefusalDetail, IpcRefusalDetail,
    IpcUnconsumedInputs, PostCustodyMemberSourceErrorParams, PostCustodyRefusalErrorParams,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams,
};

impl Display for IpcErrorAdmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdentifierName { domain } => {
                write!(f, "unknown identifier name in domain {}", domain.name())
            }
            Self::WireCode { domain, wire_code } => {
                write!(
                    f,
                    "unknown wire code {wire_code} in domain {}",
                    domain.name()
                )
            }
        }
    }
}

impl Error for IpcErrorAdmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

fn fmt_refusal_detail(detail: &IpcRefusalDetail, f: &mut Formatter<'_>) -> std::fmt::Result {
    match detail {
        IpcRefusalDetail::ReceiptFormRefusal { expected_slot } => {
            write!(
                f,
                "receipt_form_refusal(expected_slot={})",
                expected_slot.name()
            )
        }
        IpcRefusalDetail::UnselectedIdentifier { identifier } => {
            write!(f, "unselected_identifier(identifier={})", identifier.name())
        }
        IpcRefusalDetail::LiveLeaseConflict => write!(f, "live_lease_conflict"),
        IpcRefusalDetail::KeyPayloadMismatch => write!(f, "key_payload_mismatch"),
        IpcRefusalDetail::AlreadyClaimedSingleUseOutput => {
            write!(f, "already_claimed_single_use_output")
        }
        IpcRefusalDetail::PreParseFrameBoundExceeded {
            direction,
            actual_bytes,
            max_bound_bytes,
        } => write!(
            f,
            "pre_parse_frame_bound_exceeded(direction={}, actual_bytes={actual_bytes}, max_bound_bytes={max_bound_bytes})",
            direction.name()
        ),
        IpcRefusalDetail::InboundQueueSaturated { max_queue_depth } => {
            write!(
                f,
                "inbound_queue_saturated(max_queue_depth={max_queue_depth})"
            )
        }
        IpcRefusalDetail::DeadlineExceeded { deadline_millis } => {
            write!(f, "deadline_exceeded(deadline_millis={deadline_millis})")
        }
        IpcRefusalDetail::OperationNotPermitted { operation } => {
            write!(f, "operation_not_permitted(operation={})", operation.name())
        }
        IpcRefusalDetail::InsufficientCallerAuthority {
            operation,
            required_tier,
            actual_tier,
        } => write!(
            f,
            "insufficient_caller_authority(operation={}, required_tier={}, actual_tier={})",
            operation.name(),
            required_tier.name(),
            actual_tier.name()
        ),
        IpcRefusalDetail::ControlPrincipalAuthenticationFailed { mechanism } => write!(
            f,
            "control_principal_authentication_failed(mechanism={})",
            mechanism.name()
        ),
        IpcRefusalDetail::ControlTokenFormMismatch {
            expected_form,
            actual_form,
        } => write!(
            f,
            "control_token_form_mismatch(expected_kind={}, expected_len={}, actual_kind={}, actual_len={})",
            expected_form.material_kind().name(),
            expected_form.declared_byte_length(),
            actual_form.material_kind().name(),
            actual_form.declared_byte_length()
        ),
        IpcRefusalDetail::PrincipalIdentityMismatch {
            expected_principal,
            actual_principal,
        } => write!(
            f,
            "principal_identity_mismatch(expected_form={}, actual_form={})",
            expected_principal.form_descriptor().name(),
            actual_principal.form_descriptor().name()
        ),
        IpcRefusalDetail::PrincipalFormMismatch {
            expected_form,
            actual_form,
        } => write!(
            f,
            "principal_form_mismatch(expected_form={}, actual_form={})",
            expected_form.name(),
            actual_form.name()
        ),
        IpcRefusalDetail::PresenceNonceFormMismatch {
            expected_form,
            actual_form,
        } => write!(
            f,
            "presence_nonce_form_mismatch(expected_form={expected_form:?}, actual_form={actual_form:?})"
        ),
        IpcRefusalDetail::PresenceConfirmationRequired { operation } => write!(
            f,
            "presence_confirmation_required(operation={})",
            operation.name()
        ),
        IpcRefusalDetail::PresenceConfirmationRejected { operation, surface } => write!(
            f,
            "presence_confirmation_rejected(operation={}, surface={})",
            operation.name(),
            surface.name()
        ),
        IpcRefusalDetail::PresenceConfirmationExpired {
            operation,
            expires_at_unix_millis,
            observed_at_unix_millis,
        } => write!(
            f,
            "presence_confirmation_expired(operation={}, expires_at_unix_millis={expires_at_unix_millis}, observed_at_unix_millis={observed_at_unix_millis})",
            operation.name()
        ),
        IpcRefusalDetail::PresenceBindingMismatch { operation } => write!(
            f,
            "presence_binding_mismatch(operation={})",
            operation.name()
        ),
        IpcRefusalDetail::BoundaryDeclaration(error) => {
            write!(f, "boundary_declaration({error})")
        }
        IpcRefusalDetail::ReplayedFailure { outcome } => write!(
            f,
            "replayed_failure(version={}, fact_kind={}, fencing_token={}, settled_at_unix_millis={})",
            outcome.record_version().name(),
            outcome.observation().fact_kind().name(),
            outcome.fencing_token(),
            outcome.settled_at_unix_millis()
        ),
    }
}

impl Display for IpcRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        fmt_refusal_detail(self, f)
    }
}

impl Display for IpcLiveRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        fmt_refusal_detail(&self.clone().into_refusal_detail(), f)
    }
}

impl Debug for IpcUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("IpcUnconsumedInputs");
        match &self.control_principal {
            Some(principal) => {
                builder.field("control_principal", &principal.form_descriptor());
            }
            None => {
                builder.field("control_principal", &"none");
            }
        }
        match &self.presence_nonce {
            Some(nonce) => {
                builder.field("presence_nonce", &nonce.form_descriptor());
            }
            None => {
                builder.field("presence_nonce", &"none");
            }
        }
        builder.finish()
    }
}

impl Display for IpcUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let principal_label = self
            .control_principal
            .as_ref()
            .map_or("none", |principal| principal.form_descriptor().name());
        let nonce_label = self
            .presence_nonce
            .as_ref()
            .map_or("none", |nonce| nonce.form_descriptor().name());
        write!(
            f,
            "control_principal={principal_label}, presence_nonce={nonce_label}"
        )
    }
}

impl Display for IpcErrorValidationReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnconsumedInputsForbiddenForPostCustodyDisposition { disposition } => write!(
                f,
                "unconsumed_inputs forbidden for post-custody disposition {}",
                disposition.name()
            ),
            Self::UnconsumedInputsForbiddenForReplayedFailure => {
                write!(f, "unconsumed_inputs forbidden for replayed_failure")
            }
            Self::InvalidDispositionForReplayedFailure { disposition } => write!(
                f,
                "disposition {} is invalid for replayed_failure",
                disposition.name()
            ),
        }
    }
}

impl Debug for IpcErrorConstructionErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcErrorConstructionErrorParams")
            .field("reason", &self.reason)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Debug for IpcErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcErrorConstructionError")
            .field("reason", &self.reason)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Display for IpcErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ipc error construction refused: {} ({})",
            self.reason, self.unconsumed_inputs
        )
    }
}

impl Error for IpcErrorConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for IpcErrorCauseParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource { member_id, source } => f
                .debug_struct("MemberSource")
                .field("member_id", &member_id.name())
                .field("source", source)
                .finish(),
            Self::RefusalDetail { member_id, detail } => f
                .debug_struct("RefusalDetail")
                .field(
                    "member_id",
                    &member_id.map(crate::declaration::IpcIdentifier::name),
                )
                .field("detail", detail)
                .finish(),
        }
    }
}

impl Debug for IpcErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource { member_id, source } => f
                .debug_struct("MemberSource")
                .field("member_id", &member_id.name())
                .field("source", source)
                .finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl Debug for IpcErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcErrorConstructorParams")
            .field("disposition", &self.disposition.name())
            .field("cause", &self.cause)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Debug for PreEffectMemberSourceErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreEffectMemberSourceErrorParams")
            .field("disposition", &self.disposition.name())
            .field("member_id", &self.member_id.name())
            .field("source", &self.source)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Debug for PostCustodyMemberSourceErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostCustodyMemberSourceErrorParams")
            .field("disposition", &self.disposition.name())
            .field("member_id", &self.member_id.name())
            .field("source", &self.source)
            .finish()
    }
}

impl Debug for PreEffectRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreEffectRefusalErrorParams")
            .field("disposition", &self.disposition.name())
            .field(
                "member_id",
                &self.member_id.map(crate::declaration::IpcIdentifier::name),
            )
            .field("refusal_detail", &self.refusal_detail)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Debug for PostCustodyRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostCustodyRefusalErrorParams")
            .field("disposition", &self.disposition.name())
            .field(
                "member_id",
                &self.member_id.map(crate::declaration::IpcIdentifier::name),
            )
            .field("refusal_detail", &self.refusal_detail)
            .finish()
    }
}

impl Debug for IpcErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcErrorParts")
            .field("disposition", &self.disposition.name())
            .field(
                "member_id",
                &self.member_id.map(crate::declaration::IpcIdentifier::name),
            )
            .field("cause", &self.cause)
            .field("unconsumed_inputs", &self.unconsumed_inputs)
            .finish()
    }
}

impl Debug for IpcError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcError")
            .field("disposition", &self.inner.disposition.name())
            .field(
                "member_id",
                &self
                    .inner
                    .member_id
                    .map(crate::declaration::IpcIdentifier::name),
            )
            .field("failed_capability", &self.failed_capability().name())
            .field("recovery_action", &self.recovery_action().name())
            .field(
                "countered_threat",
                &self
                    .countered_threat()
                    .map(crate::declaration::IpcSupplyChainThreatKind::name),
            )
            .field("cause", &self.inner.cause)
            .field("unconsumed_inputs", &self.inner.unconsumed_inputs)
            .finish()
    }
}

impl Display for IpcError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_label = self
            .inner
            .member_id
            .map_or("none", crate::declaration::IpcIdentifier::name);
        let threat_label = self
            .countered_threat()
            .map_or("none", crate::declaration::IpcSupplyChainThreatKind::name);
        write!(
            f,
            "ipc_error(disposition={}, member_id={member_label}, failed_capability={}, recovery_action={}, countered_threat={threat_label}, unconsumed_inputs=[{}]): ",
            self.inner.disposition.name(),
            self.failed_capability().name(),
            self.recovery_action().name(),
            self.inner.unconsumed_inputs,
        )?;
        match &self.inner.cause {
            IpcErrorCause::MemberSource { member_id, source } => {
                write!(f, "member_source(member_id={}): {source}", member_id.name())
            }
            IpcErrorCause::RefusalDetail(detail) => Display::fmt(detail, f),
        }
    }
}

impl Error for IpcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            IpcErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            IpcErrorCause::RefusalDetail(IpcRefusalDetail::BoundaryDeclaration(decl_error)) => {
                Some(decl_error)
            }
            IpcErrorCause::RefusalDetail(
                IpcRefusalDetail::ReceiptFormRefusal { .. }
                | IpcRefusalDetail::UnselectedIdentifier { .. }
                | IpcRefusalDetail::LiveLeaseConflict
                | IpcRefusalDetail::KeyPayloadMismatch
                | IpcRefusalDetail::AlreadyClaimedSingleUseOutput
                | IpcRefusalDetail::PreParseFrameBoundExceeded { .. }
                | IpcRefusalDetail::InboundQueueSaturated { .. }
                | IpcRefusalDetail::DeadlineExceeded { .. }
                | IpcRefusalDetail::OperationNotPermitted { .. }
                | IpcRefusalDetail::InsufficientCallerAuthority { .. }
                | IpcRefusalDetail::ControlPrincipalAuthenticationFailed { .. }
                | IpcRefusalDetail::ControlTokenFormMismatch { .. }
                | IpcRefusalDetail::PrincipalIdentityMismatch { .. }
                | IpcRefusalDetail::PrincipalFormMismatch { .. }
                | IpcRefusalDetail::PresenceNonceFormMismatch { .. }
                | IpcRefusalDetail::PresenceConfirmationRequired { .. }
                | IpcRefusalDetail::PresenceConfirmationRejected { .. }
                | IpcRefusalDetail::PresenceConfirmationExpired { .. }
                | IpcRefusalDetail::PresenceBindingMismatch { .. }
                | IpcRefusalDetail::ReplayedFailure { .. },
            ) => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Display for SampleIpcMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample ipc member error (member_id={}, detail_code={})",
            self.member_id.name(),
            self.detail_code
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Error for SampleIpcMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
