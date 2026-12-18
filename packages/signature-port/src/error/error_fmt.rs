//! Outer equality, secret-free `Debug` and `Display` formatting, `std::error::Error` chaining, and move-preserving [`SignatureErrorBuildError`] implementations for [`super`] (`CR-03@v2`).

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::{
    SignatureOperationKind, SigningKeyFormDescriptor, SingleUseSigningMaterial,
};

use super::interface::{
    SignatureError, SignatureErrorBuildError, SignatureErrorCause, SignatureErrorValidationReason,
    SignatureRefusalDetail,
};

fn unconsumed_signing_material_eq(
    left: &Option<SingleUseSigningMaterial>,
    right: &Option<SingleUseSigningMaterial>,
) -> bool {
    if left.as_ref().map(SingleUseSigningMaterial::form_descriptor)
        != right
            .as_ref()
            .map(SingleUseSigningMaterial::form_descriptor)
    {
        return false;
    }
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        true
    }
}

impl Error for SignatureError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            SignatureErrorCause::MemberSource(source) => Some(source.as_ref()),
            SignatureErrorCause::RefusalDetail(_) => None,
        }
    }
}

impl PartialEq for SignatureError {
    fn eq(&self, other: &Self) -> bool {
        let cause_matches = match (&self.cause, &other.cause) {
            (SignatureErrorCause::MemberSource(_), SignatureErrorCause::MemberSource(_)) => true,
            (
                SignatureErrorCause::RefusalDetail(left_detail),
                SignatureErrorCause::RefusalDetail(right_detail),
            ) => left_detail == right_detail,
            (SignatureErrorCause::MemberSource(_), SignatureErrorCause::RefusalDetail(_))
            | (SignatureErrorCause::RefusalDetail(_), SignatureErrorCause::MemberSource(_)) => {
                false
            }
        };
        self.disposition == other.disposition
            && self.member_identifier == other.member_identifier
            && self.operation == other.operation
            && self.stage_idempotency_key == other.stage_idempotency_key
            && cause_matches
            && unconsumed_signing_material_eq(
                &self.unconsumed_signing_material,
                &other.unconsumed_signing_material,
            )
    }
}

impl Eq for SignatureError {}

impl Debug for SignatureError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("SignatureError");
        builder
            .field("disposition", &self.disposition.name())
            .field("member_identifier", &self.member_identifier.name())
            .field("operation", &self.operation.name())
            .field("stage_idempotency_key", &self.stage_idempotency_key)
            .field("cause_kind", &self.cause_kind().name());
        match &self.cause {
            SignatureErrorCause::MemberSource(source) => {
                builder.field("member_source", source);
            }
            SignatureErrorCause::RefusalDetail(detail) => {
                builder.field("refusal_kind", &detail.kind().name());
                match detail {
                    SignatureRefusalDetail::ReceiptFormRefusal { expected_slot } => {
                        builder.field("expected_slot", &expected_slot.name());
                    }
                    SignatureRefusalDetail::UnselectedIdentifier { identifier } => {
                        builder.field("unselected_identifier", &identifier.name());
                    }
                    SignatureRefusalDetail::ReplayedFailure { outcome } => {
                        builder
                            .field("replayed_outcome_version", &outcome.record_version().name())
                            .field(
                                "replayed_fact_kind",
                                &outcome.observation().fact_kind().name(),
                            )
                            .field(
                                "replayed_fencing_token_sequence",
                                &outcome.fencing_token().sequence(),
                            )
                            .field(
                                "replayed_observed_at_unix_millis",
                                &outcome.observation().observed_at_unix_millis(),
                            )
                            .field(
                                "replayed_settled_at_unix_millis",
                                &outcome.settled_at_unix_millis(),
                            );
                    }
                    SignatureRefusalDetail::LiveLeaseConflict
                    | SignatureRefusalDetail::KeyPayloadMismatch
                    | SignatureRefusalDetail::AlreadyClaimedSingleUseOutput => {}
                }
            }
        }
        builder
            .field(
                "unconsumed_signing_key_form",
                &self
                    .unconsumed_signing_key_form()
                    .map(SigningKeyFormDescriptor::name),
            )
            .field(
                "unconsumed_signing_material",
                &self.unconsumed_signing_material,
            )
            .field("safe_recovery_action", &self.safe_recovery_action().name())
            .finish()
    }
}

impl Display for SignatureError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "signature-port {} on {} ({}",
            self.disposition.name(),
            self.member_identifier.name(),
            self.operation.name(),
        )?;
        match &self.stage_idempotency_key {
            Some(stage_key) => write!(
                f,
                ", stage_scope={}@{}",
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            )?,
            None => write!(f, ", stage_scope=none")?,
        }
        match &self.unconsumed_signing_material {
            Some(material) => write!(
                f,
                ", unconsumed_signing_material={} [{}]): ",
                material,
                material.form_descriptor().name()
            )?,
            None => write!(f, ", unconsumed_signing_material=none): ")?,
        }
        match &self.cause {
            SignatureErrorCause::MemberSource(source) => {
                write!(f, "{}: {source}", self.cause_kind().name())?;
            }
            SignatureErrorCause::RefusalDetail(detail) => {
                let refusal_name = detail.kind().name();
                match detail {
                    SignatureRefusalDetail::ReceiptFormRefusal { expected_slot } => {
                        write!(f, "{refusal_name} (expected_slot={})", expected_slot.name())?;
                    }
                    SignatureRefusalDetail::UnselectedIdentifier { identifier } => {
                        write!(f, "{refusal_name} (identifier={})", identifier.name())?;
                    }
                    SignatureRefusalDetail::ReplayedFailure { outcome } => {
                        write!(
                            f,
                            "{refusal_name} (version={}, fact_kind={}, fencing_token={}, observed_at_unix_millis={}, settled_at_unix_millis={})",
                            outcome.record_version().name(),
                            outcome.observation().fact_kind().name(),
                            outcome.fencing_token().sequence(),
                            outcome.observation().observed_at_unix_millis(),
                            outcome.settled_at_unix_millis(),
                        )?;
                    }
                    SignatureRefusalDetail::LiveLeaseConflict
                    | SignatureRefusalDetail::KeyPayloadMismatch
                    | SignatureRefusalDetail::AlreadyClaimedSingleUseOutput => {
                        write!(f, "{refusal_name}")?;
                    }
                }
            }
        }
        write!(f, " [recovery={}]", self.safe_recovery_action().name())
    }
}

impl Display for SignatureErrorValidationReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized signature-error {} identifier spelling {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownU8WireCode { domain, wire_code } => write!(
                f,
                "unrecognized signature-error {} u8 wire code {wire_code}",
                domain.name()
            ),
            Self::UnselectedIdentifierMismatch {
                member_identifier,
                refusal_identifier,
            } => write!(
                f,
                "outer member_identifier {} disagrees with unselected_identifier {}",
                member_identifier.name(),
                refusal_identifier.name()
            ),
            Self::SlotDisallowedForOperation {
                operation,
                expected_slot,
            } => write!(
                f,
                "input slot {} is not consumed by operation {}",
                expected_slot.name(),
                operation.name()
            ),
            Self::VerifyOperationRejectsSigningMaterial => write!(
                f,
                "operation {} consumes only public products and forbids single-use signing material",
                SignatureOperationKind::Verify.name()
            ),
            Self::DispositionForbidsSingleUseRecovery { disposition } => write!(
                f,
                "disposition {} forbids pre-effect single-use signing-material recovery",
                disposition.name()
            ),
            Self::RefusalKindForbidsSingleUseRecovery { refusal_kind } => write!(
                f,
                "refusal kind {} forbids pre-effect single-use signing-material recovery",
                refusal_kind.name()
            ),
        }
    }
}

impl Error for SignatureErrorValidationReason {}

impl SignatureErrorBuildError {
    /// Borrows the closed [`SignatureErrorValidationReason`] explaining why [`SignatureError::try_new`] refused construction.
    #[must_use]
    pub const fn reason(&self) -> &SignatureErrorValidationReason {
        &self.reason
    }

    /// Returns `true` when `self` holds unconsumed [`SingleUseSigningMaterial`] preserved from a rejected [`SignatureError::try_new`] call.
    #[must_use]
    pub const fn has_unconsumed_signing_material(&self) -> bool {
        self.unconsumed_signing_material.is_some()
    }

    /// Projects the [`SigningKeyFormDescriptor`] of any preserved unconsumed signing material without exposing secret bytes.
    #[must_use]
    pub fn unconsumed_signing_key_form(&self) -> Option<SigningKeyFormDescriptor> {
        self.unconsumed_signing_material
            .as_ref()
            .map(SingleUseSigningMaterial::form_descriptor)
    }

    /// Consumes `self` and recovers any preserved unconsumed [`SingleUseSigningMaterial`] by move.
    #[must_use]
    pub fn into_unconsumed_signing_material(self) -> Option<SingleUseSigningMaterial> {
        self.unconsumed_signing_material
    }
}

impl Error for SignatureErrorBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl PartialEq for SignatureErrorBuildError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && unconsumed_signing_material_eq(
                &self.unconsumed_signing_material,
                &other.unconsumed_signing_material,
            )
    }
}

impl Eq for SignatureErrorBuildError {}

impl Debug for SignatureErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureErrorBuildError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_signing_key_form",
                &self
                    .unconsumed_signing_key_form()
                    .map(SigningKeyFormDescriptor::name),
            )
            .field(
                "unconsumed_signing_material",
                &self.unconsumed_signing_material,
            )
            .finish()
    }
}

impl Display for SignatureErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.unconsumed_signing_material {
            Some(material) => write!(
                f,
                "signature error construction refused (unconsumed_signing_material={} [{}]): {}",
                material,
                material.form_descriptor().name(),
                self.reason
            ),
            None => write!(
                f,
                "signature error construction refused (unconsumed_signing_material=none): {}",
                self.reason
            ),
        }
    }
}
