//! Metadata, fail-closed safe-recovery-action, cause and opaque member-source downcasting, and single-use signing-material inspection and move-recovery projections on [`SignatureError`] for [`super`] (`CR-03@v2`).

use std::error::Error;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    SignatureIdentifier, SignatureOperationKind, SigningKeyFormDescriptor, SingleUseSigningMaterial,
};

use super::interface::{
    BorrowedSignatureMemberError, SignatureCauseKind, SignatureDisposition, SignatureError,
    SignatureErrorCause, SignatureErrorCauseRef, SignatureRefusalDetail, SignatureRefusalKind,
    SignatureSafeRecoveryAction,
};

impl SignatureError {
    /// Projects the concrete-independent [`SignatureDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> SignatureDisposition {
        self.disposition
    }

    /// Projects the closed [`SignatureIdentifier`] associated with the failed call.
    #[must_use]
    pub const fn member_identifier(&self) -> SignatureIdentifier {
        self.member_identifier
    }

    /// Projects the closed [`SignatureOperationKind`] (`Sign` or `Verify`).
    #[must_use]
    pub const fn operation(&self) -> SignatureOperationKind {
        self.operation
    }

    /// Borrows the optional [`StageIdempotencyKey`] stage or inner-call context.
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> Option<&StageIdempotencyKey> {
        self.stage_idempotency_key.as_ref()
    }

    /// Projects the closed [`SignatureCauseKind`] without touching the boxed member error.
    #[must_use]
    pub const fn cause_kind(&self) -> SignatureCauseKind {
        self.cause.kind()
    }

    const fn disposition_recovery_action(&self) -> SignatureSafeRecoveryAction {
        match self.disposition {
            SignatureDisposition::ValueRefusal => {
                SignatureSafeRecoveryAction::RejectInputAndInspectCause
            }
            SignatureDisposition::PreEffectFailure => {
                SignatureSafeRecoveryAction::RetryBeforeEffectWithRecoveredInput
            }
            SignatureDisposition::AmbiguousInFlightFailure => {
                SignatureSafeRecoveryAction::AwaitOrReconcileInFlightLease
            }
            SignatureDisposition::SettledPostEffectFailure => {
                SignatureSafeRecoveryAction::InspectSettledOutcomeWithoutReplay
            }
        }
    }

    /// Projects the fail-closed [`SignatureSafeRecoveryAction`] for `self` without suggesting verification bypasses, nonce reuse, or classical fallback.
    #[must_use]
    pub fn safe_recovery_action(&self) -> SignatureSafeRecoveryAction {
        match self.cause.kind() {
            SignatureCauseKind::MemberSource => self.disposition_recovery_action(),
            SignatureCauseKind::RefusalDetail => match &self.cause {
                SignatureErrorCause::MemberSource(_) => self.disposition_recovery_action(),
                SignatureErrorCause::RefusalDetail(detail) => match detail.kind() {
                    SignatureRefusalKind::UnselectedIdentifier => {
                        SignatureSafeRecoveryAction::CorrectWiringOrPlanSelection
                    }
                    SignatureRefusalKind::LiveLeaseConflict => {
                        SignatureSafeRecoveryAction::AwaitOrReconcileInFlightLease
                    }
                    SignatureRefusalKind::ReplayedFailure
                    | SignatureRefusalKind::AlreadyClaimedSingleUseOutput => {
                        SignatureSafeRecoveryAction::InspectSettledOutcomeWithoutReplay
                    }
                    SignatureRefusalKind::ReceiptFormRefusal
                    | SignatureRefusalKind::KeyPayloadMismatch => {
                        self.disposition_recovery_action()
                    }
                },
            },
        }
    }

    /// Borrows the underlying cause as [`SignatureErrorCauseRef`].
    #[must_use]
    pub fn cause(&self) -> SignatureErrorCauseRef<'_> {
        match &self.cause {
            SignatureErrorCause::MemberSource(source) => {
                SignatureErrorCauseRef::MemberSource(source.as_ref())
            }
            SignatureErrorCause::RefusalDetail(detail) => {
                SignatureErrorCauseRef::RefusalDetail(detail)
            }
        }
    }

    /// Borrows the closed [`SignatureRefusalDetail`] when `self` carries a family-level refusal.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&SignatureRefusalDetail> {
        match &self.cause {
            SignatureErrorCause::MemberSource(_) => None,
            SignatureErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the opaque concrete or adapter member error when `self` carries [`SignatureErrorCause::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<BorrowedSignatureMemberError<'_>> {
        match &self.cause {
            SignatureErrorCause::MemberSource(source) => Some(source.as_ref()),
            SignatureErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the opaque member error by shared reference when `E` matches the concrete's dynamic member error type.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            SignatureErrorCause::MemberSource(source) => {
                let err_ref: &(dyn Error + 'static) = source.as_ref();
                err_ref.downcast_ref::<E>()
            }
            SignatureErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Returns `true` when `self` holds unconsumed [`SingleUseSigningMaterial`] eligible for move recovery.
    #[must_use]
    pub const fn has_unconsumed_signing_material(&self) -> bool {
        self.unconsumed_signing_material.is_some()
    }

    /// Projects the [`SigningKeyFormDescriptor`] of any unconsumed signing material without exposing secret bytes.
    #[must_use]
    pub fn unconsumed_signing_key_form(&self) -> Option<SigningKeyFormDescriptor> {
        self.unconsumed_signing_material
            .as_ref()
            .map(SingleUseSigningMaterial::form_descriptor)
    }

    /// Projects the [`SingleUseFormDescriptor`] of any unconsumed signing material without exposing secret bytes.
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_signing_material
            .as_ref()
            .map(SingleUseSigningMaterial::single_use_form_descriptor)
    }

    /// Projects the [`SignatureSchemeId`] of any unconsumed signing material without exposing secret bytes.
    #[must_use]
    pub fn unconsumed_signing_scheme_id(&self) -> Option<SignatureSchemeId> {
        self.unconsumed_signing_key_form()
            .map(SigningKeyFormDescriptor::scheme_id)
    }

    /// Extracts unconsumed [`SingleUseSigningMaterial`] once in place while leaving `self` intact as an opaque outer source.
    pub fn take_unconsumed_signing_material(&mut self) -> Option<SingleUseSigningMaterial> {
        self.unconsumed_signing_material.take()
    }

    /// Consumes `self` and moves out any unconsumed [`SingleUseSigningMaterial`].
    #[must_use]
    pub fn into_unconsumed_signing_material(self) -> Option<SingleUseSigningMaterial> {
        self.unconsumed_signing_material
    }
}
