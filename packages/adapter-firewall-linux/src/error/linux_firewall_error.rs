//! Move-only [`LinuxFirewallError`] constructors, inspection, `recovery_action`, telemetry summary, single-use presence recovery, and `FirewallError` lifting for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallIdentifier,
    FirewallPresenceNonce, FirewallPresenceSlotFormDescriptor,
};
use firewall_port::error::{
    FirewallDisposition, FirewallDispositionNarrowing, FirewallError,
    FirewallPostCustodyDisposition, FirewallPostCustodyMemberParams, FirewallPreEffectDisposition,
    FirewallPreEffectMemberParams, FirewallRecoveryAction, FirewallUnconsumedDigestParams,
    FirewallUnconsumedDigestReturn,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreCauseKind, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreRefusalDetail, IdempotencyStoreRefusalKind,
};

use crate::declaration::{LINUX_FIREWALL_IDENTIFIER, LinuxFirewallDeclarationError};

use super::interface::{
    LinuxFirewallDeclarationRefusalParams, LinuxFirewallError, LinuxFirewallErrorConstructionError,
    LinuxFirewallErrorReturn, LinuxFirewallErrorSplit, LinuxFirewallErrorState,
    LinuxFirewallErrorSummary, LinuxFirewallFailureKind, LinuxFirewallIdempotencyStoreErrorParams,
    LinuxFirewallOsDetail, LinuxFirewallPortDeclarationRefusalParams,
    LinuxFirewallPostCustodyOsFailureParams, LinuxFirewallPreEffectOsFailureParams,
};

const fn map_store_disposition(disposition: IdempotencyStoreDisposition) -> FirewallDisposition {
    match disposition {
        IdempotencyStoreDisposition::ValueRefusal => FirewallDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure => FirewallDisposition::PreEffectFailure,
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            FirewallDisposition::SettledPostEffectFailure
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            FirewallDisposition::AmbiguousInFlightFailure
        }
    }
}

impl LinuxFirewallError {
    /// Infallibly constructs a `DeclarationRefusal` [`LinuxFirewallError`] preserving [`LinuxFirewallDeclarationError`] unchanged.
    #[must_use]
    pub fn from_declaration_refusal(params: LinuxFirewallDeclarationRefusalParams) -> Self {
        Self {
            state: Box::new(LinuxFirewallErrorState::DeclarationRefusal {
                error: params.error,
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            }),
        }
    }

    /// Infallibly constructs a `FirewallDeclarationRefusal` [`LinuxFirewallError`] preserving [`FirewallDeclarationError`] unchanged.
    #[must_use]
    pub fn from_firewall_declaration_refusal(
        params: LinuxFirewallPortDeclarationRefusalParams,
    ) -> Self {
        Self {
            state: Box::new(LinuxFirewallErrorState::FirewallDeclarationRefusal {
                error: params.error,
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            }),
        }
    }

    /// Infallibly constructs an `IdempotencyStoreFailure` [`LinuxFirewallError`] preserving [`IdempotencyStoreError`] unchanged with no unconsumed presence nonce.
    #[must_use]
    pub fn from_idempotency_store_without_nonce(error: IdempotencyStoreError) -> Self {
        Self {
            state: Box::new(LinuxFirewallErrorState::IdempotencyStoreFailure {
                error,
                unconsumed_presence_nonce: None,
            }),
        }
    }

    /// Infallibly constructs a `PreEffectOsFailure` [`LinuxFirewallError`] carrying narrowed pre-effect disposition, narrowed failure kind, confined OS detail, and optional unconsumed presence nonce.
    #[must_use]
    pub fn from_pre_effect_os_failure(params: LinuxFirewallPreEffectOsFailureParams) -> Self {
        Self {
            state: Box::new(LinuxFirewallErrorState::PreEffectOsFailure {
                disposition: params.disposition,
                failure_kind: params.failure_kind,
                detail: params.detail,
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            }),
        }
    }

    /// Infallibly constructs a `PostCustodyOsFailure` [`LinuxFirewallError`] carrying zero unconsumed single-use presence slot.
    #[must_use]
    pub fn from_post_custody_os_failure(params: LinuxFirewallPostCustodyOsFailureParams) -> Self {
        Self {
            state: Box::new(LinuxFirewallErrorState::PostCustodyOsFailure {
                disposition: params.disposition,
                failure_kind: params.failure_kind,
                detail: params.detail,
            }),
        }
    }

    /// Fallibly constructs an `IdempotencyStoreFailure` [`LinuxFirewallError`], refusing unconsumed [`FirewallPresenceNonce`] values on post-custody or replayed store failures.
    pub fn try_from_idempotency_store(
        params: LinuxFirewallIdempotencyStoreErrorParams,
    ) -> LinuxFirewallErrorReturn {
        let LinuxFirewallIdempotencyStoreErrorParams {
            error,
            unconsumed_presence_nonce,
        } = params;

        if unconsumed_presence_nonce.is_some() {
            match error.disposition() {
                IdempotencyStoreDisposition::SettledPostEffectFailure => {
                    drop(unconsumed_presence_nonce);
                    return Err(
                        LinuxFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                            disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
                        },
                    );
                }
                IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                    drop(unconsumed_presence_nonce);
                    return Err(
                        LinuxFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                            disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                        },
                    );
                }
                IdempotencyStoreDisposition::ValueRefusal
                | IdempotencyStoreDisposition::PreEffectFailure => {
                    if error.refusal_kind() == Some(IdempotencyStoreRefusalKind::ReplayedFailure) {
                        drop(unconsumed_presence_nonce);
                        return Err(
                            LinuxFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure,
                        );
                    }
                }
            }
        }

        Ok(Self {
            state: Box::new(LinuxFirewallErrorState::IdempotencyStoreFailure {
                error,
                unconsumed_presence_nonce,
            }),
        })
    }

    /// Returns the fixed Linux host firewall member identifier (`FirewallIdentifier::Linux`).
    #[must_use]
    pub const fn member_identifier(&self) -> FirewallIdentifier {
        LINUX_FIREWALL_IDENTIFIER
    }

    /// Returns the closed [`LinuxFirewallFailureKind`] classifying this error.
    #[must_use]
    pub const fn failure_kind(&self) -> LinuxFirewallFailureKind {
        match &*self.state {
            LinuxFirewallErrorState::DeclarationRefusal { .. } => {
                LinuxFirewallFailureKind::DeclarationRefusal
            }
            LinuxFirewallErrorState::FirewallDeclarationRefusal { .. } => {
                LinuxFirewallFailureKind::FirewallDeclarationRefusal
            }
            LinuxFirewallErrorState::IdempotencyStoreFailure { .. } => {
                LinuxFirewallFailureKind::IdempotencyStoreFailure
            }
            LinuxFirewallErrorState::PreEffectOsFailure { failure_kind, .. } => {
                failure_kind.into_failure_kind()
            }
            LinuxFirewallErrorState::PostCustodyOsFailure { failure_kind, .. } => {
                failure_kind.into_failure_kind()
            }
        }
    }

    /// Borrows the inner [`LinuxFirewallDeclarationError`] when this error is a Linux declaration refusal.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&LinuxFirewallDeclarationError> {
        match &*self.state {
            LinuxFirewallErrorState::DeclarationRefusal { error, .. } => Some(error),
            LinuxFirewallErrorState::FirewallDeclarationRefusal { .. }
            | LinuxFirewallErrorState::IdempotencyStoreFailure { .. }
            | LinuxFirewallErrorState::PreEffectOsFailure { .. }
            | LinuxFirewallErrorState::PostCustodyOsFailure { .. } => None,
        }
    }

    /// Borrows the inner [`FirewallDeclarationError`] when this error is a `firewall-port` declaration refusal.
    #[must_use]
    pub const fn firewall_declaration_error(&self) -> Option<&FirewallDeclarationError> {
        match &*self.state {
            LinuxFirewallErrorState::FirewallDeclarationRefusal { error, .. } => Some(error),
            LinuxFirewallErrorState::DeclarationRefusal { .. }
            | LinuxFirewallErrorState::IdempotencyStoreFailure { .. }
            | LinuxFirewallErrorState::PreEffectOsFailure { .. }
            | LinuxFirewallErrorState::PostCustodyOsFailure { .. } => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] when this error originated in the idempotency store.
    #[must_use]
    pub const fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &*self.state {
            LinuxFirewallErrorState::IdempotencyStoreFailure { error, .. } => Some(error),
            LinuxFirewallErrorState::DeclarationRefusal { .. }
            | LinuxFirewallErrorState::FirewallDeclarationRefusal { .. }
            | LinuxFirewallErrorState::PreEffectOsFailure { .. }
            | LinuxFirewallErrorState::PostCustodyOsFailure { .. } => None,
        }
    }

    /// Returns the confined [`LinuxFirewallOsDetail`] when this error is a pre-effect or post-custody OS failure.
    #[must_use]
    pub const fn os_detail(&self) -> Option<LinuxFirewallOsDetail> {
        match &*self.state {
            LinuxFirewallErrorState::PreEffectOsFailure { detail, .. }
            | LinuxFirewallErrorState::PostCustodyOsFailure { detail, .. } => Some(*detail),
            LinuxFirewallErrorState::DeclarationRefusal { .. }
            | LinuxFirewallErrorState::FirewallDeclarationRefusal { .. }
            | LinuxFirewallErrorState::IdempotencyStoreFailure { .. } => None,
        }
    }

    /// Reports whether an unconsumed single-use [`FirewallPresenceNonce`] is currently held for recovery.
    #[must_use]
    pub const fn has_unconsumed_presence_nonce(&self) -> bool {
        match &*self.state {
            LinuxFirewallErrorState::DeclarationRefusal {
                unconsumed_presence_nonce,
                ..
            }
            | LinuxFirewallErrorState::FirewallDeclarationRefusal {
                unconsumed_presence_nonce,
                ..
            }
            | LinuxFirewallErrorState::IdempotencyStoreFailure {
                unconsumed_presence_nonce,
                ..
            }
            | LinuxFirewallErrorState::PreEffectOsFailure {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce.is_some(),
            LinuxFirewallErrorState::PostCustodyOsFailure { .. } => false,
        }
    }

    /// Returns the concrete-independent [`FirewallDisposition`] classifying this error.
    #[must_use]
    pub fn disposition(&self) -> FirewallDisposition {
        match &*self.state {
            LinuxFirewallErrorState::DeclarationRefusal { .. }
            | LinuxFirewallErrorState::FirewallDeclarationRefusal { .. } => {
                FirewallDisposition::ValueRefusal
            }
            LinuxFirewallErrorState::IdempotencyStoreFailure { error, .. } => {
                map_store_disposition(error.disposition())
            }
            LinuxFirewallErrorState::PreEffectOsFailure { disposition, .. } => {
                disposition.into_disposition()
            }
            LinuxFirewallErrorState::PostCustodyOsFailure { disposition, .. } => {
                disposition.into_disposition()
            }
        }
    }

    /// Returns a consent-preserving [`FirewallRecoveryAction`] without suggesting insecure firewall bypasses (`SI-19`, `XA-04@v2`).
    #[must_use]
    pub fn recovery_action(&self) -> FirewallRecoveryAction {
        match &*self.state {
            LinuxFirewallErrorState::DeclarationRefusal { .. }
            | LinuxFirewallErrorState::FirewallDeclarationRefusal { .. } => {
                FirewallRecoveryAction::ReverifyConsentedRuleInput
            }
            LinuxFirewallErrorState::PreEffectOsFailure { disposition, .. } => match disposition {
                FirewallPreEffectDisposition::ValueRefusal => {
                    FirewallRecoveryAction::ReverifyConsentedRuleInput
                }
                FirewallPreEffectDisposition::PreEffectFailure => {
                    FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs
                }
            },
            LinuxFirewallErrorState::PostCustodyOsFailure { disposition, .. } => {
                match disposition {
                    FirewallPostCustodyDisposition::AmbiguousInFlightFailure => {
                        FirewallRecoveryAction::AwaitActiveLeaseOrReconcile
                    }
                    FirewallPostCustodyDisposition::SettledPostEffectFailure => {
                        FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
                    }
                }
            }
            LinuxFirewallErrorState::IdempotencyStoreFailure { error, .. } => {
                match error.refusal_kind() {
                    Some(
                        IdempotencyStoreRefusalKind::ReceiptFormRefusal
                        | IdempotencyStoreRefusalKind::KeyPayloadMismatch,
                    ) => FirewallRecoveryAction::ReverifyConsentedRuleInput,
                    Some(IdempotencyStoreRefusalKind::UnselectedIdentifier) => {
                        FirewallRecoveryAction::CheckConfiguredAdapterSelection
                    }
                    Some(
                        IdempotencyStoreRefusalKind::LiveLeaseConflict
                        | IdempotencyStoreRefusalKind::SupersededFencingToken
                        | IdempotencyStoreRefusalKind::LeaseLapsed
                        | IdempotencyStoreRefusalKind::RecordNotSettled,
                    ) => FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
                    Some(
                        IdempotencyStoreRefusalKind::ReplayedFailure
                        | IdempotencyStoreRefusalKind::RecordAlreadySettled
                        | IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
                    ) => FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
                    Some(IdempotencyStoreRefusalKind::RecordNotFound) => {
                        FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs
                    }
                    None => match error.disposition() {
                        IdempotencyStoreDisposition::ValueRefusal => {
                            FirewallRecoveryAction::ReverifyConsentedRuleInput
                        }
                        IdempotencyStoreDisposition::PreEffectFailure => {
                            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs
                        }
                        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile
                        }
                        IdempotencyStoreDisposition::SettledPostEffectFailure => {
                            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
                        }
                    },
                }
            }
        }
    }

    /// Returns the inner [`IdempotencyStoreOperationKind`] when this error wraps an [`IdempotencyStoreError`].
    #[must_use]
    pub fn idempotency_store_operation_kind(&self) -> Option<IdempotencyStoreOperationKind> {
        self.idempotency_store_error()
            .map(IdempotencyStoreError::operation_kind)
    }

    /// Returns the inner [`IdempotencyStoreRefusalKind`] when this error wraps a refusal-detail [`IdempotencyStoreError`].
    #[must_use]
    pub fn idempotency_store_refusal_kind(&self) -> Option<IdempotencyStoreRefusalKind> {
        self.idempotency_store_error()
            .and_then(IdempotencyStoreError::refusal_kind)
    }

    /// Returns the inner [`IdempotencyStoreCauseKind`] when this error wraps an [`IdempotencyStoreError`].
    #[must_use]
    pub fn idempotency_store_cause_kind(&self) -> Option<IdempotencyStoreCauseKind> {
        self.idempotency_store_error()
            .map(IdempotencyStoreError::cause_kind)
    }

    /// Returns the inner [`ObservedSettlementFactKind`] when this error wraps a replayed [`IdempotencyStoreError`].
    #[must_use]
    pub fn idempotency_store_observed_fact_kind(&self) -> Option<ObservedSettlementFactKind> {
        self.idempotency_store_error()
            .and_then(IdempotencyStoreError::refusal_detail)
            .and_then(IdempotencyStoreRefusalDetail::observed_fact_kind)
    }

    /// Projects a secret-free [`LinuxFirewallErrorSummary`] strictly over closed identifiers and form descriptors.
    #[must_use]
    pub fn instrumentation_summary(&self) -> LinuxFirewallErrorSummary {
        LinuxFirewallErrorSummary {
            member_identifier: self.member_identifier(),
            disposition: self.disposition(),
            failure_kind: self.failure_kind(),
            recovery_action: self.recovery_action(),
            os_detail: self.os_detail(),
            store_operation_kind: self.idempotency_store_operation_kind(),
            store_refusal_kind: self.idempotency_store_refusal_kind(),
            store_observed_fact_kind: self.idempotency_store_observed_fact_kind(),
            unconsumed_presence_form: self.unconsumed_presence_active_form(),
        }
    }

    /// Borrows any held unconsumed [`FirewallPresenceNonce`] without consuming `self`.
    #[must_use]
    pub fn unconsumed_presence_nonce(&self) -> Option<&FirewallPresenceNonce> {
        match &*self.state {
            LinuxFirewallErrorState::DeclarationRefusal {
                unconsumed_presence_nonce,
                ..
            }
            | LinuxFirewallErrorState::FirewallDeclarationRefusal {
                unconsumed_presence_nonce,
                ..
            }
            | LinuxFirewallErrorState::IdempotencyStoreFailure {
                unconsumed_presence_nonce,
                ..
            }
            | LinuxFirewallErrorState::PreEffectOsFailure {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce.as_ref(),
            LinuxFirewallErrorState::PostCustodyOsFailure { .. } => None,
        }
    }

    /// Projects the narrowed [`FirewallActivePresenceForm`] of any held unconsumed presence nonce.
    #[must_use]
    pub fn unconsumed_presence_active_form(&self) -> Option<FirewallActivePresenceForm> {
        self.unconsumed_presence_nonce()
            .map(FirewallPresenceNonce::active_form)
    }

    /// Projects the widened [`FirewallPresenceSlotFormDescriptor`] of any held unconsumed presence nonce.
    #[must_use]
    pub fn unconsumed_presence_slot_form(&self) -> Option<FirewallPresenceSlotFormDescriptor> {
        self.unconsumed_presence_nonce()
            .map(FirewallPresenceNonce::slot_form)
    }

    /// Projects the underlying [`SingleUseFormDescriptor`] of any held unconsumed presence nonce.
    #[must_use]
    pub fn unconsumed_single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_presence_nonce()
            .map(FirewallPresenceNonce::single_use_form_descriptor)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] over any held unconsumed presence nonce without consuming `self`.
    pub fn unconsumed_presence_keyed_digest(
        &self,
        params: FirewallUnconsumedDigestParams<'_>,
    ) -> FirewallUnconsumedDigestReturn {
        match self.unconsumed_presence_nonce() {
            None => Ok(None),
            Some(nonce) => nonce
                .keyed_digest(params.digest_key, params.context)
                .map(Some),
        }
    }

    /// Consumes `self` by value to move out any unconsumed [`FirewallPresenceNonce`] intact.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce> {
        match *self.state {
            LinuxFirewallErrorState::DeclarationRefusal {
                unconsumed_presence_nonce,
                ..
            }
            | LinuxFirewallErrorState::FirewallDeclarationRefusal {
                unconsumed_presence_nonce,
                ..
            }
            | LinuxFirewallErrorState::IdempotencyStoreFailure {
                unconsumed_presence_nonce,
                ..
            }
            | LinuxFirewallErrorState::PreEffectOsFailure {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce,
            LinuxFirewallErrorState::PostCustodyOsFailure { .. } => None,
        }
    }

    /// Splits `self` by value into [`LinuxFirewallErrorSplit`], hoisting any unconsumed [`FirewallPresenceNonce`] out while preserving inner `!Clone` [`IdempotencyStoreError`] intact.
    #[must_use]
    pub fn split_unconsumed_presence_nonce(self) -> LinuxFirewallErrorSplit {
        match *self.state {
            LinuxFirewallErrorState::DeclarationRefusal {
                error,
                unconsumed_presence_nonce,
            } => LinuxFirewallErrorSplit {
                error_without_nonce: Self {
                    state: Box::new(LinuxFirewallErrorState::DeclarationRefusal {
                        error,
                        unconsumed_presence_nonce: None,
                    }),
                },
                unconsumed_presence_nonce,
            },
            LinuxFirewallErrorState::FirewallDeclarationRefusal {
                error,
                unconsumed_presence_nonce,
            } => LinuxFirewallErrorSplit {
                error_without_nonce: Self {
                    state: Box::new(LinuxFirewallErrorState::FirewallDeclarationRefusal {
                        error,
                        unconsumed_presence_nonce: None,
                    }),
                },
                unconsumed_presence_nonce,
            },
            LinuxFirewallErrorState::IdempotencyStoreFailure {
                error,
                unconsumed_presence_nonce,
            } => LinuxFirewallErrorSplit {
                error_without_nonce: Self {
                    state: Box::new(LinuxFirewallErrorState::IdempotencyStoreFailure {
                        error,
                        unconsumed_presence_nonce: None,
                    }),
                },
                unconsumed_presence_nonce,
            },
            LinuxFirewallErrorState::PreEffectOsFailure {
                disposition,
                failure_kind,
                detail,
                unconsumed_presence_nonce,
            } => LinuxFirewallErrorSplit {
                error_without_nonce: Self {
                    state: Box::new(LinuxFirewallErrorState::PreEffectOsFailure {
                        disposition,
                        failure_kind,
                        detail,
                        unconsumed_presence_nonce: None,
                    }),
                },
                unconsumed_presence_nonce,
            },
            LinuxFirewallErrorState::PostCustodyOsFailure {
                disposition,
                failure_kind,
                detail,
            } => LinuxFirewallErrorSplit {
                error_without_nonce: Self {
                    state: Box::new(LinuxFirewallErrorState::PostCustodyOsFailure {
                        disposition,
                        failure_kind,
                        detail,
                    }),
                },
                unconsumed_presence_nonce: None,
            },
        }
    }

    /// Lifts `self` into pointer-sized [`FirewallError`], hoisting any unconsumed [`FirewallPresenceNonce`] on pre-effect dispositions and preserving `LinuxFirewallError` for downcasting.
    #[must_use]
    pub fn into_firewall_error(self) -> FirewallError {
        match self.disposition().into_narrowing() {
            FirewallDispositionNarrowing::PreEffect(pre_effect) => {
                let LinuxFirewallErrorSplit {
                    error_without_nonce,
                    unconsumed_presence_nonce,
                } = self.split_unconsumed_presence_nonce();
                FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                    disposition: pre_effect,
                    member_source: Box::new(error_without_nonce),
                    unconsumed_presence_nonce,
                })
            }
            FirewallDispositionNarrowing::PostCustody(post_custody) => {
                FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                    disposition: post_custody,
                    member_source: Box::new(self),
                })
            }
        }
    }
}
