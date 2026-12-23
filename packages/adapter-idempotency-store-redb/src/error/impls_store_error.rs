//! `RedbIdempotencyStoreError` and `RedbIdempotencyStoreErrorSplit` constructors, inspectors, telemetry projections, single-use recovery, family lifting, and trait implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use at_rest_cipher_port::error::AtRestCipherError;
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use clock_port::error::ClockError;
use filesystem_port::error::FilesystemError;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    SingleUseCustodySlot,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, PostCustodyMemberErrorParams,
    PreCustodyMemberErrorParams, RecoveredSingleUseInputs, RecoveredSingleUseSlotSummary,
};

use crate::declaration::{RedbDeclarationError, RedbInnerFamilyKind};

use super::impls_cause_and_rejected::{fmt_slot_summaries, slots_eq, summarize_slots};
use super::interface::{
    OptionalErrorSourceRef, PostCustodyRedbErrorParams, PreCustodyRedbErrorParams,
    RedbErrorBuildReason, RedbErrorCauseKind, RedbErrorInstrumentationView,
    RedbIdempotencyStoreCause, RedbIdempotencyStoreError,
    RedbIdempotencyStoreErrorConstructorParams, RedbIdempotencyStoreErrorRejectedError,
    RedbIdempotencyStoreErrorRejectedParams, RedbIdempotencyStoreErrorSplit,
    RedbIdempotencyStoreErrorTryNewReturn, RedbOperationErrorContext, RedbStorageFailureDetail,
};

impl RedbIdempotencyStoreError {
    /// Constructs a pre-custody [`RedbIdempotencyStoreError`] infallibly, binding `Storage` table attribution from `operation_context` and preserving `unconsumed_single_use_slots` in encounter order (`XA-03`, `CR-07`).
    #[must_use]
    pub fn from_pre_custody(params: PreCustodyRedbErrorParams) -> Self {
        let context_table = params.operation_context.table_kind();
        Self {
            disposition: params.disposition.to_disposition(),
            operation_context: params.operation_context,
            cause: params.cause.into_cause(context_table),
            unconsumed_single_use_slots: params.unconsumed_single_use_slots,
        }
    }

    /// Constructs a zero-slot post-custody [`RedbIdempotencyStoreError`] infallibly, binding `Storage` table attribution from `operation_context` (`XA-03`).
    #[must_use]
    pub fn from_post_custody(params: PostCustodyRedbErrorParams) -> Self {
        let context_table = params.operation_context.table_kind();
        Self {
            disposition: params.disposition.to_disposition(),
            operation_context: params.operation_context,
            cause: params.cause.into_cause(context_table),
            unconsumed_single_use_slots: Vec::new(),
        }
    }

    /// Validates disposition recovery eligibility and storage-failure table alignment fail-closed, returning all unconsumed single-use custody slots intact inside [`RedbIdempotencyStoreErrorRejectedError`] on rejection (`CR-07`).
    pub fn try_new(
        params: RedbIdempotencyStoreErrorConstructorParams,
    ) -> RedbIdempotencyStoreErrorTryNewReturn {
        if !params.disposition.permits_single_use_recovery()
            && !params.unconsumed_single_use_slots.is_empty()
        {
            let slot_count = params.unconsumed_single_use_slots.len();
            return Err(RedbIdempotencyStoreErrorRejectedError::from_parts(
                RedbIdempotencyStoreErrorRejectedParams {
                    reason: RedbErrorBuildReason::SingleUseRecoveryForbiddenForDisposition {
                        disposition: params.disposition,
                        slot_count,
                    },
                    unconsumed_single_use_slots: params.unconsumed_single_use_slots,
                },
            ));
        }

        if let RedbIdempotencyStoreCause::Storage(detail) = &params.cause
            && let Some(failure_table) = detail.table_kind()
            && params.operation_context.table_kind() != Some(failure_table)
        {
            return Err(RedbIdempotencyStoreErrorRejectedError::from_parts(
                RedbIdempotencyStoreErrorRejectedParams {
                    reason: RedbErrorBuildReason::StorageTableContextMismatch {
                        context_table: params.operation_context.table_kind(),
                        failure_table,
                    },
                    unconsumed_single_use_slots: params.unconsumed_single_use_slots,
                },
            ));
        }

        Ok(Self {
            disposition: params.disposition,
            operation_context: params.operation_context,
            cause: params.cause,
            unconsumed_single_use_slots: params.unconsumed_single_use_slots,
        })
    }

    /// Returns the concrete store member identifier ([`IdempotencyStoreIdentifier::Redb`]).
    #[must_use]
    pub const fn member_identifier(&self) -> IdempotencyStoreIdentifier {
        IdempotencyStoreIdentifier::Redb
    }

    /// Returns the concrete-independent [`IdempotencyStoreDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> IdempotencyStoreDisposition {
        self.disposition
    }

    /// Borrows the validated [`RedbOperationErrorContext`].
    #[must_use]
    pub const fn operation_context(&self) -> &RedbOperationErrorContext {
        &self.operation_context
    }

    /// Returns the [`IdempotencyStoreOperationKind`] on which this error occurred.
    #[must_use]
    pub const fn operation_kind(&self) -> IdempotencyStoreOperationKind {
        self.operation_context.operation_kind()
    }

    /// Borrows the closed [`RedbIdempotencyStoreCause`].
    #[must_use]
    pub const fn cause(&self) -> &RedbIdempotencyStoreCause {
        &self.cause
    }

    /// Classifies the carried cause into [`RedbErrorCauseKind`].
    #[must_use]
    pub const fn cause_kind(&self) -> RedbErrorCauseKind {
        self.cause.kind()
    }

    /// Projects the inner family kind when this error wraps an inner `clock-port`, `filesystem-port`, or `at-rest-cipher-port` failure.
    #[must_use]
    pub const fn inner_family_kind(&self) -> Option<RedbInnerFamilyKind> {
        self.cause.inner_family_kind()
    }

    /// Returns the confined [`RedbStorageFailureDetail`] when `cause` is `Storage`.
    #[must_use]
    pub const fn storage_failure(&self) -> Option<RedbStorageFailureDetail> {
        self.cause.storage_failure()
    }

    /// Borrows the unchanged inner [`ClockError`] when `cause` is `Clock`.
    #[must_use]
    pub fn clock_error(&self) -> Option<&ClockError> {
        self.cause.clock_error()
    }

    /// Borrows the unchanged inner [`FilesystemError`] when `cause` is `Filesystem`.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        self.cause.filesystem_error()
    }

    /// Borrows the unchanged inner [`AtRestCipherError`] when `cause` is `AtRestCipher`.
    #[must_use]
    pub fn at_rest_cipher_error(&self) -> Option<&AtRestCipherError> {
        self.cause.at_rest_cipher_error()
    }

    /// Borrows the unchanged inner [`RedbDeclarationError`] when `cause` is `Declaration`.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&RedbDeclarationError> {
        self.cause.declaration_error()
    }

    /// Borrows the unchanged inner [`IdempotencyStoreDeclarationError`] when `cause` is `PortDeclaration`.
    #[must_use]
    pub fn port_declaration_error(&self) -> Option<&IdempotencyStoreDeclarationError> {
        self.cause.port_declaration_error()
    }

    /// Returns the copied [`IdempotencyPrimitiveError`] when `cause` is `Primitive`.
    #[must_use]
    pub const fn primitive_error(&self) -> Option<IdempotencyPrimitiveError> {
        self.cause.primitive_error()
    }

    /// Returns the copied [`SingleUseWrapperError`] when `cause` is `SingleUseWrapper`.
    #[must_use]
    pub const fn single_use_wrapper_error(&self) -> Option<SingleUseWrapperError> {
        self.cause.single_use_wrapper_error()
    }

    /// Returns the copied [`SecretWrapperError`] when `cause` is `SecretWrapper`.
    #[must_use]
    pub const fn secret_wrapper_error(&self) -> Option<SecretWrapperError> {
        self.cause.secret_wrapper_error()
    }

    /// Borrows the unconsumed single-use custody slots without consuming `self`.
    #[must_use]
    pub fn unconsumed_single_use_slots(&self) -> &[SingleUseCustodySlot] {
        &self.unconsumed_single_use_slots
    }

    /// Reports whether this error carries at least one unconsumed single-use custody slot.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.unconsumed_single_use_slots.is_empty()
    }

    /// Projects form-descriptor-only [`RecoveredSingleUseSlotSummary`] entries in encounter order without reading secret bytes (`CR-07`).
    #[must_use]
    pub fn unconsumed_slot_summaries(&self) -> Vec<RecoveredSingleUseSlotSummary> {
        summarize_slots(&self.unconsumed_single_use_slots)
    }

    /// Projects a secret-free [`RedbErrorInstrumentationView`] solely from closed identifiers, optional inner dispositions, and form descriptors (`CR-07`).
    #[must_use]
    pub fn instrumentation_view(&self) -> RedbErrorInstrumentationView {
        RedbErrorInstrumentationView {
            member_identifier: self.member_identifier(),
            disposition: self.disposition,
            operation_kind: self.operation_kind(),
            table_kind: self.operation_context.table_kind(),
            cause_kind: self.cause_kind(),
            inner_family_kind: self.inner_family_kind(),
            storage_failure_kind: self
                .cause
                .storage_failure()
                .map(RedbStorageFailureDetail::failure_kind),
            inner_clock_disposition: self.cause.clock_error().map(ClockError::disposition),
            inner_filesystem_disposition: self
                .cause
                .filesystem_error()
                .map(FilesystemError::disposition),
            inner_at_rest_disposition: self
                .cause
                .at_rest_cipher_error()
                .map(AtRestCipherError::disposition),
            unconsumed_slots: self.unconsumed_slot_summaries(),
        }
    }

    /// Consumes this error and returns all unconsumed single-use custody slots verbatim in encounter order (`XA-03`, `CR-07`).
    #[must_use]
    pub fn into_unconsumed_single_use_slots(self) -> Vec<SingleUseCustodySlot> {
        self.unconsumed_single_use_slots
    }

    /// Consumes this error and partitions unconsumed single-use custody slots into [`RecoveredSingleUseInputs`] (`XA-03`, `CR-07`).
    #[must_use]
    pub fn into_partitioned_single_use_inputs(self) -> RecoveredSingleUseInputs {
        RecoveredSingleUseInputs::from_custody_slots(self.unconsumed_single_use_slots)
    }

    /// Detaches unconsumed single-use custody slots by move while keeping disposition, operation context, and uniquely owned cause intact (`XA-03`, `CR-07`).
    #[must_use]
    pub fn split_unconsumed_single_use_inputs(self) -> RedbIdempotencyStoreErrorSplit {
        let recovered_slots = self.unconsumed_single_use_slots;
        let error_without_inputs = Self {
            disposition: self.disposition,
            operation_context: self.operation_context,
            cause: self.cause,
            unconsumed_single_use_slots: Vec::new(),
        };
        RedbIdempotencyStoreErrorSplit {
            error_without_inputs,
            recovered_slots,
        }
    }

    /// Lifts this concrete member error into [`IdempotencyStoreError`], moving pre-custody single-use slots onto the outer family error while keeping this error downcastable as `BoxedMemberError` (`XA-03`, `CR-07`).
    #[must_use]
    pub fn into_family_error(self) -> IdempotencyStoreError {
        let operation_kind = self.operation_kind();
        match self.disposition {
            IdempotencyStoreDisposition::ValueRefusal => {
                let split = self.split_unconsumed_single_use_inputs();
                IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(split.error_without_inputs),
                    unconsumed_single_use_slots: split.recovered_slots,
                })
            }
            IdempotencyStoreDisposition::PreEffectFailure => {
                let split = self.split_unconsumed_single_use_inputs();
                IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(split.error_without_inputs),
                    unconsumed_single_use_slots: split.recovered_slots,
                })
            }
            IdempotencyStoreDisposition::SettledPostEffectFailure => {
                IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                    disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                    operation_kind,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(self),
                })
            }
            IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                    disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    operation_kind,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(self),
                })
            }
        }
    }
}

impl Debug for RedbIdempotencyStoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbIdempotencyStoreError")
            .field("member_identifier", &self.member_identifier().name())
            .field("disposition", &self.disposition.name())
            .field("operation_context", &self.operation_context)
            .field("cause", &self.cause)
            .field("unconsumed_slots", &self.unconsumed_slot_summaries())
            .finish()
    }
}

impl Display for RedbIdempotencyStoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let summaries = self.unconsumed_slot_summaries();
        write!(
            f,
            "redb idempotency store {} ({}; unconsumed_slots=",
            self.disposition.name(),
            self.operation_context
        )?;
        fmt_slot_summaries(f, &summaries)?;
        write!(f, "): {}", self.cause)
    }
}

impl std::error::Error for RedbIdempotencyStoreError {
    fn source(&self) -> OptionalErrorSourceRef<'_> {
        self.cause.source_error()
    }
}

impl PartialEq for RedbIdempotencyStoreError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation_context == other.operation_context
            && self.cause == other.cause
            && slots_eq(
                &self.unconsumed_single_use_slots,
                &other.unconsumed_single_use_slots,
            )
    }
}

impl Eq for RedbIdempotencyStoreError {}

impl Debug for RedbIdempotencyStoreErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbIdempotencyStoreErrorSplit")
            .field("error_without_inputs", &self.error_without_inputs)
            .field(
                "recovered_slot_summaries",
                &summarize_slots(&self.recovered_slots),
            )
            .finish()
    }
}

impl PartialEq for RedbIdempotencyStoreErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_inputs == other.error_without_inputs
            && slots_eq(&self.recovered_slots, &other.recovered_slots)
    }
}

impl Eq for RedbIdempotencyStoreErrorSplit {}
