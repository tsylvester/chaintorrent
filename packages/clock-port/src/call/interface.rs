//! Public family-call port-handle and member-table types, four-slot `read_clock` and `wait_clock_retry` inputs, and `test-support` contract-runner types for [`super`].

use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::future::Future;
#[cfg(any(test, feature = "test-support"))]
use std::num::NonZeroUsize;
#[cfg(any(test, feature = "test-support"))]
use std::pin::Pin;

#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

#[cfg(any(test, feature = "test-support"))]
use crate::acceptance::ClockCompositionRefusal;
#[cfg(any(test, feature = "test-support"))]
use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockRequestForm, ClockTimestampForm,
};
use crate::declaration::{ClockDeclaration, ClockIdentifier, ClockStagePlanParams};
#[cfg(any(test, feature = "test-support"))]
use crate::error::{ClockDisposition, ClockError};
use crate::port::{ClockCallFuture, ClockInvocationEnvelope, ClockPortReturn, IClockPort};

/// Uniquely owned thread-safe dynamically dispatchable [`IClockPort`] handle (`zero Arc`, `zero Rc`).
pub type ClockPortHandle = Box<dyn IClockPort>;

/// Holder-scoped [`IClockPort`] handle paired with its validated static [`ClockDeclaration`].
pub struct WiredClockMember {
    /// Static member declaration advertising holder-scoped authority and accepted [`crate::declaration::ClockRequestForm`]s.
    pub declaration: ClockDeclaration,
    /// Uniquely owned thread-safe dynamically dispatchable [`IClockPort`] handle.
    pub port: ClockPortHandle,
}

/// Deterministic `BTreeMap` table mapping each wired [`ClockIdentifier`] to its holder-scoped [`WiredClockMember`].
pub type ClockPortMemberTable = BTreeMap<ClockIdentifier, WiredClockMember>;

/// Direct two-arm return alias for [`super::read_clock`] and [`super::wait_clock_retry`] returning either [`crate::declaration::ClockTimestampProduct`] or [`crate::error::ClockError`].
pub type CallClockReturn = ClockPortReturn;

/// Heap-allocated, pinned, sendable future resolving to [`CallClockReturn`] while borrowing [`CallClockDeps`] for `'a` (returned by [`super::wait_clock_retry`]).
pub type CallClockFuture<'a> = ClockCallFuture<'a>;

/// Trusted four-slot synchronous family-call function-pointer signature matching [`super::read_clock`].
pub type ReadClockFn = fn(&CallClockDeps, CallClockParams, CallClockPayload) -> CallClockReturn;

/// Trusted four-slot future-returning family-call function-pointer signature matching [`super::wait_clock_retry`].
pub type WaitClockRetryFn =
    for<'a> fn(&'a CallClockDeps, CallClockParams, CallClockPayload) -> CallClockFuture<'a>;

/// Collaborator table consumed by [`super::read_clock`] and [`super::wait_clock_retry`] carrying only constructed holder-scoped [`WiredClockMember`] entries.
#[derive(Debug)]
pub struct CallClockDeps {
    /// Deterministically ordered table of wired [`ClockIdentifier`] member handles and declarations.
    pub members: ClockPortMemberTable,
}

/// Fold-admitted stage-selection parameters consumed by [`super::read_clock`] and [`super::wait_clock_retry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallClockParams {
    /// Selected production member [`ClockIdentifier`].
    pub identifier: ClockIdentifier,
    /// Stage plan parameters fixing `required_authority_scope` and `requested_form`.
    pub plan_params: ClockStagePlanParams,
}

/// Per-run stage invocation payload consumed by [`super::read_clock`] and [`super::wait_clock_retry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallClockPayload {
    /// Owned run- and stage-scoped correlation and issue-time execution key.
    pub idempotency_key: StageIdempotencyKey,
    /// Stage invocation envelope supplying either a fresh [`crate::declaration::ClockRequestProduct`] or `ResumeByKey`.
    pub envelope: ClockInvocationEnvelope,
}

/// Default seeded interior sample count per accepted clock form (`16`, non-zero by construction).
#[cfg(any(test, feature = "test-support"))]
pub const DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(15);

/// Default deterministic 64-bit contract-runner seed (`0x434C_4F43_4B5F_5631`).
#[cfg(any(test, feature = "test-support"))]
pub const DEFAULT_CLOCK_CONTRACT_SEED: u64 = 0x434C_4F43_4B5F_5631_u64;

/// Uniquely owned thread-safe violation returned by [`super::run_clock_producer_contract`] and [`super::run_clock_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum ClockContractViolation {
    /// Target `identifier` is absent from `call_deps.members`.
    UnwiredTargetIdentifier {
        /// Unwired target member identifier.
        identifier: ClockIdentifier,
    },
    /// [`crate::acceptance::accept_clock_forms`] rejected a form listed in `declaration.accepted_request_forms()`.
    AcceptanceRejectedDeclaredForm {
        /// Underlying composition refusal returned by `accept_clock_forms`.
        refusal: ClockCompositionRefusal,
    },
    /// Valid generated [`crate::declaration::ClockRequestProduct`] under an accepted [`ClockRequestForm`] returned `Err(error)` from [`super::read_clock`] or [`super::wait_clock_retry`].
    ProducerInvocationErrored {
        /// Accepted clock request form being verified.
        form: ClockRequestForm,
        /// Underlying family error returned by `read_clock`/`wait_clock_retry` or `IClockPort::read`/`IClockPort::wait_retry`.
        error: ClockError,
    },
    /// Emitted [`crate::declaration::ClockTimestampProduct`] failed [`crate::declaration::ClockTimestampProduct::decode_receipt`].
    EmittedReceiptDecodeFailed {
        /// Expected output timestamp form computed by `accept_clock_forms`.
        expected_form: ClockTimestampForm,
        /// Underlying receipt-decoder error returned by `ClockTimestampProduct::decode_receipt`.
        decode_error: ClockDeclarationError,
    },
    /// Unaccepted [`ClockRequestForm`], undeclared bound profile, or stage-plan versus input-product divergence failed to refuse fail-closed on `RequestInput`.
    UnacceptedDescriptorPermitted {
        /// Unaccepted or diverging request form that failed to refuse as `ReceiptFormRefusal`.
        attempted_form: ClockRequestForm,
    },
    /// Stage plan requesting [`ClockAuthorityScope`] exceeding `declaration.granted_authority_scope()` failed to refuse fail-closed.
    AuthorityWideningAllowed {
        /// Widened authority scope that failed to refuse fail-closed.
        requested_scope: ClockAuthorityScope,
    },
    /// [`ClockInvocationEnvelope::ResumeByKey`] failed to refuse fail-closed with `ValueRefusal` and `ReceiptFormRefusal` on `RequestInput`.
    ResumeEnvelopeNotRejected,
    /// Declared descriptor or payload boundary extreme failed acceptance at the exact bound or failed to refuse just outside the bound.
    BoundaryExtremeViolated {
        /// Accepted clock request form whose boundary check failed.
        checked_form: ClockRequestForm,
    },
    /// Corrupt [`crate::declaration::ClockRequestProduct`] under an accepted [`ClockRequestForm`] failed to return `ValueRefusal` with `member_source().is_some()`.
    MalformedPayloadMisclassified {
        /// Accepted outer clock request form under which the corrupt payload ran.
        accepted_form: ClockRequestForm,
        /// Actual error disposition observed (`None` when the corrupt payload succeeded with `Ok`).
        actual_outcome_disposition: Option<ClockDisposition>,
    },
    /// Per-sample child [`StageIdempotencyKey`] derivation returned `Err(key_error)`.
    IdempotencyPrimitives {
        /// Underlying child-key derivation error.
        key_error: IdempotencyPrimitiveError,
    },
    /// Checked `usize::checked_add` sample accounting overflowed `usize::MAX`.
    SampleCounterOverflow,
}

/// Collaborator container consumed by [`super::run_clock_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct ClockProducerContractDeps {
    /// Wired family-call dependencies under verification.
    pub call_deps: CallClockDeps,
}

/// Target member, sample budget, and deterministic seed consumed by [`super::run_clock_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockProducerContractParams {
    /// Target wired member [`ClockIdentifier`] to verify.
    pub identifier: ClockIdentifier,
    /// Non-zero count of seeded interior samples generated per accepted request form.
    pub sample_count_per_form: NonZeroUsize,
    /// Deterministic 64-bit seed driving multi-sample form generation.
    pub deterministic_seed: u64,
}

/// Per-run base idempotency context consumed by [`super::run_clock_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockProducerContractPayload {
    /// Enclosing [`StageIdempotencyKey`] from which per-sample child keys are derived.
    pub base_idempotency_key: StageIdempotencyKey,
}

/// Summary report returned by [`super::run_clock_producer_contract`] when every accepted form passes conformance.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockProducerContractReport {
    /// Verified member [`ClockIdentifier`].
    pub verified_member: ClockIdentifier,
    /// Count of accepted [`ClockRequestForm`] descriptors verified.
    pub verified_form_count: usize,
    /// Total count of generated [`crate::declaration::ClockRequestProduct`] samples verified across all forms.
    pub verified_sample_count: usize,
}

/// Direct two-arm return alias for [`super::run_clock_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type ClockProducerContractReturn = Result<ClockProducerContractReport, ClockContractViolation>;

/// Heap-allocated, pinned, sendable future resolving to [`ClockProducerContractReturn`] for `'a`.
#[cfg(any(test, feature = "test-support"))]
pub type ClockProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ClockProducerContractReturn> + Send + 'a>>;

/// Trusted four-slot function-pointer signature matching [`super::run_clock_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type RunClockProducerContractFn = for<'a> fn(
    &'a ClockProducerContractDeps,
    ClockProducerContractParams,
    ClockProducerContractPayload,
) -> ClockProducerContractFuture<'a>;

/// Collaborator container consumed by [`super::run_clock_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct ClockConsumerContractDeps {
    /// Wired family-call dependencies under verification.
    pub call_deps: CallClockDeps,
}

/// Target member, sample budget, and deterministic seed consumed by [`super::run_clock_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockConsumerContractParams {
    /// Target wired member [`ClockIdentifier`] to verify.
    pub identifier: ClockIdentifier,
    /// Non-zero count of seeded interior samples generated per accepted request form.
    pub sample_count_per_form: NonZeroUsize,
    /// Deterministic 64-bit seed driving valid and malformed request generation.
    pub deterministic_seed: u64,
}

/// Per-run base idempotency context consumed by [`super::run_clock_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockConsumerContractPayload {
    /// Enclosing [`StageIdempotencyKey`] from which per-sample child keys are derived.
    pub base_idempotency_key: StageIdempotencyKey,
}

/// Summary report returned by [`super::run_clock_consumer_contract`] when all acceptance, boundary, and malformed checks pass.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockConsumerContractReport {
    /// Verified member [`ClockIdentifier`].
    pub verified_member: ClockIdentifier,
    /// Total accepted valid sample count verified across `read_clock`/`wait_clock_retry` and direct `IClockPort::read`/`IClockPort::wait_retry`.
    pub accepted_sample_count: usize,
    /// Total unaccepted descriptor, authority-widening, divergence, and `ResumeByKey` refusals verified.
    pub refused_descriptor_count: usize,
    /// Total at-bound acceptance and just-outside-bound refusal cases verified.
    pub boundary_case_count: usize,
    /// Total malformed-payload `ValueRefusal` cases verified under accepted outer descriptors.
    pub malformed_refusal_count: usize,
}

/// Direct two-arm return alias for [`super::run_clock_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type ClockConsumerContractReturn = Result<ClockConsumerContractReport, ClockContractViolation>;

/// Heap-allocated, pinned, sendable future resolving to [`ClockConsumerContractReturn`] for `'a`.
#[cfg(any(test, feature = "test-support"))]
pub type ClockConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ClockConsumerContractReturn> + Send + 'a>>;

/// Trusted four-slot function-pointer signature matching [`super::run_clock_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type RunClockConsumerContractFn = for<'a> fn(
    &'a ClockConsumerContractDeps,
    ClockConsumerContractParams,
    ClockConsumerContractPayload,
) -> ClockConsumerContractFuture<'a>;
