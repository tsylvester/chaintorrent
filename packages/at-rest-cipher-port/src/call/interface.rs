//! Collaborator bindings, call parameters, family-call function signature, and `test-support` producer/consumer contract runner types for [`super`].

use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::future::Future;
#[cfg(any(test, feature = "test-support"))]
use std::pin::Pin;
use std::sync::Arc;

#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

#[cfg(any(test, feature = "test-support"))]
use crate::acceptance::AtRestCipherCompositionRefusal;
#[cfg(any(test, feature = "test-support"))]
use crate::declaration::{
    AtRestAssociatedDataContext, AtRestCipherDeclaration, AtRestCipherDeclarationError,
    AtRestCipherOperation, AtRestContextFormDescriptor, AtRestCustodySubject,
    AtRestPlaintextFormDescriptor,
};
use crate::declaration::{AtRestCipherIdentifier, AtRestCipherPlanParams, AtRestInputSlotForms};
#[cfg(any(test, feature = "test-support"))]
use crate::error::{AtRestCipherDisposition, AtRestCipherError};
use crate::port::{AtRestCipherCallFuture, AtRestCipherPayload, IAtRestCipherPort};

/// Dynamically dispatchable shared handle to a single bound `at-rest-cipher-port` member port (`CR-07`, `IW-05`).
pub type SharedAtRestCipherPort = Arc<dyn IAtRestCipherPort>;

/// Deterministic ordered member map keying [`SharedAtRestCipherPort`] bindings by closed [`AtRestCipherIdentifier`].
pub type AtRestCipherPortBindings = BTreeMap<AtRestCipherIdentifier, SharedAtRestCipherPort>;

/// Composition-root-constructed collaborators for [`super::call_at_rest_cipher`], holding bound member ports alone with zero production `Default` implementation (`CR-07`).
#[derive(Clone)]
pub struct AtRestCipherCallDeps {
    /// Ordered map of registered `IAtRestCipherPort` bindings keyed by closed [`AtRestCipherIdentifier`].
    pub members: AtRestCipherPortBindings,
}

/// Plan-fixed member selection, stage plan parameters, and expected input slot descriptors for [`super::call_at_rest_cipher`] (`CR-07`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherCallParams {
    /// Selected closed [`AtRestCipherIdentifier`] resolved against [`AtRestCipherCallDeps::members`].
    pub identifier: AtRestCipherIdentifier,
    /// Admitted stage plan parameters (`operation`, `purpose`, `suite`, `key_binding_mode`, `device_role`).
    pub plan_params: AtRestCipherPlanParams,
    /// Expected input slot form descriptors verified ahead of dispatch across both `Fresh` and `ResumeByKey` envelopes.
    pub expected_input_slots: AtRestInputSlotForms,
}

/// Four-slot standalone family-call function signature implemented by [`super::call_at_rest_cipher`].
pub type AtRestCipherCallFn = for<'a> fn(
    &'a AtRestCipherCallDeps,
    AtRestCipherCallParams,
    AtRestCipherPayload,
) -> AtRestCipherCallFuture<'a>;

/// Closed identifier naming every producer-side contract invariant verified by [`super::run_at_rest_cipher_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestProducerContractCheck {
    /// `Seal` emits an authenticated ciphertext product passing `decode_receipt` and single-use commit-receipt rules (`"sealed_ciphertext_conformance"`).
    SealedCiphertextConformance,
    /// `Open` reconstructs a conforming custody subject matching the sealed plaintext in constant time (`"opened_plaintext_round_trip"`).
    OpenedPlaintextRoundTrip,
    /// `Erase` emits a validated erasure receipt confirming `key_material_zeroized == true` (`"erasure_receipt_zeroization"`).
    ErasureReceiptZeroization,
}

/// Closed identifier naming every consumer-side contract invariant verified by [`super::run_at_rest_cipher_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtRestConsumerContractCheck {
    /// Admitted forms and cross-slot relational tuples succeed end-to-end (`"accepted_forms_and_relations"`).
    AcceptedFormsAndRelations,
    /// Unaccepted closed descriptor variants (`MemoryOnly`, `Reader`-forbidden `Root`, non-envelope pairwise, declaration-excluded, or incompatible erasure reason) are rejected (`"unaccepted_variant_rejection"`).
    UnacceptedVariantRejection,
    /// Declared bounds are admitted at exact extremes and refused at out-of-bounds neighbors (`"declared_boundary_enforcement"`).
    DeclaredBoundaryEnforcement,
    /// Malformed encodings, tampered context/tag, zero session key, zero start timestamp, and mismatched receipt slots return `ValueRefusal` with intact wrapper recovery (`"malformed_input_value_refusal_recovery"`).
    MalformedInputValueRefusalRecovery,
}

/// Persisted consumer regression fixture replayed in list order ahead of seeded `proptest` generation (`CR-07`, `IW-05`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestConsumerRegressionCase {
    /// Target [`AtRestContextFormDescriptor`] wrapped around `corrupted_context_bytes`.
    pub context_form: AtRestContextFormDescriptor,
    /// Corrupted or malformed `V1` associated-data context bytes replayed through `call_at_rest_cipher`.
    pub corrupted_context_bytes: Vec<u8>,
}

/// Collaborator bindings slot for [`super::run_at_rest_cipher_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub struct AtRestProducerContractDeps {
    /// Injected family-call bindings exercised by the producer contract runner.
    pub call_deps: AtRestCipherCallDeps,
}

/// Member selection, validated declaration, and per-form sample count for [`super::run_at_rest_cipher_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestProducerContractParams {
    /// Target [`AtRestCipherIdentifier`] dispatched through `call_at_rest_cipher`.
    pub identifier: AtRestCipherIdentifier,
    /// Validated [`AtRestCipherDeclaration`] governing accepted context forms, target kinds, and ceilings.
    pub declaration: AtRestCipherDeclaration,
    /// Positive number of seeded samples verified per accepted context form (`>= 1`).
    pub cases_per_form: u32,
}

/// Deterministic `32`-byte seed payload for [`super::run_at_rest_cipher_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestProducerContractPayload {
    /// Deterministic `32`-byte ChaCha seed driving seeded sample generation.
    pub seed: [u8; 32],
}

/// Success summary returned by [`super::run_at_rest_cipher_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestProducerContractSuccessReturn {
    /// Total verified producer-contract cases across `Seal`, `Open`, and `Erase`.
    pub cases_verified: usize,
}

/// Uniquely owned thread-safe, secret-free error surfaced by [`super::run_at_rest_cipher_producer_contract`] (`CR-07`, `IW-05`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum AtRestProducerContractError {
    /// Runner received `cases_per_form == 0`.
    ZeroCasesPerForm,
    /// Runner `identifier` disagreed with `declaration.member_identifier()`.
    IdentifierDisagreement {
        /// Member identifier passed in runner parameters.
        runner_identifier: AtRestCipherIdentifier,
        /// Member identifier carried by the supplied declaration.
        declaration_identifier: AtRestCipherIdentifier,
    },
    /// Underlying [`AtRestCipherDeclarationError`] raised during receipt decoding or staging.
    Declaration(AtRestCipherDeclarationError),
    /// Underlying [`AtRestCipherCompositionRefusal`] raised by [`crate::acceptance::accept_at_rest_cipher_forms`].
    Composition(AtRestCipherCompositionRefusal),
    /// Underlying [`AtRestCipherError`] returned by [`super::call_at_rest_cipher`] during `check`.
    FamilyCall {
        /// Producer contract check under which the family call failed.
        check: AtRestProducerContractCheck,
        /// Surfaced family-call error carrying disposition, refusal detail, and opaque member source.
        source: Box<AtRestCipherError>,
    },
    /// Family call returned an [`crate::port::AtRestCipherOutput`] variant disagreeing with `expected_operation`.
    UnexpectedOutputVariant {
        /// Producer contract check that observed the mismatched output arm.
        check: AtRestProducerContractCheck,
        /// Expected cohesive operation (`Seal`, `Open`, or `Erase`).
        expected_operation: AtRestCipherOperation,
    },
    /// `Seal` output omitted a required `DurableStoreCustody` commit receipt or attached one to a multi-use subject.
    SingleUseCommitReceiptMismatch {
        /// Whether `plaintext_form.is_single_use()` required a commit receipt.
        expected_single_use: bool,
        /// Observed optional [`SingleUseCommitMode`] on the emitted `Seal` output.
        actual_commit_mode: Option<SingleUseCommitMode>,
    },
    /// `Open` reconstructed a custody subject whose staged canonical plaintext disagreed with the sealed subject.
    RoundTripSubjectMismatch {
        /// Associated-data context form under which the round-trip failed.
        context_form: AtRestContextFormDescriptor,
        /// Plaintext form descriptor whose opened bytes diverged.
        plaintext_form: AtRestPlaintextFormDescriptor,
    },
    /// Checked `usize::checked_add(1)` case counter overflowed.
    CaseCounterOverflow,
}

/// Direct two-arm return alias for [`super::run_at_rest_cipher_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type AtRestProducerContractReturn =
    Result<AtRestProducerContractSuccessReturn, AtRestProducerContractError>;

/// Heap-allocated sendable future returned by [`super::run_at_rest_cipher_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type AtRestProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = AtRestProducerContractReturn> + Send + 'a>>;

/// Four-slot standalone function signature implemented by [`super::run_at_rest_cipher_producer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type AtRestProducerContractFn = for<'a> fn(
    &'a AtRestProducerContractDeps,
    AtRestProducerContractParams,
    AtRestProducerContractPayload,
) -> AtRestProducerContractFuture<'a>;

/// Collaborator bindings slot for [`super::run_at_rest_cipher_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub struct AtRestConsumerContractDeps {
    /// Injected family-call bindings exercised by the consumer contract runner.
    pub call_deps: AtRestCipherCallDeps,
}

/// Member selection, validated declaration, and per-form sample count for [`super::run_at_rest_cipher_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestConsumerContractParams {
    /// Target [`AtRestCipherIdentifier`] dispatched through `call_at_rest_cipher`.
    pub identifier: AtRestCipherIdentifier,
    /// Validated [`AtRestCipherDeclaration`] governing accepted context forms, target kinds, and ceilings.
    pub declaration: AtRestCipherDeclaration,
    /// Positive number of seeded samples verified per accepted context form (`>= 1`).
    pub cases_per_form: u32,
}

/// Seed and ordered persisted regression-replay payload for [`super::run_at_rest_cipher_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AtRestConsumerContractPayload {
    /// Deterministic `32`-byte ChaCha seed driving seeded consumer contract checks.
    pub seed: [u8; 32],
    /// Persisted failing context fixtures replayed in deterministic list order ahead of seeded generation.
    pub regressions: Vec<AtRestConsumerRegressionCase>,
}

/// Success summary returned by [`super::run_at_rest_cipher_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestConsumerContractSuccessReturn {
    /// Total verified consumer-contract regression fixtures and seeded checks.
    pub cases_verified: usize,
}

/// Uniquely owned thread-safe, secret-free error surfaced by [`super::run_at_rest_cipher_consumer_contract`] (`CR-07`, `IW-05`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, PartialEq, Eq)]
pub enum AtRestConsumerContractError {
    /// Runner received `cases_per_form == 0`.
    ZeroCasesPerForm,
    /// Runner `identifier` disagreed with `declaration.member_identifier()`.
    IdentifierDisagreement {
        /// Member identifier passed in runner parameters.
        runner_identifier: AtRestCipherIdentifier,
        /// Member identifier carried by the supplied declaration.
        declaration_identifier: AtRestCipherIdentifier,
    },
    /// Underlying [`AtRestCipherDeclarationError`] raised during fixture or receipt verification.
    Declaration(AtRestCipherDeclarationError),
    /// Underlying [`AtRestCipherCompositionRefusal`] raised by [`crate::acceptance::accept_at_rest_cipher_forms`].
    Composition(AtRestCipherCompositionRefusal),
    /// An admitted form, relational tuple, or exact declared bound unexpectedly failed.
    AcceptedCaseFailed {
        /// Consumer contract check under which the accepted case failed.
        check: AtRestConsumerContractCheck,
        /// Surfaced family-call error carrying disposition, refusal detail, and opaque member source.
        source: Box<AtRestCipherError>,
    },
    /// An unaccepted closed descriptor variant or malformed input was unexpectedly admitted.
    UnacceptedVariantAdmitted {
        /// Consumer contract check that observed admission of an unaccepted input.
        check: AtRestConsumerContractCheck,
        /// Operation on which the unaccepted input was admitted.
        operation: AtRestCipherOperation,
    },
    /// An out-of-bounds neighbor outside declared byte or index ceilings was unexpectedly admitted.
    BoundaryViolationAdmitted {
        /// Context form on which the out-of-bounds input was admitted.
        context_form: AtRestContextFormDescriptor,
        /// Attempted out-of-bounds byte count or numeric boundary value.
        attempted_bytes: usize,
    },
    /// A refusal returned a disposition other than [`AtRestCipherDisposition::ValueRefusal`].
    WrongRefusalDisposition {
        /// Consumer contract check expecting `ValueRefusal`.
        check: AtRestConsumerContractCheck,
        /// Actual failure disposition returned by `call_at_rest_cipher`.
        actual_disposition: AtRestCipherDisposition,
    },
    /// A pre-effect refusal dropped or altered unconsumed single-use or secret custody wrappers.
    MissingSingleUseRecovery {
        /// Consumer contract check requiring intact by-move wrapper recovery.
        check: AtRestConsumerContractCheck,
        /// Plaintext form descriptor of the unrecovered or mismatched custody subject.
        plaintext_form: AtRestPlaintextFormDescriptor,
    },
    /// Checked `usize::checked_add(1)` case counter overflowed.
    CaseCounterOverflow,
}

/// Direct two-arm return alias for [`super::run_at_rest_cipher_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type AtRestConsumerContractReturn =
    Result<AtRestConsumerContractSuccessReturn, AtRestConsumerContractError>;

/// Heap-allocated sendable future returned by [`super::run_at_rest_cipher_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type AtRestConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = AtRestConsumerContractReturn> + Send + 'a>>;

/// Four-slot standalone function signature implemented by [`super::run_at_rest_cipher_consumer_contract`].
#[cfg(any(test, feature = "test-support"))]
pub type AtRestConsumerContractFn = for<'a> fn(
    &'a AtRestConsumerContractDeps,
    AtRestConsumerContractParams,
    AtRestConsumerContractPayload,
) -> AtRestConsumerContractFuture<'a>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalProducerUnitReturn = Result<(), AtRestProducerContractError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalConsumerUnitReturn = Result<(), AtRestConsumerContractError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) struct AcceptedContractSample {
    pub(super) context_form: AtRestContextFormDescriptor,
    pub(super) context: AtRestAssociatedDataContext,
    pub(super) subject: AtRestCustodySubject,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) struct MalformedContextSample {
    pub(super) context_form: AtRestContextFormDescriptor,
    pub(super) raw_bytes: Vec<u8>,
    pub(super) case_idx: u32,
}
