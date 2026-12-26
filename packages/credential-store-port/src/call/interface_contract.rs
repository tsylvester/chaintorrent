//! Reusable `test-support` contract-runner bounds, closed-set check identifiers, four-slot input/output structs, uniquely owned errors, and `Send`-future signature aliases for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::acceptance::CredentialStoreCompositionRefusal;
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreOperationKind,
    WrappingKeySlotId, WrappingKeyWidthClass,
};
use crate::error::{CredentialStoreDisposition, CredentialStoreError};
use crate::port::CredentialStorePortValidationError;

use super::interface::CredentialStoreCallDeps;

/// `256`-bit `ChaCha` deterministic `proptest` RNG seed width for reusable contract runners.
pub const CONTRACT_RUNNER_SEED_BYTE_LENGTH: usize = 32;

/// Minimum sample count per form admitted by contract runners, refusing vacuous zero-sample runs.
pub const MIN_CONTRACT_SAMPLE_COUNT: u32 = 1;

/// Maximum sample count per form admitted by contract runners, bounding generated keystore invocations.
pub const MAX_CONTRACT_SAMPLE_COUNT: u32 = 64;

/// Pre-seeded active slot identifiers supplied solely when testing narrow read-only `LoadWrappingKey` declarations omitting `StoreWrappingKey` or `FinalizeWrappingKey`.
pub type PreSeededActiveSlotsMap = BTreeMap<WrappingKeyWidthClass, WrappingKeySlotId>;

/// Closed-set check identifier for [`super::run_credential_store_producer_contract`].
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, BRANCH-CONTRACT-CHECK-CLOSED-SET-ORDER-SPELLING-AND-TAG
/// // Contract: CredentialStoreProducerContractCheck::ALL orders all six checks by ascending Ord and nonzero tags 1..=6 with canonical snake-case names.
/// // Arrange: all variants in CredentialStoreProducerContractCheck::ALL.
/// // Act: inspect name() and tag() across ALL.
/// // Assert: tags equal 1..=6 in strictly ascending Ord order with distinct canonical names.
/// use credential_store_port::call::CredentialStoreProducerContractCheck;
///
/// // Arrange
/// let all = CredentialStoreProducerContractCheck::ALL;
///
/// // Act
/// let pairs = all.map(|check| (check.name(), check.tag()));
///
/// // Assert
/// assert_eq!(
///     pairs,
///     [
///         ("acceptance_admission", 1_u8),
///         ("call_execution", 2_u8),
///         ("output_slot_form_conformance", 3_u8),
///         ("receipt_principal_round_trip", 4_u8),
///         ("receipt_stage_attribution", 5_u8),
///         ("loaded_wrapping_key_custody_and_round_trip", 6_u8),
///     ]
/// );
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreProducerContractCheck {
    /// Pre-run fold and receipt acceptance via `accept_credential_store` (`"acceptance_admission"`, tag `1_u8`).
    AcceptanceAdmission,
    /// Family call dispatch via `call_credential_store` (`"call_execution"`, tag `2_u8`).
    CallExecution,
    /// Output slot-form verification via `CredentialStoreOutput::verify_output_slot_forms` (`"output_slot_form_conformance"`, tag `3_u8`).
    OutputSlotFormConformance,
    /// Emitted receipt holder-principal decoding via `PrincipalId::decode_receipt` (`"receipt_principal_round_trip"`, tag `4_u8`).
    ReceiptPrincipalRoundTrip,
    /// Emitted slot receipt stage attribution against the invoked stage plan (`"receipt_stage_attribution"`, tag `5_u8`).
    ReceiptStageAttribution,
    /// Loaded wrapping-key `CustodyProtected` exposure and stored byte round-trip (`"loaded_wrapping_key_custody_and_round_trip"`, tag `6_u8`).
    LoadedWrappingKeyCustodyAndRoundTrip,
}

/// Closed-set check identifier for [`super::run_credential_store_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreConsumerContractCheck {
    /// Accepted boundary-extreme and seeded interior `Fresh` and idempotent `ResumeByKey` execution (`"accepted_input_and_resume_execution"`, tag `1_u8`).
    AcceptedInputAndResumeExecution,
    /// Refusal of unaccepted or mismatched `PrincipalIdFormDescriptor` inputs (`"unaccepted_principal_form_refused"`, tag `2_u8`).
    UnacceptedPrincipalFormRefused,
    /// Refusal of unaccepted or mismatched `WrappingKeyWidthClass` inputs (`"unaccepted_wrapping_key_width_refused"`, tag `3_u8`).
    UnacceptedWrappingKeyWidthRefused,
    /// Refusal of non-wrapping `SingleUseFormDescriptor` inputs (`"non_wrapping_single_use_material_refused"`, tag `4_u8`).
    NonWrappingSingleUseMaterialRefused,
    /// Refusal of out-of-bounds `31`/`33`/`63`/`65`-byte descriptors, incompatible execution scopes, and `ResumeByKey` on `LoadWrappingKey` (`"out_of_bounds_descriptor_and_scope_refused"`, tag `5_u8`).
    OutOfBoundsDescriptorAndScopeRefused,
    /// Refusal of `arb_malformed_principal_id` corrupt encodings and unauthorized or cross-slot mismatched `PrincipalId` values (`"malformed_and_mismatched_principal_refused"`, tag `6_u8`).
    MalformedAndMismatchedPrincipalRefused,
    /// Refusal of unselected `CredentialStoreIdentifier` dispatch with pre-effect recovery (`"unselected_identifier_refused"`, tag `7_u8`).
    UnselectedIdentifierRefused,
}

/// Static declaration and sample-count parameters for [`super::run_credential_store_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreProducerContractParams {
    /// Member declaration governing operations, widths, and authorized principals under test.
    pub declaration: CredentialStoreDeclaration,
    /// Number of deterministic samples per combination in `MIN_CONTRACT_SAMPLE_COUNT..=MAX_CONTRACT_SAMPLE_COUNT`.
    pub sample_count_per_form: u32,
}

/// Per-run deterministic seed and optional read-only active-slot fixtures for [`super::run_credential_store_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreProducerContractPayload {
    /// `256`-bit `ChaCha` deterministic `proptest` RNG seed.
    pub deterministic_seed: [u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH],
    /// Pre-seeded active slot identifiers required only for narrow read-only `LoadWrappingKey` declarations.
    pub pre_seeded_active_slots: PreSeededActiveSlotsMap,
}

/// Success summary returned by [`super::run_credential_store_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreProducerContractSuccessReturn {
    /// Total number of producer contract invocations verified cleanly.
    pub cases_verified: u32,
}

/// Uniquely owned secret-free error returned by [`super::run_credential_store_producer_contract`] (`IW-04`, `CR-07`).
#[derive(Debug, PartialEq, Eq)]
pub enum CredentialStoreProducerContractError {
    /// Requested `sample_count_per_form` fell outside `MIN_CONTRACT_SAMPLE_COUNT..=MAX_CONTRACT_SAMPLE_COUNT`.
    SampleCountOutOfBounds {
        /// Out-of-bounds sample count supplied by caller.
        sample_count_per_form: u32,
        /// Inclusive minimum allowed sample count (`1`).
        min_samples: u32,
        /// Inclusive maximum allowed sample count (`64`).
        max_samples: u32,
    },
    /// Narrow read-only `LoadWrappingKey` declaration lacked a pre-seeded active slot for an accepted wrapping-key width.
    MissingPreSeededActiveSlotForReadOnlyLoad {
        /// Member identifier whose declaration required a pre-seeded active slot.
        identifier: CredentialStoreIdentifier,
        /// Accepted wrapping-key width lacking a pre-seeded slot entry.
        wrapping_key_width: WrappingKeyWidthClass,
    },
    /// `accept_credential_store` refused a generated producer lifecycle stage.
    Acceptance {
        /// Producer check that failed.
        check: CredentialStoreProducerContractCheck,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying composition refusal surfaced unchanged.
        source: CredentialStoreCompositionRefusal,
    },
    /// `call_credential_store` failed during a generated producer lifecycle stage.
    Call {
        /// Producer check that failed.
        check: CredentialStoreProducerContractCheck,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying family call error surfaced unchanged.
        source: CredentialStoreError,
    },
    /// `CredentialStoreOutput::verify_output_slot_forms` rejected the emitted output.
    PortValidation {
        /// Producer check that failed.
        check: CredentialStoreProducerContractCheck,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying port validation error surfaced unchanged.
        source: CredentialStorePortValidationError,
    },
    /// `PrincipalId::decode_receipt` failed on the emitted slot receipt's holder principal.
    PrincipalReceiptDecode {
        /// Producer check that failed.
        check: CredentialStoreProducerContractCheck,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying deployment identity decode error surfaced unchanged.
        source: DeploymentIdentityError,
    },
    /// `SecretWrapper::expose_for_custody` failed on a loaded wrapping key.
    SecretCustody {
        /// Producer check that failed.
        check: CredentialStoreProducerContractCheck,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying secret custody error surfaced unchanged.
        source: SecretWrapperError,
    },
    /// Local producer contract assertion failed without an inner callee error.
    ContractViolation {
        /// Producer check that failed.
        check: CredentialStoreProducerContractCheck,
        /// Member identifier under verification.
        identifier: CredentialStoreIdentifier,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Wrapping-key width class under verification.
        wrapping_key_width: WrappingKeyWidthClass,
    },
}

/// Direct two-arm return alias for [`super::run_credential_store_producer_contract`].
pub type CredentialStoreProducerContractReturn =
    Result<CredentialStoreProducerContractSuccessReturn, CredentialStoreProducerContractError>;

/// Heap-allocated sendable future returned by [`super::run_credential_store_producer_contract`].
pub type CredentialStoreProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = CredentialStoreProducerContractReturn> + Send + 'a>>;

/// Standalone four-slot function pointer signature implemented by [`super::run_credential_store_producer_contract`].
pub type CredentialStoreProducerContractFn =
    for<'a> fn(
        &'a CredentialStoreCallDeps,
        CredentialStoreProducerContractParams,
        CredentialStoreProducerContractPayload,
    ) -> CredentialStoreProducerContractFuture<'a>;

/// Static declaration and sample-count parameters for [`super::run_credential_store_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreConsumerContractParams {
    /// Member declaration governing accepted forms, operations, and authorized principals under test.
    pub declaration: CredentialStoreDeclaration,
    /// Number of deterministic samples per combination in `MIN_CONTRACT_SAMPLE_COUNT..=MAX_CONTRACT_SAMPLE_COUNT`.
    pub sample_count_per_form: u32,
}

/// Per-run deterministic seed and optional read-only active-slot fixtures for [`super::run_credential_store_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreConsumerContractPayload {
    /// `256`-bit `ChaCha` deterministic `proptest` RNG seed.
    pub deterministic_seed: [u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH],
    /// Pre-seeded active slot identifiers required only for narrow read-only `LoadWrappingKey` declarations.
    pub pre_seeded_active_slots: PreSeededActiveSlotsMap,
}

/// Success summary returned by [`super::run_credential_store_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreConsumerContractSuccessReturn {
    /// Total number of consumer acceptance and refusal probes verified cleanly.
    pub cases_verified: u32,
}

/// Uniquely owned secret-free error returned by [`super::run_credential_store_consumer_contract`] (`IW-04`, `CR-07`).
#[derive(Debug, PartialEq, Eq)]
pub enum CredentialStoreConsumerContractError {
    /// Requested `sample_count_per_form` fell outside `MIN_CONTRACT_SAMPLE_COUNT..=MAX_CONTRACT_SAMPLE_COUNT`.
    SampleCountOutOfBounds {
        /// Out-of-bounds sample count supplied by caller.
        sample_count_per_form: u32,
        /// Inclusive minimum allowed sample count (`1`).
        min_samples: u32,
        /// Inclusive maximum allowed sample count (`64`).
        max_samples: u32,
    },
    /// Narrow read-only `LoadWrappingKey` declaration lacked a pre-seeded active slot for an accepted wrapping-key width.
    MissingPreSeededActiveSlotForReadOnlyLoad {
        /// Member identifier whose declaration required a pre-seeded active slot.
        identifier: CredentialStoreIdentifier,
        /// Accepted wrapping-key width lacking a pre-seeded slot entry.
        wrapping_key_width: WrappingKeyWidthClass,
    },
    /// `accept_credential_store` failed on an accepted consumer case.
    Acceptance {
        /// Consumer check that failed.
        check: CredentialStoreConsumerContractCheck,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying composition refusal surfaced unchanged.
        source: CredentialStoreCompositionRefusal,
    },
    /// `call_credential_store` failed on an accepted consumer case.
    Call {
        /// Consumer check that failed.
        check: CredentialStoreConsumerContractCheck,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying family call error surfaced unchanged.
        source: CredentialStoreError,
    },
    /// `CredentialStoreOutput::verify_output_slot_forms` rejected an accepted consumer output.
    PortValidation {
        /// Consumer check that failed.
        check: CredentialStoreConsumerContractCheck,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Underlying port validation error surfaced unchanged.
        source: CredentialStorePortValidationError,
    },
    /// `accept_credential_store` unexpectedly admitted an invalid consumer probe.
    UnexpectedAcceptanceAdmission {
        /// Consumer check that failed.
        check: CredentialStoreConsumerContractCheck,
        /// Member identifier under verification.
        identifier: CredentialStoreIdentifier,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
    },
    /// `call_credential_store` unexpectedly succeeded on a refusal probe.
    UnexpectedCallSuccess {
        /// Consumer check that failed.
        check: CredentialStoreConsumerContractCheck,
        /// Member identifier under verification.
        identifier: CredentialStoreIdentifier,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Refusal probe returned a [`CredentialStoreDisposition`] other than the expected pre-effect disposition.
    UnexpectedErrorDisposition {
        /// Consumer check that failed.
        check: CredentialStoreConsumerContractCheck,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
        /// Expected failure disposition (`ValueRefusal` or `PreEffectFailure`).
        expected_disposition: CredentialStoreDisposition,
        /// Actual failure disposition returned by `call_credential_store`.
        actual_disposition: CredentialStoreDisposition,
    },
    /// Refusal probe failed to return unconsumed `SingleUseWrapper` custody intact via `into_unconsumed_inputs`.
    UnconsumedSingleUseInputNotRecovered {
        /// Consumer check that failed.
        check: CredentialStoreConsumerContractCheck,
        /// Member identifier under verification.
        identifier: CredentialStoreIdentifier,
        /// Operation kind under verification.
        operation_kind: CredentialStoreOperationKind,
    },
}

/// Direct two-arm return alias for [`super::run_credential_store_consumer_contract`].
pub type CredentialStoreConsumerContractReturn =
    Result<CredentialStoreConsumerContractSuccessReturn, CredentialStoreConsumerContractError>;

/// Heap-allocated sendable future returned by [`super::run_credential_store_consumer_contract`].
pub type CredentialStoreConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = CredentialStoreConsumerContractReturn> + Send + 'a>>;

/// Standalone four-slot function pointer signature implemented by [`super::run_credential_store_consumer_contract`].
pub type CredentialStoreConsumerContractFn =
    for<'a> fn(
        &'a CredentialStoreCallDeps,
        CredentialStoreConsumerContractParams,
        CredentialStoreConsumerContractPayload,
    ) -> CredentialStoreConsumerContractFuture<'a>;
