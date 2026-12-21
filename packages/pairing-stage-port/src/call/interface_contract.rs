//! `test-support` bounded contract-runner constants, closed check and slot identifiers, validation error, and producer/consumer contract runner interfaces for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::acceptance::PairingStageCompositionRefusal;
use crate::declaration::{
    PairingStageDeclaration, PairingStageDeclarationError, PairingStageIdentifier,
    PairingStagePlanParams, SyncedEnvelopeSecretSlotKey, VerifiedAdmissionSettlementTier,
};
use crate::error::{PairingRecoverableInputsKind, PairingStageDisposition, PairingStageError};
use crate::port::PairingOutputKind;

use super::interface::PairingStageCallDeps;

/// Fixed `ChaCha` deterministic RNG seed width (`32` bytes) for `proptest::test_runner::TestRng`.
pub const PAIRING_CONTRACT_SEED_BYTES: usize = 32;

/// Inclusive lower bound on seeded generated instances per admitted plan combination (`1`).
pub const MIN_PAIRING_CONTRACT_CASES: u32 = 1_u32;

/// Default seeded generated instances per admitted plan combination (`4`).
pub const DEFAULT_PAIRING_CONTRACT_CASES: u32 = 4_u32;

/// Inclusive upper bound on seeded generated instances per admitted plan combination (`64`).
pub const MAX_PAIRING_CONTRACT_CASES: u32 = 64_u32;

/// Inclusive upper bound on persisted regression replay fixtures per contract runner invocation (`64`).
pub const MAX_PAIRING_REGRESSION_CASES: usize = 64;

/// Inclusive upper bound on deterministic `ValueTree` `simplify` / `complicate` steps per regression (`128`).
pub const MAX_PAIRING_SHRINK_STEPS: usize = 128;

/// Closed domain classifier typing unknown-spelling refusals in [`PairingContractValidationError::UnknownIdentifierName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingContractDomain {
    /// Domain classifier itself (`"domain"`).
    Domain,
    /// Producer contract check identifier set (`"producer_check"`).
    ProducerCheck,
    /// Consumer contract check identifier set (`"consumer_check"`).
    ConsumerCheck,
    /// Malformed product slot identifier set (`"malformed_slot"`).
    MalformedSlot,
}

/// Two-arm boundary-spelling admission return alias for [`PairingContractDomain::try_from_name`].
pub type PairingContractDomainAdmissionReturn =
    Result<PairingContractDomain, PairingContractValidationError>;

/// Closed check classifier identifying each producer-contract verification obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingProducerContractCheck {
    /// Fold-time acceptance and computed output-form agreement (`"fold_computed_output_forms"`).
    FoldComputedOutputForms,
    /// Reader bootstrap output conformance and single-use `dk_pair` custody (`"prepared_bootstrap_conformance"`).
    PreparedBootstrapConformance,
    /// Root challenge output conformance and single-use session key (`"issued_challenge_conformance"`).
    IssuedChallengeConformance,
    /// Wrapped pairwise secret-sync envelope output conformance (`"wrapped_secrets_envelope_conformance"`).
    WrappedSecretsEnvelopeConformance,
    /// Synced reader `CustodyProtected` recipient-secrets confinement and round-trip (`"synced_reader_secrets_round_trip"`).
    SyncedReaderSecretsRoundTrip,
}

/// Two-arm boundary-spelling admission return alias for [`PairingProducerContractCheck::try_from_name`].
pub type PairingProducerContractCheckAdmissionReturn =
    Result<PairingProducerContractCheck, PairingContractValidationError>;

/// Closed check classifier identifying each consumer-contract verification obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingConsumerContractCheck {
    /// Multi-sample accepted related-session form verification (`"accepted_related_session_forms"`).
    AcceptedRelatedSessionForms,
    /// Fail-closed `ValueRefusal` on unaccepted closed form descriptors (`"unaccepted_descriptor_refusal"`).
    UnacceptedDescriptorRefusal,
    /// Acceptance at exact declared bounds (`"at_declared_bounds_acceptance"`).
    AtDeclaredBoundsAcceptance,
    /// Fail-closed `ValueRefusal` outside declared bounds (`"outside_declared_bounds_refusal"`).
    OutsideDeclaredBoundsRefusal,
    /// Fail-closed `ValueRefusal` on malformed canonical encodings under accepted descriptors (`"malformed_encoding_value_refusal"`).
    MalformedEncodingValueRefusal,
}

/// Two-arm boundary-spelling admission return alias for [`PairingConsumerContractCheck::try_from_name`].
pub type PairingConsumerContractCheckAdmissionReturn =
    Result<PairingConsumerContractCheck, PairingContractValidationError>;

/// Closed slot classifier enumerating every boundary product corrupted under [`PairingConsumerContractCheck::MalformedEncodingValueRefusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingMalformedProductSlot {
    /// Principal identity slot (`"principal"`).
    Principal,
    /// Post-quantum `ML-DSA-87` identity anchor slot (`"identity_pq_anchor"`).
    IdentityPqAnchor,
    /// Reader device handshake key commitment slot (`"reader_commitment"`).
    ReaderCommitment,
    /// Root device handshake key commitment slot (`"root_commitment"`).
    RootCommitment,
    /// Reader ephemeral `ML-KEM` public-key slot (`"ephemeral_public_key"`).
    EphemeralPublicKey,
    /// Pairwise `ML-DSA-87` device-binding PoP statement slot (`"device_binding_pop"`).
    DeviceBindingPop,
    /// Single-use hedged `ML-KEM` wrap-coins slot (`"hedged_wrap_coins"`).
    HedgedWrapCoins,
    /// Pairwise secret-sync envelope slot (`"pairwise_envelope"`).
    PairwiseEnvelope,
    /// Synced recipient-secrets bundle entry slot (`"recipient_bundle_entry"`).
    RecipientBundleEntry,
}

/// Two-arm boundary-spelling admission return alias for [`PairingMalformedProductSlot::try_from_name`].
pub type PairingMalformedProductSlotAdmissionReturn =
    Result<PairingMalformedProductSlot, PairingContractValidationError>;

/// Secret-free, uniquely owned validation error for contract-runner identifiers and configuration bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingContractValidationError {
    /// Boundary spelling matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed contract identifier domain whose lookup failed.
        domain: PairingContractDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// `cases_per_combination` was `0`, violating [`MIN_PAIRING_CONTRACT_CASES`].
    ZeroCasesPerCombination,
    /// `cases_per_combination` exceeded [`MAX_PAIRING_CONTRACT_CASES`].
    CasesPerCombinationExceedsMaximum {
        /// Caller-supplied case count per combination.
        actual_cases: u32,
        /// Inclusive upper bound [`MAX_PAIRING_CONTRACT_CASES`].
        max_cases: u32,
    },
    /// `persisted_regressions.len()` exceeded [`MAX_PAIRING_REGRESSION_CASES`].
    RegressionCaseCountExceedsMaximum {
        /// Caller-supplied persisted regression count.
        actual_count: usize,
        /// Inclusive upper bound [`MAX_PAIRING_REGRESSION_CASES`].
        max_count: usize,
    },
    /// A persisted regression carried `shrink_trace.len()` exceeding [`MAX_PAIRING_SHRINK_STEPS`].
    ShrinkTraceExceedsMaximum {
        /// Caller-supplied shrink-trace step count.
        actual_steps: usize,
        /// Inclusive upper bound [`MAX_PAIRING_SHRINK_STEPS`].
        max_steps: usize,
    },
}

/// Configuration parameters for [`super::run_pairing_stage_producer_contract`], with zero production `Default`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageProducerContractParams {
    /// Closed family member identifier under verification.
    pub identifier: PairingStageIdentifier,
    /// Static member declaration governing admitted plan combinations.
    pub declaration: PairingStageDeclaration,
    /// Active release compatibility set filtering admitted combinations.
    pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    /// Bounded (`1..=64`) seeded `proptest` sample count per admitted combination.
    pub cases_per_combination: u32,
    /// Deterministic `32`-byte `ChaCha` seed driving multi-sample generation.
    pub seed_bytes: [u8; PAIRING_CONTRACT_SEED_BYTES],
}

/// Deterministic persisted or minimized failing producer-contract sample reconstructed synchronously via `(case_seed, shrink_trace)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingProducerRegressionCase {
    /// Failing producer contract check obligation.
    pub check: PairingProducerContractCheck,
    /// Validated plan parameters governing the failing sample.
    pub plan_params: PairingStagePlanParams,
    /// Confirmed admission settlement tier exercised on the sample.
    pub observed_admission_tier: VerifiedAdmissionSettlementTier,
    /// Explicit nonzero pairing session counter exercised on the sample (`X33`).
    pub explicit_session_nonce: u64,
    /// Deterministic `32`-byte `ChaCha` seed recreating the initial `ValueTree`.
    pub case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    /// Bounded (`0..=128`) ordered `ValueTree::simplify` (`true`) / `complicate` (`false`) decisions.
    pub shrink_trace: Vec<bool>,
}

/// Execution payload for [`super::run_pairing_stage_producer_contract`], replaying `persisted_regressions` in sequence ahead of new seeded instances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingStageProducerContractPayload {
    /// Ordered persisted regression fixtures (`0..=64`) replayed ahead of seeded generation.
    pub persisted_regressions: Vec<PairingProducerRegressionCase>,
}

/// Verified success summary returned by [`super::run_pairing_stage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageProducerContractSuccessReturn {
    /// Count of persisted regressions successfully replayed.
    pub replayed_regressions: u32,
    /// Count of admitted plan combinations verified.
    pub verified_combinations: u32,
    /// Total count of emitted output samples verified across regressions and seeded combinations.
    pub verified_output_samples: u32,
}

/// Secret-free, uniquely owned error returned by [`super::run_pairing_stage_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum PairingStageProducerContractError {
    /// Caller supplied out-of-bounds contract configuration or shrink-trace parameters.
    InvalidContractConfig(PairingContractValidationError),
    /// `(declaration, release_compatibility_form)` admitted zero mutually compatible plan combinations.
    NoAdmittedPlanCombinations {
        /// Active release compatibility set that left zero admitted combinations.
        release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    },
    /// Deterministic `proptest` sample generation failed synchronously.
    GeneratorFailure {
        /// Secret-free diagnostic detail describing the generator failure.
        detail: String,
    },
    /// `admit_pairing_stage_composition` rejected an admitted plan combination.
    AcceptanceRejectedAdmittedPlan {
        /// Failing producer check (`FoldComputedOutputForms`).
        check: PairingProducerContractCheck,
        /// Minimized deterministic regression case reproducing the refusal.
        minimized_regression: Box<PairingProducerRegressionCase>,
        /// Upstream [`PairingStageCompositionRefusal`] surfaced via `Error::source`.
        refusal: Box<PairingStageCompositionRefusal>,
    },
    /// `invoke_pairing_stage` returned `Err(error)` on a valid related session input.
    CallFailedOnAcceptedInput {
        /// Failing producer check.
        check: PairingProducerContractCheck,
        /// Minimized deterministic regression case reproducing the failure.
        minimized_regression: Box<PairingProducerRegressionCase>,
        /// Upstream [`PairingStageError`] surfaced unchanged via `Error::source`.
        error: PairingStageError,
    },
    /// `invoke_pairing_stage` returned an output arm disagreeing with `plan_params.session_form()`.
    UnexpectedOutputSessionKind {
        /// Failing producer check.
        check: PairingProducerContractCheck,
        /// Minimized deterministic regression case reproducing the mismatch.
        minimized_regression: Box<PairingProducerRegressionCase>,
        /// Expected [`PairingOutputKind`] projected from `plan_params.session_form()`.
        expected_kind: PairingOutputKind,
        /// Actual [`PairingOutputKind`] emitted by the member.
        actual_kind: PairingOutputKind,
    },
    /// An emitted boundary product failed its owning receipt-decoder conformance check.
    OutputProductConformanceFailed {
        /// Failing producer check.
        check: PairingProducerContractCheck,
        /// Minimized deterministic regression case reproducing the conformance failure.
        minimized_regression: Box<PairingProducerRegressionCase>,
        /// Secret-free diagnostic detail naming the failed product conformance check.
        detail: String,
    },
    /// Single-use `dk_pair` decapsulation key failed `SingleUseCommitMode::OutputEmission` consumption (`IW-05`).
    SingleUseDecapsulationKeyViolation {
        /// Failing producer check (`PreparedBootstrapConformance`).
        check: PairingProducerContractCheck,
        /// Minimized deterministic regression case reproducing the custody violation.
        minimized_regression: Box<PairingProducerRegressionCase>,
        /// Upstream [`PairingStageDeclarationError`] surfaced via `Error::source`.
        reason: PairingStageDeclarationError,
    },
    /// `WrappedSecrets` or `SyncedSecrets` violated `CustodyProtected` slot-set confinement or round-trip equality (`IW-05`).
    SyncedBundleConfinementOrRoundTripMismatch {
        /// Failing producer check (`WrappedSecretsEnvelopeConformance` or `SyncedReaderSecretsRoundTrip`).
        check: PairingProducerContractCheck,
        /// Minimized deterministic regression case reproducing the bundle mismatch.
        minimized_regression: Box<PairingProducerRegressionCase>,
        /// Expected deterministic set of synced [`SyncedEnvelopeSecretSlotKey`] entries.
        expected_slots: BTreeSet<SyncedEnvelopeSecretSlotKey>,
        /// Actual observed set of synced [`SyncedEnvelopeSecretSlotKey`] entries.
        actual_slots: BTreeSet<SyncedEnvelopeSecretSlotKey>,
    },
}

/// Two-arm return alias for [`super::run_pairing_stage_producer_contract`].
pub type PairingStageProducerContractReturn =
    Result<PairingStageProducerContractSuccessReturn, PairingStageProducerContractError>;

/// Boxed `Send` future returned by [`super::run_pairing_stage_producer_contract`].
pub type PairingStageProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PairingStageProducerContractReturn> + Send + 'a>>;

/// Four-slot function-pointer signature for [`super::run_pairing_stage_producer_contract`].
pub type PairingStageProducerContractFn = for<'a> fn(
    &'a PairingStageCallDeps,
    PairingStageProducerContractParams,
    PairingStageProducerContractPayload,
) -> PairingStageProducerContractFuture<'a>;

/// Configuration parameters for [`super::run_pairing_stage_consumer_contract`], with zero production `Default`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageConsumerContractParams {
    /// Closed family member identifier under verification.
    pub identifier: PairingStageIdentifier,
    /// Static member declaration governing admitted and excluded plan combinations.
    pub declaration: PairingStageDeclaration,
    /// Active release compatibility set filtering admitted combinations.
    pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    /// Bounded (`1..=64`) seeded `proptest` sample count per admitted combination / negative family.
    pub cases_per_combination: u32,
    /// Deterministic `32`-byte `ChaCha` seed driving multi-sample generation.
    pub seed_bytes: [u8; PAIRING_CONTRACT_SEED_BYTES],
}

/// Deterministic persisted or minimized failing consumer-contract sample reconstructed synchronously via `(case_seed, shrink_trace)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingConsumerRegressionCase {
    /// Failing consumer contract check obligation.
    pub check: PairingConsumerContractCheck,
    /// Validated plan parameters governing the failing sample.
    pub plan_params: PairingStagePlanParams,
    /// Optional corrupted product slot when `check` is `MalformedEncodingValueRefusal`.
    pub malformed_slot: Option<PairingMalformedProductSlot>,
    /// Observed admission settlement tier supplied in call execution metadata.
    pub observed_settlement_tier: SettlementTierIdentifier,
    /// Replay-keying mode supplied in call execution metadata.
    pub replay_keying_mode: ReplayKeyingModeIdentifier,
    /// Session KDF supplied in call execution metadata.
    pub requested_session_kdf: SuiteKdfIdentifier,
    /// Explicit pairing session nonce placed on the transcript context.
    pub explicit_session_nonce: u64,
    /// Inclusive minimum unspent session nonce placed on call execution metadata.
    pub minimum_unspent_session_nonce: u64,
    /// Deterministic `32`-byte `ChaCha` seed recreating the initial `ValueTree`.
    pub case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    /// Bounded (`0..=128`) ordered `ValueTree::simplify` (`true`) / `complicate` (`false`) decisions.
    pub shrink_trace: Vec<bool>,
}

/// Execution payload for [`super::run_pairing_stage_consumer_contract`], replaying `persisted_regressions` in sequence ahead of new seeded instances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingStageConsumerContractPayload {
    /// Ordered persisted regression fixtures (`0..=64`) replayed ahead of seeded generation.
    pub persisted_regressions: Vec<PairingConsumerRegressionCase>,
}

/// Verified success summary returned by [`super::run_pairing_stage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageConsumerContractSuccessReturn {
    /// Count of persisted regressions successfully replayed.
    pub replayed_regressions: u32,
    /// Count of accepted related-session cases verified.
    pub verified_accepted_cases: u32,
    /// Count of unaccepted closed descriptor refusals verified.
    pub verified_unaccepted_descriptor_refusals: u32,
    /// Count of at-declared-bound acceptance and outside-bound refusal cases verified.
    pub verified_boundary_cases: u32,
    /// Count of malformed-encoding `ValueRefusal` cases verified across all `9` product slots.
    pub verified_malformed_value_refusals: u32,
}

/// Secret-free, uniquely owned error returned by [`super::run_pairing_stage_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum PairingStageConsumerContractError {
    /// Caller supplied out-of-bounds contract configuration or shrink-trace parameters.
    InvalidContractConfig(PairingContractValidationError),
    /// `(declaration, release_compatibility_form)` admitted zero mutually compatible plan combinations.
    NoAdmittedPlanCombinations {
        /// Active release compatibility set that left zero admitted combinations.
        release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    },
    /// Deterministic `proptest` sample generation failed synchronously.
    GeneratorFailure {
        /// Secret-free diagnostic detail describing the generator failure.
        detail: String,
    },
    /// An accepted related-session or at-declared-bound input was erroneously rejected by the member.
    AcceptedInputRejected {
        /// Failing consumer check (`AcceptedRelatedSessionForms` or `AtDeclaredBoundsAcceptance`).
        check: PairingConsumerContractCheck,
        /// Minimized deterministic regression case reproducing the false rejection.
        minimized_regression: Box<PairingConsumerRegressionCase>,
        /// Upstream [`PairingStageError`] surfaced unchanged via `Error::source`.
        error: PairingStageError,
    },
    /// An unaccepted, outside-declared-bound, or malformed-encoding negative input was erroneously accepted.
    RejectedInputUnexpectedlyAccepted {
        /// Failing consumer check (`UnacceptedDescriptorRefusal`, `OutsideDeclaredBoundsRefusal`, or `MalformedEncodingValueRefusal`).
        check: PairingConsumerContractCheck,
        /// Minimized deterministic regression case reproducing the false acceptance.
        minimized_regression: Box<PairingConsumerRegressionCase>,
        /// Unexpected [`PairingOutputKind`] returned by the member.
        actual_output_kind: PairingOutputKind,
    },
    /// A negative case failed with a disposition other than [`PairingStageDisposition::ValueRefusal`].
    UnexpectedRefusalDisposition {
        /// Failing negative consumer check.
        check: PairingConsumerContractCheck,
        /// Minimized deterministic regression case reproducing the wrong disposition.
        minimized_regression: Box<PairingConsumerRegressionCase>,
        /// Expected disposition (`PairingStageDisposition::ValueRefusal`).
        expected_disposition: PairingStageDisposition,
        /// Actual disposition returned by the member.
        actual_disposition: PairingStageDisposition,
    },
    /// A negative refusal dropped or mutated an unconsumed move-only single-use pairing input (`IW-05`, `XA-02`, `X33`).
    SingleUseInputNotRecoveredIntact {
        /// Failing negative consumer check.
        check: PairingConsumerContractCheck,
        /// Minimized deterministic regression case reproducing the recovery violation.
        minimized_regression: Box<PairingConsumerRegressionCase>,
        /// Expected [`PairingRecoverableInputsKind`] matching the supplied single-use wrappers.
        expected_kind: PairingRecoverableInputsKind,
        /// Actual [`PairingRecoverableInputsKind`] returned on `PairingStageError`.
        actual_kind: PairingRecoverableInputsKind,
    },
}

/// Two-arm return alias for [`super::run_pairing_stage_consumer_contract`].
pub type PairingStageConsumerContractReturn =
    Result<PairingStageConsumerContractSuccessReturn, PairingStageConsumerContractError>;

/// Boxed `Send` future returned by [`super::run_pairing_stage_consumer_contract`].
pub type PairingStageConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PairingStageConsumerContractReturn> + Send + 'a>>;

/// Four-slot function-pointer signature for [`super::run_pairing_stage_consumer_contract`].
pub type PairingStageConsumerContractFn = for<'a> fn(
    &'a PairingStageCallDeps,
    PairingStageConsumerContractParams,
    PairingStageConsumerContractPayload,
) -> PairingStageConsumerContractFuture<'a>;
