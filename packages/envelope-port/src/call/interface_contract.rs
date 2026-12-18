//! `#[cfg(any(test, feature = "test-support"))]` bounded runner constants, `proptest` strategy aliases, closed contract-check identifiers, fixture and regression records, and four-slot producer/consumer contract runner types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretMaterialKind, SecretWrapper, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use proptest::strategy::BoxedStrategy;
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::{EnvelopeFormsError, WrapCoinsFormDescriptor};
use protocol_products::key_commitment::KeyCommitmentError;

use crate::acceptance::{EnvelopeAcceptanceDeps, EnvelopeCompositionRefusal};
use crate::declaration::{
    EnvelopeChannelRole, EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeMemberDeclaration,
    EnvelopeOperation, EnvelopeOutputSlot, EnvelopeStagePlanParams,
    PairwiseSyncedSecretsFormDescriptor, VerifiedPopFormDescriptor,
};
use crate::error::{EnvelopeDisposition, EnvelopeError, EnvelopeRefusalKind};

use super::interface::{EnvelopeCallDeps, EnvelopeCallInput, EnvelopeCallInvocation};

/// Default generated `proptest` sample count per check when building contract runner parameter defaults (`8`).
pub const DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK: u32 = 8;

/// Inclusive upper bound on caller-requested generated `proptest` samples per check (`256`).
pub const MAX_GENERATED_CONTRACT_CASES_PER_CHECK: u32 = 256;

/// Maximum pure-`std` `std::task::Wake` poll iterations (`4_096`) allowed per [`super::EnvelopeCallFuture`] before failing closed.
pub const MAX_CONTRACT_FUTURE_POLLS: u32 = 4_096;

pub(super) type SecretByteLengthStrategy = BoxedStrategy<usize>;

/// Named boxed `proptest` strategy producing [`SecretWrapper`] boundary and out-of-bounds instances.
pub type SecretWrapperStrategy = BoxedStrategy<SecretWrapper>;

/// Named boxed `proptest` strategy producing accepted [`EnvelopeStagePlanParams`] values for a member declaration.
pub type EnvelopeStagePlanParamsStrategy = BoxedStrategy<EnvelopeStagePlanParams>;

/// Named boxed `proptest` strategy producing accepted [`EnvelopeCallInput`] tuples for a stage plan.
pub type EnvelopeCallInputStrategy = BoxedStrategy<EnvelopeCallInput>;

/// Named boxed `proptest` strategy producing accepted `GenerateKeys` [`EnvelopeAcceptedStageFixture`] records.
pub type EnvelopeAcceptedGenerateKeysFixtureStrategy = BoxedStrategy<EnvelopeAcceptedStageFixture>;

/// Named boxed `proptest` strategy producing unaccepted-descriptor and out-of-bounds [`EnvelopeUnacceptedCallCase`] records.
pub type EnvelopeUnacceptedCallCaseStrategy = BoxedStrategy<EnvelopeUnacceptedCallCase>;

/// Named boxed `proptest` strategy producing shrinking malformed-encoding [`EnvelopeMalformedCallCase`] records.
pub type EnvelopeMalformedCallCaseStrategy = BoxedStrategy<EnvelopeMalformedCallCase>;

/// Closed identifier naming every check phase executed by [`super::run_envelope_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeProducerContractCheck {
    /// Persisted producer regression cases replayed ahead of fresh sample generation (`"persisted_regression_replay"`).
    PersistedRegressionReplay,
    /// Complete accepted stage-plan and exact declared byte-bound fixture coverage (`"accepted_fixture_coverage"`).
    AcceptedFixtureCoverage,
    /// `generate_keys` emitted public-key, secret-key custody, and registration-PoP receipt conformance (`"generate_keys_receipt_decode"`).
    GenerateKeysReceiptDecode,
    /// `verify_pop` verified-binding descriptor and echoed witness-product conformance (`"verify_pop_witness_binding"`).
    VerifyPopWitnessBinding,
    /// `wrap` emitted envelope receipt decode and single-use commit-receipt scope/mode conformance (`"wrap_envelope_and_commit_receipt"`).
    WrapEnvelopeAndCommitReceipt,
    /// `unwrap` decrypted credential or `Q17g` pairwise secret-bundle custody and byte-bound conformance (`"unwrap_material_custody"`).
    UnwrapMaterialCustody,
}

/// Closed identifier naming every check phase executed by [`super::run_envelope_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeConsumerContractCheck {
    /// Persisted consumer regression cases replayed ahead of seeded `proptest` checks (`"persisted_regression_replay"`).
    PersistedRegressionReplay,
    /// Accepted stage plans and exact declared boundary widths succeed (`"accepted_forms_and_bounds_succeed"`).
    AcceptedFormsAndBoundsSucceed,
    /// Unregistered [`EnvelopeIdentifier`] selections fail pre-dispatch with `UnselectedIdentifier` (`"unselected_identifier_refused"`).
    UnselectedIdentifierRefused,
    /// Cross-operation `(plan_params, input)` pairs fail pre-dispatch with `OperationMismatch` (`"operation_mismatch_refused"`).
    OperationMismatchRefused,
    /// Stateless `ResumeByKey` invocations fail closed with `ReceiptFormRefusal` (`"key_only_resume_refused"`).
    KeyOnlyResumeRefused,
    /// Unaccepted closed descriptor variants, disallowed plan parameters, and cross-role stage bundles fail with `ReceiptFormRefusal` (`"unaccepted_descriptor_variants_refused"`).
    UnacceptedDescriptorVariantsRefused,
    /// Just-outside-bound `31`/`65`-byte seeds and `15`/`262_129`-byte pairwise secret bundles fail with `ReceiptFormRefusal` (`"outside_declared_bounds_refused"`).
    OutsideDeclaredBoundsRefused,
    /// Corrupt wire encodings under accepted outer descriptors fail with `ValueRefusal` via `MemberSource` (`"malformed_encoding_value_refusal"`).
    MalformedEncodingValueRefusal,
}

/// Move-only accepted stage invocation fixture pairing [`EnvelopeStagePlanParams`], [`StageIdempotencyKey`], and [`EnvelopeCallInput`].
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeAcceptedStageFixture {
    /// Admitted stage plan parameters for the target operation and channel role.
    pub plan_params: EnvelopeStagePlanParams,
    /// Stage execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only stage call input whose outer form descriptors pass [`crate::acceptance::accept_envelope`].
    pub input: EnvelopeCallInput,
}

/// Move-only negative descriptor or bound test case pairing an unaccepted [`EnvelopeCallInput`] with its exact [`EnvelopeCompositionRefusal`].
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeUnacceptedCallCase {
    /// Stage plan parameters presented to [`super::call_envelope`].
    pub plan_params: EnvelopeStagePlanParams,
    /// Stage execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only stage call input violating a closed descriptor, plan-parameter, material, or byte-bound rule.
    pub input: EnvelopeCallInput,
    /// Exact pre-decode composition refusal computed by [`crate::acceptance::accept_envelope`].
    pub expected_composition_refusal: EnvelopeCompositionRefusal,
}

/// Move-only malformed-encoding test case substituting a corrupt product encoding into `target_slot` under accepted outer descriptors.
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeMalformedCallCase {
    /// Admitted stage plan parameters for the target member declaration.
    pub plan_params: EnvelopeStagePlanParams,
    /// Specific [`EnvelopeInputSlot`] holding the corrupt canonical product encoding.
    pub target_slot: EnvelopeInputSlot,
    /// Stage execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only stage call input carrying accepted outer `.form_descriptor()` projections and one malformed slot encoding.
    pub input: EnvelopeCallInput,
}

/// Move-only persisted regression entry replayed by [`super::run_envelope_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeProducerRegressionCase {
    /// Producer contract check phase associated with `fixture`.
    pub check: EnvelopeProducerContractCheck,
    /// Move-only accepted stage fixture replayed against [`super::call_envelope`].
    pub fixture: EnvelopeAcceptedStageFixture,
}

/// Closed move-only sample union carried inside [`EnvelopeConsumerRegressionCase`].
#[derive(Debug, PartialEq, Eq)]
pub enum EnvelopeConsumerRegressionSample {
    /// Positive accepted stage fixture expected to succeed.
    AcceptedStage(EnvelopeAcceptedStageFixture),
    /// Unregistered [`EnvelopeIdentifier`] invocation expected to fail with `UnselectedIdentifier`.
    UnselectedMember {
        /// Identifier omitted from the narrowed [`EnvelopeCallDeps`] member map.
        unselected_identifier: EnvelopeIdentifier,
        /// Stage plan parameters supplied to [`super::call_envelope`].
        plan_params: EnvelopeStagePlanParams,
        /// Stage execution idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Move-only fresh or resume invocation.
        invocation: EnvelopeCallInvocation,
    },
    /// Mismatched `(plan_params, input)` operation pair expected to fail pre-dispatch with `OperationMismatch`.
    MismatchedOperation {
        /// Stage plan parameters declaring one [`EnvelopeOperation`].
        plan_params: EnvelopeStagePlanParams,
        /// Stage execution idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Move-only input carrying a different [`EnvelopeOperation`].
        input: EnvelopeCallInput,
    },
    /// Stateless `ResumeByKey` probe expected to fail with `UnsupportedKeyOnlyResume`.
    ResumeAttempt {
        /// Admitted stage plan parameters for the target member.
        plan_params: EnvelopeStagePlanParams,
        /// Stage execution idempotency key.
        idempotency_key: StageIdempotencyKey,
    },
    /// Unaccepted descriptor, plan-parameter, material, or out-of-bounds case expected to fail with `ReceiptFormRefusal`.
    UnacceptedDescriptor(EnvelopeUnacceptedCallCase),
    /// Corrupt canonical encoding under accepted outer descriptors expected to fail with `MemberSource` `ValueRefusal`.
    MalformedInput(EnvelopeMalformedCallCase),
}

/// Move-only persisted regression entry replayed by [`super::run_envelope_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeConsumerRegressionCase {
    /// Consumer contract check phase associated with `sample`.
    pub check: EnvelopeConsumerContractCheck,
    /// Move-only positive or negative regression sample.
    pub sample: EnvelopeConsumerRegressionSample,
}

/// Collaborator holder for [`super::run_envelope_producer_contract`].
#[derive(Clone, Debug)]
pub struct EnvelopeProducerContractDeps {
    /// Registered `envelope-port` member handles invoked through [`super::call_envelope`].
    pub call_deps: EnvelopeCallDeps,
    /// Acceptance collaborator holder forwarded to [`crate::acceptance::accept_envelope`].
    pub acceptance_deps: EnvelopeAcceptanceDeps,
}

/// Configuration parameters for [`super::run_envelope_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeProducerContractParams {
    /// Validated static declaration of the concrete member under producer-contract verification.
    pub declaration: EnvelopeMemberDeclaration,
    /// Number of seeded `proptest` `GenerateKeys` samples to execute per accepted `GenerateKeys` stage plan (`1..=MAX_GENERATED_CONTRACT_CASES_PER_CHECK`).
    pub generated_cases_per_plan: u32,
}

/// Move-only regression and accepted-fixture payload for [`super::run_envelope_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeProducerContractPayload {
    /// Persisted failing regression cases replayed ahead of fresh `proptest` generation.
    pub persisted_regressions: Vec<EnvelopeProducerRegressionCase>,
    /// Move-only accepted stage fixtures covering every accepted [`EnvelopeStagePlanParams`] and exact declared byte-length bound.
    pub accepted_stage_fixtures: Vec<EnvelopeAcceptedStageFixture>,
}

/// Summary record returned when [`super::run_envelope_producer_contract`] verifies every producer obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeProducerContractSuccessReturn {
    /// Concrete [`EnvelopeIdentifier`] verified by the producer contract runner.
    pub member: EnvelopeIdentifier,
    /// Count of [`EnvelopeProducerContractCheck`] phases verified (`6`).
    pub verified_checks_count: usize,
    /// Total replayed regressions, accepted fixtures, and generated `proptest` cases verified.
    pub verified_cases_count: usize,
}

/// Two-arm return type for [`super::run_envelope_producer_contract`].
pub type EnvelopeProducerContractReturn =
    Result<EnvelopeProducerContractSuccessReturn, EnvelopeProducerContractError>;

/// Standalone four-slot function-pointer signature for [`super::run_envelope_producer_contract`].
pub type EnvelopeProducerContractFn = fn(
    &EnvelopeProducerContractDeps,
    EnvelopeProducerContractParams,
    EnvelopeProducerContractPayload,
) -> EnvelopeProducerContractReturn;

/// Uniquely owned thread-safe output conformance failure detail carried by [`EnvelopeProducerContractError::EmittedOutputFailedReceiptDecode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeOutputConformanceFailure {
    /// `SecretWrapper` custody or byte-bound check failed on an emitted secret output.
    SecretWrapper(SecretWrapperError),
    /// `CompatibilitySuiteId` or `PrincipalId` receipt decode failed on an emitted witness output.
    DeploymentIdentity(DeploymentIdentityError),
    /// `HandshakeKeyCommitment` or `PqKeyCommitment` receipt decode failed on an emitted witness output.
    KeyCommitment(KeyCommitmentError),
    /// `CredentialProduct` receipt decode failed on an emitted `RecipientUnwrap` output.
    CredentialForms(CredentialFormsError),
    /// `EnvelopePublicKeyProduct`, `EnvelopeSecretKeyProduct`, `PopStatementProduct`, or `EnvelopeProduct` receipt decode or custody check failed.
    EnvelopeForms(EnvelopeFormsError),
    /// `verify_pop` emitted a [`VerifiedPopFormDescriptor`] disagreeing with [`crate::acceptance::accept_envelope`].
    VerifiedPopDescriptorDisagreement {
        /// Expected verified PoP descriptor computed by [`crate::acceptance::accept_envelope`].
        expected_form: VerifiedPopFormDescriptor,
        /// Mismatched verified PoP descriptor emitted by the member.
        actual_form: VerifiedPopFormDescriptor,
    },
    /// `verify_pop` echoed a bound public witness product differing from the verified input slot.
    VerifyPopWitnessProductMismatch {
        /// Input slot whose bound witness product diverged in the emitted `verify_pop` output.
        slot: EnvelopeInputSlot,
    },
    /// Emitted `MemoryOnly` secret (`dk_pair` or decrypted bearer credential) unexpectedly permitted persistent custody exposure (`IW-05`, `CR-04`).
    UnexpectedCustodyPersistenceAdmission {
        /// Output slot that violated memory-only custody gating.
        output_slot: EnvelopeOutputSlot,
        /// Required custody persistence class (`SecretCustodyClass::MemoryOnly`).
        expected_custody_class: SecretCustodyClass,
    },
    /// `PairwiseUnwrap` emitted a [`PairwiseSyncedSecretsFormDescriptor`] disagreeing with [`crate::acceptance::accept_envelope`].
    PairwiseSyncedSecretsDescriptorMismatch {
        /// Expected pairwise synced-secrets form descriptor.
        expected_form: PairwiseSyncedSecretsFormDescriptor,
        /// Mismatched pairwise synced-secrets form descriptor emitted by the member.
        actual_form: PairwiseSyncedSecretsFormDescriptor,
    },
    /// `PairwiseUnwrap` emitted a `SecretWrapper` violating `RecipientEnvelopeSecret` classification or `16..=262_128`-byte bounds (`IW-05`).
    PairwiseSyncedSecretsMaterialOrBoundsViolation {
        /// Observed secret material kind on `synced_envelope_secrets`.
        actual_material_kind: SecretMaterialKind,
        /// Inclusive minimum admitted plaintext byte length (`16`).
        min_bytes: usize,
        /// Inclusive maximum admitted plaintext byte length (`262_128`).
        max_bytes: usize,
        /// Observed byte length on `synced_envelope_secrets`.
        actual_bytes: usize,
    },
    /// `wrap` emitted a `SingleUseCommitReceipt` whose scope or commit mode disagreed with [`crate::acceptance::accept_envelope`] and stage plan parameters.
    WrapCoinsCommitReceiptMismatch {
        /// Expected single-use commit scope computed by [`crate::acceptance::accept_envelope`].
        expected_scope: SingleUseScope,
        /// Actual single-use commit scope recorded on `wrap_coins_commit_receipt`.
        actual_scope: SingleUseScope,
        /// Expected single-use commit mode from stage plan parameters.
        expected_mode: SingleUseCommitMode,
        /// Actual single-use commit mode recorded on `wrap_coins_commit_receipt`.
        actual_mode: SingleUseCommitMode,
    },
}

/// Uniquely owned thread-safe failure returned by [`super::run_envelope_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum EnvelopeProducerContractError {
    /// `params.declaration.identifier()` was absent from `deps.call_deps.members`.
    UnregisteredDeclarationMember {
        /// Missing [`EnvelopeIdentifier`].
        member: EnvelopeIdentifier,
    },
    /// `params.generated_cases_per_plan` lay outside `1..=MAX_GENERATED_CONTRACT_CASES_PER_CHECK`.
    GeneratedCasesCountOutOfBounds {
        /// Caller-requested generated sample count.
        requested_cases: u32,
        /// Maximum admitted generated sample count (`MAX_GENERATED_CONTRACT_CASES_PER_CHECK`).
        max_cases: u32,
    },
    /// `payload.accepted_stage_fixtures` omitted an accepted [`EnvelopeStagePlanParams`] combination of `member`.
    MissingRequiredAcceptedPlan {
        /// Target [`EnvelopeIdentifier`].
        member: EnvelopeIdentifier,
        /// First accepted [`EnvelopeStagePlanParams`] absent from `payload.accepted_stage_fixtures`.
        missing_plan_params: EnvelopeStagePlanParams,
    },
    /// `payload.accepted_stage_fixtures` omitted an exact declared lower or upper byte-length bound fixture.
    MissingDeclaredBoundFixture {
        /// Target [`EnvelopeIdentifier`].
        member: EnvelopeIdentifier,
        /// Bounded secret input slot (`KeyGenerationSeed` or `PairwiseSecretsPayload`).
        slot: EnvelopeInputSlot,
        /// Required exact boundary byte width (`32`, `64`, `16`, or `262_128`).
        expected_byte_length: usize,
        /// Required [`SecretMaterialKind`] for the boundary fixture.
        material_kind: SecretMaterialKind,
    },
    /// A caller-supplied fixture or persisted regression was rejected by [`crate::acceptance::accept_envelope`].
    FixtureRejectedByAcceptance {
        /// Producer contract check phase that detected the unaccepted fixture.
        check: EnvelopeProducerContractCheck,
        /// Underlying pre-decode [`EnvelopeCompositionRefusal`].
        refusal: EnvelopeCompositionRefusal,
    },
    /// [`super::call_envelope`] did not resolve within `poll_limit` (`MAX_CONTRACT_FUTURE_POLLS`) pure-`std` polls.
    CallFutureDidNotResolve {
        /// Producer contract check phase during which polling exceeded `poll_limit`.
        check: EnvelopeProducerContractCheck,
        /// Operation whose future remained `Poll::Pending`.
        operation: EnvelopeOperation,
        /// Maximum poll iterations attempted (`MAX_CONTRACT_FUTURE_POLLS`).
        poll_limit: u32,
    },
    /// [`super::call_envelope`] returned `Err(error)` on an accepted stage fixture or generated `GenerateKeys` sample.
    AcceptedCallFailed {
        /// Producer contract check phase during which the accepted call failed.
        check: EnvelopeProducerContractCheck,
        /// Intact [`EnvelopeError`] returned by [`super::call_envelope`].
        error: Box<EnvelopeError>,
    },
    /// Emitted [`super::EnvelopeCallOutput`] disagreed in `(operation, channel_role)` with computed [`crate::declaration::EnvelopeOutputForms`].
    OutputOperationOrRoleMismatch {
        /// Producer contract check phase that detected the mismatch.
        check: EnvelopeProducerContractCheck,
        /// Expected [`EnvelopeOperation`] from [`crate::acceptance::accept_envelope`].
        expected_operation: EnvelopeOperation,
        /// Actual [`EnvelopeOperation`] projected from [`super::EnvelopeCallOutput`].
        actual_operation: EnvelopeOperation,
        /// Expected [`EnvelopeChannelRole`] from [`crate::acceptance::accept_envelope`].
        expected_role: EnvelopeChannelRole,
        /// Actual [`EnvelopeChannelRole`] projected from [`super::EnvelopeCallOutput`].
        actual_role: EnvelopeChannelRole,
    },
    /// Emitted output failed `decode_receipt`, custody-class gating, witness binding, pairwise bounds, or commit-receipt conformance.
    EmittedOutputFailedReceiptDecode {
        /// Producer contract check phase that detected the non-conformant output.
        check: EnvelopeProducerContractCheck,
        /// Shrunk failing `proptest` regression case (`Some` on generated `proptest` failures; `None` when a caller-supplied move-only fixture was consumed).
        minimized_regression: Option<Box<EnvelopeProducerRegressionCase>>,
        /// Specific receipt-decode, custody, witness, or commit-receipt failure detail.
        detail: EnvelopeOutputConformanceFailure,
    },
    /// Checked `usize::checked_add` case counter overflowed during contract verification.
    CounterOverflow {
        /// Producer contract check phase during which the counter overflowed.
        check: EnvelopeProducerContractCheck,
    },
}

/// Collaborator holder for [`super::run_envelope_consumer_contract`].
#[derive(Clone, Debug)]
pub struct EnvelopeConsumerContractDeps {
    /// Registered `envelope-port` member handles invoked through [`super::call_envelope`].
    pub call_deps: EnvelopeCallDeps,
    /// Acceptance collaborator holder forwarded to [`crate::acceptance::accept_envelope`].
    pub acceptance_deps: EnvelopeAcceptanceDeps,
}

/// Configuration parameters for [`super::run_envelope_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeConsumerContractParams {
    /// Validated static declaration of the concrete member under consumer-contract verification.
    pub declaration: EnvelopeMemberDeclaration,
    /// Number of seeded `proptest` samples to execute per negative/malformed slot check (`1..=MAX_GENERATED_CONTRACT_CASES_PER_CHECK`).
    pub generated_cases_per_slot: u32,
}

/// Move-only regression and accepted-fixture payload for [`super::run_envelope_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeConsumerContractPayload {
    /// Persisted positive and negative regression cases replayed ahead of fresh `proptest` checks.
    pub persisted_regressions: Vec<EnvelopeConsumerRegressionCase>,
    /// Move-only accepted stage fixtures covering every accepted [`EnvelopeStagePlanParams`] and exact declared byte-length bound.
    pub accepted_stage_fixtures: Vec<EnvelopeAcceptedStageFixture>,
}

/// Summary record returned when [`super::run_envelope_consumer_contract`] verifies every consumer obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeConsumerContractSuccessReturn {
    /// Concrete [`EnvelopeIdentifier`] verified by the consumer contract runner.
    pub member: EnvelopeIdentifier,
    /// Count of [`EnvelopeConsumerContractCheck`] phases verified (`8`).
    pub verified_checks_count: usize,
    /// Total replayed regressions, accepted fixtures, deterministic refusals, and generated `proptest` cases verified.
    pub verified_cases_count: usize,
}

/// Two-arm return type for [`super::run_envelope_consumer_contract`].
pub type EnvelopeConsumerContractReturn =
    Result<EnvelopeConsumerContractSuccessReturn, EnvelopeConsumerContractError>;

/// Standalone four-slot function-pointer signature for [`super::run_envelope_consumer_contract`].
pub type EnvelopeConsumerContractFn = fn(
    &EnvelopeConsumerContractDeps,
    EnvelopeConsumerContractParams,
    EnvelopeConsumerContractPayload,
) -> EnvelopeConsumerContractReturn;

pub(super) type InternalOutputConformanceCheckReturn = Result<(), EnvelopeOutputConformanceFailure>;
pub(super) type InternalProducerCaseCountReturn = Result<usize, EnvelopeProducerContractError>;
pub(super) type InternalConsumerCaseCountReturn = Result<usize, EnvelopeConsumerContractError>;
pub(super) type InternalConsumerPreconditionReturn = Result<(), EnvelopeConsumerContractError>;

/// Uniquely owned thread-safe failure returned by [`super::run_envelope_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum EnvelopeConsumerContractError {
    /// `params.declaration.identifier()` was absent from `deps.call_deps.members`.
    UnregisteredDeclarationMember {
        /// Missing [`EnvelopeIdentifier`].
        member: EnvelopeIdentifier,
    },
    /// `params.generated_cases_per_slot` lay outside `1..=MAX_GENERATED_CONTRACT_CASES_PER_CHECK`.
    GeneratedCasesCountOutOfBounds {
        /// Caller-requested generated sample count.
        requested_cases: u32,
        /// Maximum admitted generated sample count (`MAX_GENERATED_CONTRACT_CASES_PER_CHECK`).
        max_cases: u32,
    },
    /// `payload.accepted_stage_fixtures` omitted an accepted [`EnvelopeStagePlanParams`] combination of `member`.
    MissingRequiredAcceptedPlan {
        /// Target [`EnvelopeIdentifier`].
        member: EnvelopeIdentifier,
        /// First accepted [`EnvelopeStagePlanParams`] absent from `payload.accepted_stage_fixtures`.
        missing_plan_params: EnvelopeStagePlanParams,
    },
    /// `payload.accepted_stage_fixtures` omitted an exact declared lower or upper byte-length bound fixture.
    MissingDeclaredBoundFixture {
        /// Target [`EnvelopeIdentifier`].
        member: EnvelopeIdentifier,
        /// Bounded secret input slot (`KeyGenerationSeed` or `PairwiseSecretsPayload`).
        slot: EnvelopeInputSlot,
        /// Required exact boundary byte width (`32`, `64`, `16`, or `262_128`).
        expected_byte_length: usize,
        /// Required [`SecretMaterialKind`] for the boundary fixture.
        material_kind: SecretMaterialKind,
    },
    /// A caller-supplied accepted fixture or persisted regression violated [`crate::acceptance::accept_envelope`] preconditions.
    FixtureRejectedByAcceptance {
        /// Consumer contract check phase that detected the invalid fixture.
        check: EnvelopeConsumerContractCheck,
        /// Underlying pre-decode [`EnvelopeCompositionRefusal`].
        refusal: EnvelopeCompositionRefusal,
    },
    /// [`super::call_envelope`] did not resolve within `poll_limit` (`MAX_CONTRACT_FUTURE_POLLS`) pure-`std` polls.
    CallFutureDidNotResolve {
        /// Consumer contract check phase during which polling exceeded `poll_limit`.
        check: EnvelopeConsumerContractCheck,
        /// Operation whose future remained `Poll::Pending`.
        operation: EnvelopeOperation,
        /// Maximum poll iterations attempted (`MAX_CONTRACT_FUTURE_POLLS`).
        poll_limit: u32,
    },
    /// [`super::call_envelope`] refused an accepted stage fixture or positive regression sample.
    AcceptedInputRefused {
        /// Consumer contract check phase during which the accepted input was refused.
        check: EnvelopeConsumerContractCheck,
        /// Intact [`EnvelopeError`] returned by [`super::call_envelope`].
        error: Box<EnvelopeError>,
    },
    /// Checked `usize::checked_add` case counter overflowed during contract verification.
    CounterOverflow {
        /// Consumer contract check phase during which the counter overflowed.
        check: EnvelopeConsumerContractCheck,
    },
    /// A negative unselected, mismatched-operation, resume, unaccepted-descriptor, out-of-bounds, or malformed-encoding case unexpectedly returned `Ok`.
    NegativeCaseUnexpectedlySucceeded {
        /// Consumer contract check phase that unexpectedly succeeded.
        check: EnvelopeConsumerContractCheck,
        /// Shrunk failing `proptest` regression case (`Some` on generated `proptest` failures; `None` when a deterministic or move-only regression consumed its input).
        minimized_regression: Option<Box<EnvelopeConsumerRegressionCase>>,
    },
    /// A negative case failed with a non-`ValueRefusal` disposition or an unexpected `Option<EnvelopeRefusalKind>`.
    UnexpectedFailureDispositionOrCause {
        /// Consumer contract check phase that observed the unexpected error shape.
        check: EnvelopeConsumerContractCheck,
        /// Expected disposition (`EnvelopeDisposition::ValueRefusal`).
        expected_disposition: EnvelopeDisposition,
        /// Actual disposition returned on [`EnvelopeError`].
        actual_disposition: EnvelopeDisposition,
        /// Expected family refusal classification (`Some(UnselectedIdentifier)`, `Some(ReceiptFormRefusal)`, or `None` via `MemberSource`).
        expected_refusal_kind: Option<EnvelopeRefusalKind>,
        /// Actual family refusal classification returned by [`EnvelopeError::refusal_kind`].
        actual_refusal_kind: Option<EnvelopeRefusalKind>,
        /// Shrunk failing `proptest` regression case (`Some` on generated `proptest` failures; `None` on consumed deterministic or regression checks).
        minimized_regression: Option<Box<EnvelopeConsumerRegressionCase>>,
    },
    /// A refused negative `Wrap` invocation failed to return unconsumed `WrapCoinsProduct` with matching form and `keyed_digest` fingerprint (`CR-04`, `IW-05`).
    MissingOrCorruptedRecoveredWrapCoins {
        /// Consumer contract check phase that detected missing or altered `WrapCoinsProduct` recovery.
        check: EnvelopeConsumerContractCheck,
        /// Expected [`WrapCoinsFormDescriptor`] of the unconsumed single-use input.
        expected_form: WrapCoinsFormDescriptor,
        /// Observed [`WrapCoinsFormDescriptor`] on [`EnvelopeError::into_unconsumed_wrap_coins`] (`None` when omitted).
        actual_form: Option<WrapCoinsFormDescriptor>,
        /// Shrunk failing `proptest` regression case (`Some` on generated `proptest` failures; `None` on consumed deterministic or regression checks).
        minimized_regression: Option<Box<EnvelopeConsumerRegressionCase>>,
    },
}
