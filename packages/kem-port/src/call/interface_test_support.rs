//! `test-support` fault-injection, deterministic test member, regression-replay, and reusable producer and consumer contract runner types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::{CapsuleProduct, CapsuleView};
use protocol_products::credential_forms::{CredentialProduct, IdentityScope, ParameterSetProduct};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ParameterSetDigest};

use crate::acceptance::KemCompositionRefusal;
use crate::declaration::{
    KemIdentifier, KemInputSlot, KemMemberDeclaration, KemOperation, KemOutputSlot,
    KemOutputSlotForms,
};
use crate::error::{KemDisposition, KemError, SampleKemMemberError};
use crate::port::{
    KemEncapsulateOutput, KemIssueOutput, KemPortOutput, KemReissueOutput, KemSetupOutput,
};

use super::interface::KemPortMember;

/// Closed fault-injection mode controlling [`DeterministicTestKemMember`] behavior in negative contract runner tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TestKemFaultMode {
    /// Conforms strictly to every producer and consumer `kem-port` contract check (`"healthy"`).
    Healthy,
    /// Fails accepted operations with a member `ValueRefusal` preserving single-use move recovery (`"return_member_value_refusal"`).
    ReturnMemberValueRefusal,
    /// Drops single-use inputs instead of returning them inside pre-effect refusal errors (`"drop_single_use_on_refusal"`).
    DropSingleUseOnRefusal,
    /// Skips pre-decode form, scope, grant, and cross-slot checks to admit unaccepted or malformed inputs (`"admit_unaccepted_input"`).
    AdmitUnacceptedInput,
    /// Emits an output product under a mismatched form descriptor failing receipt conformance (`"corrupt_emitted_output_form"`).
    CorruptEmittedOutputForm,
    /// Emits a decapsulated key whose secret bytes disagree with `Encapsulate` (`"mismatch_decapsulated_key"`).
    MismatchDecapsulatedKey,
}

/// Thread-safe concrete-independent deterministic [`crate::port::IKemPort`] test member parameterized over [`KemIdentifier`] and [`TestKemFaultMode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeterministicTestKemMember {
    pub(super) identifier: KemIdentifier,
    pub(super) fault_mode: TestKemFaultMode,
}

/// Closed case classification across persisted regression replay and seeded producer and consumer contract checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemContractCaseKind {
    /// Valid five-operation lifecycle and cross-slot related input tuple (`"valid_lifecycle_and_related_tuples"`).
    ValidLifecycleAndRelatedTuples,
    /// Unsupported member [`IdentityScope`], invalid `(KemOperation, Option<DeliveryPurpose>)`, or `CD-08` entitlement-scope grant (`"unsupported_scope_or_entitlement_grant"`).
    UnsupportedScopeOrEntitlementGrant,
    /// Non-accepted closed input slot form descriptor or incompatible identity-binding arm (`"unaccepted_slot_descriptor"`).
    UnacceptedSlotDescriptor,
    /// Exact minimum, exact maximum, and out-of-bounds single-use wrapper byte-length boundary checks (`"single_use_wrapper_byte_bound_extreme"`).
    SingleUseWrapperByteBoundExtreme,
    /// Malformed canonical product wire encoding wrapped under an accepted outer form descriptor (`"malformed_product_encoding"`).
    MalformedProductEncoding,
    /// Non-`PublisherDerivationSeed` [`boundary_wrappers::secret_wrapper::SecretMaterialKind`] supplied to publisher-derived `Setup` or `Encapsulate` (`"wrong_publisher_seed_material_kind"`).
    WrongPublisherSeedMaterialKind,
    /// Cross-slot `ParameterSetDigest` mismatch across individually valid multi-slot inputs (`"cross_slot_parameter_set_digest_mismatch"`).
    CrossSlotParameterSetDigestMismatch,
}

/// Deterministic persisted regression replay record reconstructing fresh `!Clone` single-use products per replay pass without holding `!Send` `proptest` state across `.await` points.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemContractRegressionCase {
    /// Closed classification of the replayed contract case.
    pub case_kind: KemContractCaseKind,
    /// Target cohesive `kem-port` operation.
    pub operation: KemOperation,
    /// Target credential identity scope.
    pub identity_scope: IdentityScope,
    /// Optional delivery purpose governing `Issue` and `Reissue`.
    pub delivery_purpose: Option<DeliveryPurpose>,
    /// Optional target [`KemInputSlot`] mutated by negative slot or malformed checks.
    pub target_slot: Option<KemInputSlot>,
    /// Deterministic `u64` sample seed driving reproducible input reconstruction.
    pub sample_seed: u64,
    /// Deterministic synchronous `proptest` `ValueTree` simplification step count.
    pub shrink_step: u32,
}

/// Collaborator slot for [`super::run_kem_producer_contract`] holding the target [`KemPortMember`].
#[derive(Clone)]
pub struct KemProducerContractDeps {
    /// Dynamically dispatched `kem-port` member under producer contract verification.
    pub member: KemPortMember,
}

/// Control parameters for [`super::run_kem_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemProducerContractParams {
    /// Validated static member declaration for the tested `kem-port` concrete.
    pub declaration: KemMemberDeclaration,
    /// Nonzero number of seeded full-lifecycle rounds executed per supported [`IdentityScope`].
    pub cases_per_scope: u32,
    /// Deterministic base `u64` seed driving reproducible multi-sample generation.
    pub deterministic_seed: u64,
}

/// Execution payload for [`super::run_kem_producer_contract`] holding ordered persisted regression fixtures.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemProducerContractPayload {
    /// Ordered persisted regression replay sequence executed ahead of new seeded cases; sequence order defines replay precedence and duplicate entries are permitted.
    pub persisted_regressions: Vec<KemContractRegressionCase>,
}

/// Summary record returned by [`super::run_kem_producer_contract`] when every replayed and seeded check passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemProducerContractSuccessReturn {
    /// Verified `kem-port` member identifier.
    pub identifier: KemIdentifier,
    /// Total persisted regression fixtures replayed before seeded lifecycle cases.
    pub replayed_regressions: u32,
    /// Total lifecycle cases verified across replayed regressions and seeded scope rounds.
    pub executed_cases: u32,
}

/// Closed producer contract check identifier across all five `kem-port` lifecycle invariants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemProducerContractCheck {
    /// `Setup` emits receipt-conforming `ParameterSetProduct`, `IssuanceSecretProduct`, and `ParameterSetDigest` (`"setup_emits_conforming_products"`).
    SetupEmitsConformingProducts,
    /// `Issue` emits receipt-conforming products, `OutputEmission` commit receipt, and retained successor issuance secret (`"issue_emits_conforming_products_and_retains_secret"`).
    IssueEmitsConformingProductsAndRetainsSecret,
    /// `Reissue` emits receipt-conforming constant-size credentials and transfer witnesses across unbounded secondary hops (`"reissue_emits_conforming_products_across_unbounded_hops"`).
    ReissueEmitsConformingProductsAcrossUnboundedHops,
    /// `Encapsulate` emits supply-independent `O(1)` capsules and memory-only single-use encapsulated keys (`"encapsulate_emits_supply_independent_capsule_and_key"`).
    EncapsulateEmitsSupplyIndependentCapsuleAndKey,
    /// `Decapsulate` derives constant-time-equal shared keys across primary issued and multi-hop reissued credentials (`"decapsulate_agrees_across_issued_and_reissued_credentials"`).
    DecapsulateAgreesAcrossIssuedAndReissuedCredentials,
}

/// Uniquely owned thread-safe error returned by [`super::run_kem_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KemProducerContractError {
    /// `params.cases_per_scope == 0` requested a vacuous zero-case producer run.
    ZeroCasesRequested {
        /// Selected member identifier.
        identifier: KemIdentifier,
    },
    /// Checked `u32::checked_add` counter overflowed while tallying replayed or executed cases.
    ExecutionCountOverflow {
        /// Selected member identifier.
        identifier: KemIdentifier,
    },
    /// Expected output-form computation via [`crate::acceptance::accept_kem_forms`] failed unexpectedly.
    AcceptanceComputationFailed {
        /// Active producer contract check.
        check: KemProducerContractCheck,
        /// Underlying [`KemCompositionRefusal`] surfaced via [`std::error::Error::source`].
        refusal: KemCompositionRefusal,
    },
    /// `call_kem` failed on a valid accepted lifecycle call.
    UnexpectedCallFailure {
        /// Violated producer contract check.
        check: KemProducerContractCheck,
        /// Concrete-independent [`KemDisposition`] returned by the failing call.
        disposition: KemDisposition,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
    /// An emitted output product failed its owning `protocol-products` `decode_receipt` conformance check.
    OutputReceiptConformanceFailed {
        /// Violated producer contract check.
        check: KemProducerContractCheck,
        /// Specific [`KemOutputSlot`] whose product failed `decode_receipt`.
        output_slot: KemOutputSlot,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
    /// An emitted output violated single-use commit mode, secret custody class, or cross-slot `ParameterSetDigest` provenance.
    CrossSlotProvenanceViolation {
        /// Violated producer contract check.
        check: KemProducerContractCheck,
        /// Specific [`KemOutputSlot`] whose provenance or custody invariant failed.
        output_slot: KemOutputSlot,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
    /// `Decapsulate` over an issued or multi-hop reissued credential disagreed with `Encapsulate`'s derived key.
    DecapsulatedKeyAgreementMismatch {
        /// Violated producer contract check.
        check: KemProducerContractCheck,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
}

/// Two-arm return alias for [`super::run_kem_producer_contract`].
pub type KemProducerContractReturn =
    Result<KemProducerContractSuccessReturn, KemProducerContractError>;

/// Heap-allocated `Send` future returned by [`super::run_kem_producer_contract`].
pub type KemProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = KemProducerContractReturn> + Send + 'a>>;

/// Standalone four-slot function signature for [`super::run_kem_producer_contract`].
pub type KemProducerContractFn = for<'a> fn(
    &'a KemProducerContractDeps,
    KemProducerContractParams,
    KemProducerContractPayload,
) -> KemProducerContractFuture<'a>;

/// Collaborator slot for [`super::run_kem_consumer_contract`] holding the target [`KemPortMember`].
#[derive(Clone)]
pub struct KemConsumerContractDeps {
    /// Dynamically dispatched `kem-port` member under consumer contract verification.
    pub member: KemPortMember,
}

/// Control parameters for [`super::run_kem_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemConsumerContractParams {
    /// Validated static member declaration for the tested `kem-port` concrete.
    pub declaration: KemMemberDeclaration,
    /// Nonzero number of seeded multi-sample cases executed per consumer contract check.
    pub cases_per_check: u32,
    /// Deterministic base `u64` seed driving reproducible multi-sample generation.
    pub deterministic_seed: u64,
}

/// Execution payload for [`super::run_kem_consumer_contract`] holding ordered persisted regression fixtures.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemConsumerContractPayload {
    /// Ordered persisted regression replay sequence executed ahead of new seeded cases; sequence order defines replay precedence and duplicate entries are permitted.
    pub persisted_regressions: Vec<KemContractRegressionCase>,
}

/// Summary record returned by [`super::run_kem_consumer_contract`] when every replayed and seeded check passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemConsumerContractSuccessReturn {
    /// Verified `kem-port` member identifier.
    pub identifier: KemIdentifier,
    /// Total persisted regression fixtures replayed before seeded check cases.
    pub replayed_regressions: u32,
    /// Total consumer check cases verified across replayed regressions and seeded categories.
    pub executed_cases: u32,
}

/// Closed consumer contract check identifier across accepted tuples, bounded descriptor refusals, byte-length extremes, malformed encodings, and single-use recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemConsumerContractCheck {
    /// Every accepted form combination and related multi-slot tuple succeeds (`"accepted_forms_and_related_tuples_succeed"`).
    AcceptedFormsAndRelatedTuplesSucceed,
    /// Unsupported member [`IdentityScope`]s, invalid operation-purpose pairs, and `CD-08` entitlement-scope grants fail with `ValueRefusal` and single-use recovery (`"unsupported_scope_and_entitlement_grant_refused"`).
    UnsupportedScopeAndEntitlementGrantRefused,
    /// Non-accepted closed slot form descriptors and incompatible identity-binding arms fail with `ValueRefusal` and single-use recovery (`"unaccepted_slot_descriptors_refused_with_recovery"`).
    UnacceptedSlotDescriptorsRefusedWithRecovery,
    /// Acceptance holds at `MIN_SECRET_BYTE_LENGTH` and `max_encoded_bytes` boundaries and refuses out-of-bounds single-use byte lengths (`"declared_byte_bounds_enforced_at_and_outside_extremes"`).
    DeclaredByteBoundsEnforcedAtAndOutsideExtremes,
    /// Malformed product encodings, non-`PublisherDerivationSeed` seeds, and cross-slot `ParameterSetDigest` mismatches fail with `ValueRefusal` and single-use recovery (`"malformed_encodings_and_cross_slot_mismatches_refused_with_recovery"`).
    MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery,
}

/// Uniquely owned thread-safe error returned by [`super::run_kem_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KemConsumerContractError {
    /// `params.cases_per_check == 0` requested a vacuous zero-case consumer run.
    ZeroCasesRequested {
        /// Selected member identifier.
        identifier: KemIdentifier,
    },
    /// Checked `u32::checked_add` counter overflowed while tallying replayed or executed cases.
    ExecutionCountOverflow {
        /// Selected member identifier.
        identifier: KemIdentifier,
    },
    /// Member rejected a valid accepted form combination or related tuple.
    AcceptedTupleRejected {
        /// Violated consumer contract check.
        check: KemConsumerContractCheck,
        /// Concrete-independent [`KemDisposition`] returned by the member.
        disposition: KemDisposition,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
    /// Member admitted an unsupported scope, invalid purpose, `CD-08` entitlement grant, or unaccepted slot descriptor.
    UnacceptedFormOrGrantAdmitted {
        /// Violated consumer contract check.
        check: KemConsumerContractCheck,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
    /// Acceptance or member execution violated an exact `MIN_SECRET_BYTE_LENGTH` / `max_encoded_bytes` boundary or `max_encoded_bytes + 1` out-of-bounds refusal.
    BoundExtremeViolation {
        /// Violated consumer contract check.
        check: KemConsumerContractCheck,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
    /// Member admitted a malformed wire encoding, wrong-`SecretMaterialKind` seed, or cross-slot `ParameterSetDigest` mismatch.
    MalformedOrCrossSlotMismatchAdmitted {
        /// Violated consumer contract check.
        check: KemConsumerContractCheck,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
    /// Member refused a negative consumer case with a disposition other than [`KemDisposition::ValueRefusal`].
    UnexpectedFailureDisposition {
        /// Violated consumer contract check.
        check: KemConsumerContractCheck,
        /// Expected [`KemDisposition`] (`KemDisposition::ValueRefusal`).
        expected: KemDisposition,
        /// Actual [`KemDisposition`] returned by the member.
        actual: KemDisposition,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
    /// Member failed to return the incoming `IssuanceSecretProduct` or `SingleUseCredentialProduct` intact by move on `Issue` or `Reissue` refusal.
    SingleUseInputNotRecoveredOnRefusal {
        /// Violated consumer contract check.
        check: KemConsumerContractCheck,
        /// Single-use-consuming operation (`Issue` or `Reissue`) whose wrapper was lost or altered.
        operation: KemOperation,
        /// Deterministically shrunk minimal failing regression record.
        minimized_regression: Box<KemContractRegressionCase>,
    },
}

/// Two-arm return alias for [`super::run_kem_consumer_contract`].
pub type KemConsumerContractReturn =
    Result<KemConsumerContractSuccessReturn, KemConsumerContractError>;

/// Heap-allocated `Send` future returned by [`super::run_kem_consumer_contract`].
pub type KemConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = KemConsumerContractReturn> + Send + 'a>>;

/// Standalone four-slot function signature for [`super::run_kem_consumer_contract`].
pub type KemConsumerContractFn = for<'a> fn(
    &'a KemConsumerContractDeps,
    KemConsumerContractParams,
    KemConsumerContractPayload,
) -> KemConsumerContractFuture<'a>;

pub(super) struct EncodedCapsuleWithView {
    pub(super) product: CapsuleProduct,
    pub(super) view: CapsuleView,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct SingleUseFormAndScope {
    pub(super) secret_form: SecretFormDescriptor,
    pub(super) identity_scope: IdentityScope,
}

pub(super) type DecodedDeploymentBytesReturn =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], SampleKemMemberError>;

pub(super) type PreDecodeAcceptReturn = Result<KemOutputSlotForms, Option<KemInputSlot>>;

pub(super) struct SampledStepValue<T> {
    pub(super) value: T,
    pub(super) advanced_all: bool,
}

pub(super) struct SampledStepPair<T> {
    pub(super) first: T,
    pub(super) second: T,
    pub(super) advanced_all: bool,
}

pub(super) struct ProducerShrinkFailure {
    pub(super) error: KemProducerContractError,
    pub(super) advanced_all: bool,
}

pub(super) struct SetupAndIssueArtifacts {
    pub(super) parameter_set: ParameterSetProduct,
    pub(super) setup_digest: ParameterSetDigest,
    pub(super) issued_credential: CredentialProduct,
}

pub(super) type ProducerExpectedOutputsReturn = Result<KemOutputSlotForms, ProducerShrinkFailure>;

pub(super) type ProducerInvokeReturn = Result<KemPortOutput, ProducerShrinkFailure>;

pub(super) type ProducerSetupAndIssueReturn = Result<SetupAndIssueArtifacts, ProducerShrinkFailure>;

pub(super) type ProducerUnitStepReturn = Result<(), ProducerShrinkFailure>;

pub(super) type ProducerStepOutcomeReturn = Result<bool, ProducerShrinkFailure>;

pub(super) type ProducerCaseReturn = Result<(), KemProducerContractError>;

pub(super) struct ConsumerShrinkFailure {
    pub(super) error: KemConsumerContractError,
    pub(super) advanced_all: bool,
}

pub(super) type DirectMemberInvokeReturn = Result<(), Box<KemError>>;

pub(super) type ConsumerStepOutcomeReturn = Result<bool, ConsumerShrinkFailure>;

pub(super) type ConsumerCaseReturn = Result<(), KemConsumerContractError>;

pub(super) type ValidSetupStepReturn = Result<KemSetupOutput, ConsumerShrinkFailure>;

pub(super) type ValidIssueStepReturn = Result<KemIssueOutput, ConsumerShrinkFailure>;

pub(super) type ValidReissueStepReturn = Result<KemReissueOutput, ConsumerShrinkFailure>;

pub(super) type ValidEncapsulateStepReturn = Result<KemEncapsulateOutput, ConsumerShrinkFailure>;

pub(super) type ValidUnitStepReturn = Result<(), ConsumerShrinkFailure>;

#[cfg(test)]
pub(super) type TestSendFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
