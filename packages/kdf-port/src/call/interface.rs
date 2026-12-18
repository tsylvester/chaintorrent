//! Collaborator-handle aliases, ordered member map, four-slot family-call records and signature aliases, and `test-support` sample descriptors, `proptest` strategy aliases, and contract-runner surface for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::secret_wrapper::SecretWrapper;
#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
#[cfg(any(test, feature = "test-support"))]
use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;
#[cfg(any(test, feature = "test-support"))]
use protocol_products::deployment_identity::ParameterSetDigest;

#[cfg(any(test, feature = "test-support"))]
use crate::declaration::{KdfDeclarationError, KdfKeyInputFormDescriptor};
use crate::declaration::{KdfIdentifier, KdfPlanParams};
use crate::error::KdfError;
use crate::port::{IKdfPort, KdfOutput, KdfPayload};
#[cfg(any(test, feature = "test-support"))]
use crate::port::{KdfContextInput, KdfKeyInput};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    KdfConsumerContractCheck, KdfConsumerContractDeps, KdfConsumerContractFn,
    KdfConsumerContractParams, KdfConsumerContractPayload, KdfConsumerContractReturn,
    KdfConsumerContractSuccessReturn, KdfContractCheck, KdfContractRunnerError,
    KdfOutputConformanceSource, KdfProducerContractCheck, KdfProducerContractDeps,
    KdfProducerContractFn, KdfProducerContractParams, KdfProducerContractPayload,
    KdfProducerContractReturn, KdfProducerContractSuccessReturn,
};

/// Thread-safe dynamically dispatched handle to a constructed stateless [`IKdfPort`] collaborator.
pub type KdfPortHandle = Arc<dyn IKdfPort>;

/// Deterministic ordered member collaborator map keyed by [`KdfIdentifier`] (forbidding `HashMap`).
pub type KdfMemberMap = BTreeMap<KdfIdentifier, KdfPortHandle>;

/// Collaborator `deps` slot record for `call_kdf` holding constructed [`IKdfPort`] members keyed by [`KdfIdentifier`].
///
/// Omits [`Default`] so production composition roots and inner-calling concretes supply explicit member maps rather than hidden empty defaults.
#[derive(Clone)]
pub struct KdfCallDeps {
    /// Ordered collaborator map of constructed [`IKdfPort`] handles keyed by [`KdfIdentifier`].
    pub members: KdfMemberMap,
}

/// Control `params` slot record for `call_kdf` pairing the selected [`KdfIdentifier`] with validated [`KdfPlanParams`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfCallParams {
    /// Admitted KDF member identifier selected to execute this stage or inner call.
    pub identifier: KdfIdentifier,
    /// Validated pre-fold KDF stage plan parameters.
    pub plan_params: KdfPlanParams,
}

/// Direct synchronous two-arm return alias for `call_kdf` returning [`KdfOutput`] or [`KdfError`] with zero per-function wrapper.
pub type KdfCallReturn = Result<KdfOutput, KdfError>;

/// Four-slot pure synchronous function pointer signature for `call_kdf`.
pub type KdfCallFn = fn(&KdfCallDeps, KdfCallParams, KdfPayload) -> KdfCallReturn;

/// Replayable secret-safe key-slot sample descriptor keeping secret bytes inside zeroize-on-drop [`SecretWrapper`] custody.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfSecretKeySample {
    /// Closed key-input slot form descriptor reconstructed on each replay pass.
    pub form_descriptor: KdfKeyInputFormDescriptor,
    /// Optional [`ParameterSetDigest`] required when reconstructing encapsulated-key product variants (`None` on raw secret wrappers).
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Zeroize-on-drop secret key bytes cloned into independent zeroizing custody on each replay pass.
    pub key_material: SecretWrapper,
}

/// Replayable non-secret `PublicUnscoped` single-use key sample reconstructing confidentiality-refusal test cases with metadata-only `Debug`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, PartialEq, Eq)]
pub struct KdfPublicSingleUseKeySample {
    /// Non-secret public single-use material classification.
    pub material_kind: PublicSingleUseMaterialKind,
    /// Non-secret public payload bytes moved into [`boundary_wrappers::single_use_wrapper::SingleUseMaterial::Public`].
    pub public_bytes: Vec<u8>,
}

/// Deterministic seeded malformed encapsulated-key replay descriptor avoiding `!Clone` single-use duplication or private encoding access.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfSeededMalformedKeySample {
    /// Whether to replay `arb_malformed_single_use_encapsulated_key_product` (`true`) or `arb_malformed_encapsulated_key_product` (`false`).
    pub single_use: bool,
    /// Closed accepted [`EncapsulatedKeyFormDescriptor`] wrapped around the malformed product encoding.
    pub accepted_form: EncapsulatedKeyFormDescriptor,
    /// Deterministic `32`-byte `ChaCha` `proptest` RNG seed.
    pub generator_seed: [u8; 32],
    /// Number of deterministic `ValueTree::simplify` shrink steps applied after tree generation.
    pub shrink_steps: u32,
}

/// Closed replayable key-slot sample spanning secret-wrapped material, non-secret `PublicUnscoped` material, and seeded malformed encapsulated keys.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KdfContractKeySample {
    /// Valid or out-of-bound secret key material held inside [`KdfSecretKeySample`].
    SecretMaterial(KdfSecretKeySample),
    /// Non-secret `PublicUnscoped` single-use wrapper refusal sample.
    PublicSingleUse(KdfPublicSingleUseKeySample),
    /// Deterministic seeded malformed encapsulated-key product refusal sample.
    SeededMalformedEncapsulatedKey(KdfSeededMalformedKeySample),
}

/// Replayable `Fresh` KDF contract sample bundling primary key, optional secondary key, and public/structured derivation context.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfContractFreshSample {
    /// Mandatory primary key-slot sample.
    pub primary_key: KdfContractKeySample,
    /// Optional secondary key-slot sample (`Some` on dual-PRF combining or unexpected-secondary refusal cases).
    pub secondary_key: Option<KdfContractKeySample>,
    /// Public or structured derivation-context carrier with metadata-only `Debug`/`Display`.
    pub derivation_context: KdfContextInput,
}

/// Closed replayable invocation-envelope sample mirroring [`crate::port::KdfInvocationEnvelope`] without dummy key or context fields on `ResumeByKey`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KdfContractEnvelopeSample {
    /// Fresh invocation carrying boxed key-slot and derivation-context samples.
    Fresh(Box<KdfContractFreshSample>),
    /// Key-only resume invocation carrying zero key or context samples.
    ResumeByKey,
}

/// Replayable secret-safe KDF contract invocation sample pairing stage plan parameters, idempotency key, and envelope sample.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfContractInvocationSample {
    /// Validated stage operation mode, domain profile, customization policy, output width, and target output form.
    pub plan_params: KdfPlanParams,
    /// Per-call stage or inner-call idempotency correlation key.
    pub stage_key: StageIdempotencyKey,
    /// Fresh or key-only resume invocation envelope sample.
    pub envelope: KdfContractEnvelopeSample,
}

/// Persisted or shrunk secret-safe KDF contract regression fixture replayed ahead of seeded `proptest` generation.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfContractRegressionCase {
    /// Non-secret diagnostic label identifying the regression check or fixture origin.
    pub case_label: String,
    /// Replayable secret-safe invocation sample.
    pub sample: KdfContractInvocationSample,
}

/// Named boxed `proptest` strategy emitting [`KdfKeyInput`] instances for a validated [`KdfKeyInputFormDescriptor`].
#[cfg(any(test, feature = "test-support"))]
pub type KdfKeyInputStrategy = BoxedStrategy<KdfKeyInput>;

/// Two-arm form-validation return alias for `arb_kdf_key_input_for_form`.
#[cfg(any(test, feature = "test-support"))]
pub type KdfKeyInputStrategyReturn = Result<KdfKeyInputStrategy, KdfDeclarationError>;

/// Named boxed `proptest` strategy emitting [`KdfContextInput`] instances for a validated [`crate::declaration::KdfContextFormDescriptor`].
#[cfg(any(test, feature = "test-support"))]
pub type KdfContextInputStrategy = BoxedStrategy<KdfContextInput>;

/// Two-arm form- and bound-validation return alias for `arb_kdf_context_input_for_form`.
#[cfg(any(test, feature = "test-support"))]
pub type KdfContextInputStrategyReturn = Result<KdfContextInputStrategy, KdfDeclarationError>;

/// Named boxed `proptest` strategy emitting [`KdfOutput`] instances for a validated [`crate::declaration::KdfOutputFormDescriptor`].
#[cfg(any(test, feature = "test-support"))]
pub type KdfOutputStrategy = BoxedStrategy<KdfOutput>;

/// Two-arm form-validation return alias for `arb_kdf_output_for_form`.
#[cfg(any(test, feature = "test-support"))]
pub type KdfOutputStrategyReturn = Result<KdfOutputStrategy, KdfDeclarationError>;

/// Named boxed `proptest` strategy emitting replayable [`KdfContractInvocationSample`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type KdfInvocationSampleStrategy = BoxedStrategy<KdfContractInvocationSample>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalCounterReturn = Result<usize, KdfContractRunnerError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalUnitRunnerReturn = Result<(), KdfContractRunnerError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalKeyInputBuildReturn = Option<KdfKeyInput>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalPayloadBuildReturn = Option<KdfPayload>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalByteVecStrategy = BoxedStrategy<Vec<u8>>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub(super) struct InternalContextWithDigest {
    pub(super) derivation_context: KdfContextInput,
    pub(super) shared_digest: Option<ParameterSetDigest>,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalContextWithDigestStrategy = BoxedStrategy<InternalContextWithDigest>;

#[cfg(any(test, feature = "test-support"))]
pub(super) struct InternalBoundarySampleSuite {
    pub(super) exact_bound_accepted: Vec<KdfContractInvocationSample>,
    pub(super) outside_bound_refused: Vec<KdfContractInvocationSample>,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalValidatedKeyReturn = Result<SecretWrapper, KdfContractRunnerError>;

#[cfg(test)]
pub(super) struct InternalBorrowedKeyMaterial {
    pub(super) bytes: Vec<u8>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
}

#[cfg(test)]
pub(super) type InternalBorrowedKeyReturn = Option<InternalBorrowedKeyMaterial>;
