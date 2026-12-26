//! Collaborator-map, function-signature, parameter, invocation-envelope, and payload boundary types for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{KemIdentifier, KemStagePlanParams};
use crate::port::{IKemPort, KemPortCallFuture, KemPortInput};

#[cfg(test)]
pub(super) use super::interface_test_support::TestSendFuture;
#[cfg(any(test, feature = "test-support"))]
pub(super) use super::interface_test_support::{
    ConsumerCaseReturn, ConsumerShrinkFailure, ConsumerStepOutcomeReturn,
    DecodedDeploymentBytesReturn, DirectMemberInvokeReturn, EncodedCapsuleWithView,
    PreDecodeAcceptReturn, ProducerCaseReturn, ProducerExpectedOutputsReturn, ProducerInvokeReturn,
    ProducerSetupAndIssueReturn, ProducerShrinkFailure, ProducerStepOutcomeReturn,
    ProducerUnitStepReturn, SampledStepPair, SampledStepValue, SetupAndIssueArtifacts,
    SingleUseFormAndScope, ValidEncapsulateStepReturn, ValidIssueStepReturn,
    ValidReissueStepReturn, ValidSetupStepReturn, ValidUnitStepReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_test_support::{
    DeterministicTestKemMember, KemConsumerContractCheck, KemConsumerContractDeps,
    KemConsumerContractError, KemConsumerContractFn, KemConsumerContractFuture,
    KemConsumerContractParams, KemConsumerContractPayload, KemConsumerContractReturn,
    KemConsumerContractSuccessReturn, KemContractCaseKind, KemContractRegressionCase,
    KemProducerContractCheck, KemProducerContractDeps, KemProducerContractError,
    KemProducerContractFn, KemProducerContractFuture, KemProducerContractParams,
    KemProducerContractPayload, KemProducerContractReturn, KemProducerContractSuccessReturn,
    TestKemFaultMode,
};

/// Dynamically dispatched thread-safe `kem-port` member handle (`Arc<dyn IKemPort>`).
pub type KemPortMember = Arc<dyn IKemPort>;

/// Deterministic member table keyed in ascending [`KemIdentifier`] `Ord` and `wire_code` order (`BTreeMap<KemIdentifier, KemPortMember>`).
pub type KemMemberMap = BTreeMap<KemIdentifier, KemPortMember>;

/// Unified four-slot `kem-port` family call function signature for [`super::call_kem`].
pub type KemCallFn =
    for<'a> fn(&'a KemCallDeps, KemCallParams, KemCallPayload) -> KemPortCallFuture<'a>;

/// Collaborator table for [`super::call_kem`] holding solely the constructed [`IKemPort`] members wired for dispatch (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08@v3, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY
/// // Contract: KemCallDeps formats only registered KemIdentifier canonical snake-case names in ascending BTreeMap order without requiring Debug on dyn IKemPort.
/// // Arrange: insert Bb1Bn254Arkworks and C12MpCat5 IKemPort members into KemCallDeps out of declaration order, where the implementing struct carries private non-Debug state.
/// // Act: format KemCallDeps through std::fmt::Debug.
/// // Assert: rendered Debug output lists ["c12_mp_cat5", "bb1_bn254_arkworks"] in ascending Ord order and omits any member state.
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
/// use kem_port::call::{KemCallDeps, KemPortMember};
/// use kem_port::declaration::{KemIdentifier, KemOperation};
/// use kem_port::error::KemError;
/// use kem_port::port::{
///     IKemPort, KemDecapsulateCallFuture, KemDecapsulateParams, KemDecapsulatePayload,
///     KemEncapsulateCallFuture, KemEncapsulateParams, KemEncapsulatePayload, KemIssueCallFuture,
///     KemIssueParams, KemIssuePayload, KemReissueCallFuture, KemReissueParams, KemReissuePayload,
///     KemSetupCallFuture, KemSetupParams, KemSetupPayload,
/// };
///
/// struct OpaqueKemMember {
///     _secret_tag: &'static str,
/// }
///
/// impl IKemPort for OpaqueKemMember {
///     fn setup<'a>(&'a self, _p: KemSetupParams, _pl: KemSetupPayload) -> KemSetupCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Setup,
///             None,
///             None,
///         ))))
///     }
///     fn issue<'a>(&'a self, _p: KemIssueParams, _pl: KemIssuePayload) -> KemIssueCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Issue,
///             None,
///             None,
///         ))))
///     }
///     fn reissue<'a>(&'a self, _p: KemReissueParams, _pl: KemReissuePayload) -> KemReissueCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Reissue,
///             None,
///             None,
///         ))))
///     }
///     fn encapsulate<'a>(&'a self, _p: KemEncapsulateParams, _pl: KemEncapsulatePayload) -> KemEncapsulateCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Encapsulate,
///             None,
///             None,
///         ))))
///     }
///     fn decapsulate<'a>(&'a self, _p: KemDecapsulateParams, _pl: KemDecapsulatePayload) -> KemDecapsulateCallFuture<'a> {
///         Box::pin(std::future::ready(Err(KemError::from_receipt_form_refusal(
///             KemOperation::Decapsulate,
///             None,
///             None,
///         ))))
///     }
/// }
///
/// // Arrange
/// let mut members = BTreeMap::new();
/// let bn254: KemPortMember = Arc::new(OpaqueKemMember { _secret_tag: "INTERNAL_DO_NOT_RENDER" });
/// let cat5: KemPortMember = Arc::new(OpaqueKemMember { _secret_tag: "INTERNAL_DO_NOT_RENDER" });
/// members.insert(KemIdentifier::Bb1Bn254Arkworks, bn254);
/// members.insert(KemIdentifier::C12MpCat5, cat5);
/// let deps = KemCallDeps { members };
///
/// // Act
/// let rendered = format!("{deps:?}");
///
/// // Assert
/// assert_eq!(
///     rendered,
///     "KemCallDeps { members: [\"c12_mp_cat5\", \"bb1_bn254_arkworks\"] }"
/// );
/// assert!(!rendered.contains("INTERNAL_DO_NOT_RENDER"));
/// ```
#[derive(Clone)]
pub struct KemCallDeps {
    /// Deterministic ordered map of constructed `kem-port` members keyed by [`KemIdentifier`].
    pub members: KemMemberMap,
}

/// Control parameters for [`super::call_kem`] pairing the selected [`KemIdentifier`] with stage-level [`KemStagePlanParams`] (`CD-08`, `CR-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemCallParams {
    /// Selected plan-admitted `kem-port` member identifier.
    pub identifier: KemIdentifier,
    /// Stage operation, identity scope, and optional delivery purpose evaluated by pre-dispatch acceptance.
    pub plan_params: KemStagePlanParams,
}

/// Move-only invocation envelope for [`super::call_kem`], omitting a key-only resume arm because every `kem-port` member is pure in-process with zero durable idempotency-store custody (`!Clone`, `!Copy`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08@v3, CR-08@v3, BRANCH-ENVELOPE-OPERATION-AND-INPUT-SLOT-PROJECTIONS, BRANCH-ENVELOPE-EXTRACT-SINGLE-USE-PRESENT, BRANCH-ENVELOPE-EXTRACT-SINGLE-USE-NONE
/// // Contract: KemInvocationEnvelope projects operation and input slot form descriptors without consuming inner wrappers, extracts single-use inputs by move on Issue/Reissue, and returns None on Setup.
/// // Arrange: one Setup KemInvocationEnvelope and one Issue KemInvocationEnvelope carrying a BonehBoyenBls12_381Asset IssuanceSecretProduct.
/// // Act: inspect operation() and input_slot_forms(), then call into_unconsumed_single_use() on both envelopes.
/// // Assert: Setup projects KemOperation::Setup, KemInputSlotForms::Setup, and None; Issue projects KemOperation::Issue, BonehBoyenBls12_381Asset slot forms, and Some(KemUnconsumedInput::IssuanceSecret).
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use kem_port::call::KemInvocationEnvelope;
/// use kem_port::declaration::{KemIdentityBindingForm, KemInputSlotForms, KemOperation};
/// use kem_port::error::KemSingleUseProductKind;
/// use kem_port::port::{
///     KemAssetIdentityBinding, KemIdentityBinding, KemIssueInput, KemPortInput, KemSetupInput,
///     KemSetupSeedSource,
/// };
/// use protocol_products::credential_forms::{
///     BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
///     BonehBoyenBls12_381ParameterSetMaterialView, BonehBoyenIssuanceSecretMaterialView,
///     EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES, IssuanceSecretFormDescriptor,
///     IssuanceSecretProduct, IssuanceSecretProductConstructorParams, IssuanceSecretView,
///     PAIRING_SCALAR_BYTES, ParameterSetFormDescriptor, ParameterSetProduct,
///     ParameterSetProductConstructorParams, ParameterSetView,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
///
/// // Arrange
/// let setup_env = KemInvocationEnvelope::Fresh(KemPortInput::Setup(KemSetupInput {
///     seed_source: KemSetupSeedSource::FreshEntropy,
/// }));
/// let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let mut g1 = [0_u8; BLS12_381_EIP2537_G1_BYTES];
/// for word in g1.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
///     word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x41);
/// }
/// let mut g2 = [0_u8; BLS12_381_EIP2537_G2_BYTES];
/// for word in g2.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
///     word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x52);
/// }
/// let parameter_set = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
///     form_descriptor: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
///     view: ParameterSetView::BonehBoyenBls12_381Asset(
///         BonehBoyenBls12_381ParameterSetMaterialView {
///             parameter_set_digest: digest.clone(),
///             g1,
///             u0: g1,
///             u1: g1,
///             g2,
///             hpub: g2,
///         },
///     ),
/// })?;
/// let alpha = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::IssuanceSecret {
///         declared_byte_length: PAIRING_SCALAR_BYTES,
///     },
///     secret_bytes: vec![0x7A_u8; PAIRING_SCALAR_BYTES],
/// })?;
/// let issuance_secret = IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
///     form_descriptor: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
///     view: IssuanceSecretView::BonehBoyenBls12_381Asset(BonehBoyenIssuanceSecretMaterialView {
///         parameter_set_digest: digest,
///         master_scalar_alpha: alpha,
///     }),
/// })?;
/// let issue_env = KemInvocationEnvelope::Fresh(KemPortInput::Issue(KemIssueInput {
///     parameter_set,
///     issuance_secret,
///     identity_binding: KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
///         deployment_id,
///     }),
/// }));
///
/// // Act
/// let setup_op = setup_env.operation();
/// let setup_forms = setup_env.input_slot_forms();
/// let setup_extracted = setup_env.into_unconsumed_single_use();
/// let issue_op = issue_env.operation();
/// let issue_forms = issue_env.input_slot_forms();
/// let issue_extracted = issue_env
///     .into_unconsumed_single_use()
///     .ok_or("Issue envelope must yield unconsumed IssuanceSecret")?;
///
/// // Assert
/// assert_eq!(setup_op, KemOperation::Setup);
/// assert_eq!(setup_forms, KemInputSlotForms::Setup);
/// assert!(setup_extracted.is_none());
/// assert_eq!(issue_op, KemOperation::Issue);
/// assert_eq!(
///     issue_forms,
///     KemInputSlotForms::Issue {
///         parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
///         issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
///         identity_binding: KemIdentityBindingForm::AssetDeployment {
///             deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         },
///     }
/// );
/// assert_eq!(issue_extracted.kind(), KemSingleUseProductKind::IssuanceSecret);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub enum KemInvocationEnvelope {
    /// Fresh move-only five-operation `kem-port` input object.
    Fresh(KemPortInput),
}

/// Move-only execution payload for [`super::call_kem`] pairing per-run [`StageIdempotencyKey`] context with [`KemInvocationEnvelope`] (`!Clone`, `!Copy`).
#[derive(Debug)]
pub struct KemCallPayload {
    /// Deterministic stage idempotency key forwarded into the dispatched member call.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only invocation envelope holding the fresh `kem-port` input products.
    pub envelope: KemInvocationEnvelope,
}
