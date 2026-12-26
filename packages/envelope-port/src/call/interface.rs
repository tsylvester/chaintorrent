//! Four-slot `envelope-port` family call aliases, ordered member map, stage parameters, move-only invocation payload, and boundary input/output sums for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{EnvelopeIdentifier, EnvelopeStagePlanParams};
use crate::error::EnvelopeError;
use crate::port::{
    EnvelopeGenerateKeysInput, EnvelopeGenerateKeysOutput, EnvelopeUnwrapInput,
    EnvelopeUnwrapOutput, EnvelopeVerifyPopInput, EnvelopeVerifyPopOutput, EnvelopeWrapInput,
    EnvelopeWrapOutput, IEnvelopePort,
};

/// Dynamically dispatchable `Send + Sync` handle to a constructed [`IEnvelopePort`] concrete member.
pub type EnvelopePortHandle = Arc<dyn IEnvelopePort>;

/// Deterministic ascending member registry keyed by [`EnvelopeIdentifier`] with zero `HashMap` or `HashSet` usage (`CR-04`, `IW-05`).
pub type EnvelopeMemberMap = BTreeMap<EnvelopeIdentifier, EnvelopePortHandle>;

/// Direct two-arm family call return type yielding [`EnvelopeCallOutput`] or [`EnvelopeError`] with zero per-function wrapper (`CR-04`, `IW-05`).
pub type EnvelopeCallReturn = Result<EnvelopeCallOutput, EnvelopeError>;

/// Named heap-allocated `Send` future returned by [`super::call_envelope`].
pub type EnvelopeCallFuture<'a> = Pin<Box<dyn Future<Output = EnvelopeCallReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature for [`super::call_envelope`].
pub type CallEnvelopeFn = for<'a> fn(
    &'a EnvelopeCallDeps,
    EnvelopeCallParams,
    EnvelopeCallPayload,
) -> EnvelopeCallFuture<'a>;

/// Collaborator holder for [`super::call_envelope`] storing constructed [`IEnvelopePort`] handles in deterministic [`BTreeMap`] order (`CR-04`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v3, IW-05@v3, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY, BRANCH-CLOSED-SET-ORDER
/// // Contract: EnvelopeCallDeps formats only canonical EnvelopeIdentifier::name() spellings in ascending BTreeMap order without requiring IEnvelopePort: Debug or exposing concrete type names, and EnvelopeCallParams orders deterministically by identifier then plan_params.
/// // Arrange: a private non-Debug IEnvelopePort struct SecretBearingConcretePort registered under MlKem1024 and MlweCat5, plus reversed EnvelopeCallParams values.
/// // Act: format EnvelopeCallDeps via Debug and collect reversed EnvelopeCallParams into BTreeSet.
/// // Assert: Debug text lists ["mlwe_cat5", "ml_kem_1024"] in ascending EnvelopeIdentifier order while omitting "SecretBearingConcretePort", and BTreeSet orders EnvelopeCallParams by identifier then plan_params.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::ready;
/// use std::sync::Arc;
///
/// use envelope_port::call::{EnvelopeCallDeps, EnvelopeCallParams, EnvelopeMemberMap};
/// use envelope_port::declaration::{
///     EnvelopeIdentifier, EnvelopeOperation, EnvelopeStagePlanParams,
///     PairwiseGenerateKeysPlanParams, PairwiseHpkeKemId, RecipientGenerateKeysPlanParams,
/// };
/// use envelope_port::error::{
///     EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
///     EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs,
/// };
/// use envelope_port::port::{
///     EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
///     EnvelopeUnwrapCallFuture, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
///     EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
///     EnvelopeWrapCallFuture, EnvelopeWrapParams, EnvelopeWrapPayload, IEnvelopePort,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
///
/// struct SecretBearingConcretePort;
///
/// impl SecretBearingConcretePort {
///     fn refusal(operation: EnvelopeOperation) -> EnvelopeError {
///         EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
///             cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
///                 reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation },
///             },
///             unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
///         })
///     }
/// }
///
/// impl IEnvelopePort for SecretBearingConcretePort {
///     fn generate_keys<'a>(
///         &'a self,
///         _params: EnvelopeGenerateKeysParams,
///         _payload: EnvelopeGenerateKeysPayload,
///     ) -> EnvelopeGenerateKeysCallFuture<'a> {
///         Box::pin(ready(Err(Self::refusal(EnvelopeOperation::GenerateKeys))))
///     }
///
///     fn verify_pop<'a>(
///         &'a self,
///         _params: EnvelopeVerifyPopParams,
///         _payload: EnvelopeVerifyPopPayload,
///     ) -> EnvelopeVerifyPopCallFuture<'a> {
///         Box::pin(ready(Err(Self::refusal(EnvelopeOperation::VerifyPop))))
///     }
///
///     fn wrap<'a>(
///         &'a self,
///         _params: EnvelopeWrapParams,
///         _payload: EnvelopeWrapPayload,
///     ) -> EnvelopeWrapCallFuture<'a> {
///         Box::pin(ready(Err(Self::refusal(EnvelopeOperation::Wrap))))
///     }
///
///     fn unwrap<'a>(
///         &'a self,
///         _params: EnvelopeUnwrapParams,
///         _payload: EnvelopeUnwrapPayload,
///     ) -> EnvelopeUnwrapCallFuture<'a> {
///         Box::pin(ready(Err(Self::refusal(EnvelopeOperation::Unwrap))))
///     }
/// }
///
/// // Arrange
/// let mut members: EnvelopeMemberMap = BTreeMap::new();
/// members.insert(EnvelopeIdentifier::MlKem1024, Arc::new(SecretBearingConcretePort));
/// members.insert(EnvelopeIdentifier::MlweCat5, Arc::new(SecretBearingConcretePort));
/// let deps = EnvelopeCallDeps { members };
///
/// let p_cat5_evm = EnvelopeCallParams {
///     identifier: EnvelopeIdentifier::MlweCat5,
///     plan_params: EnvelopeStagePlanParams::RecipientGenerateKeys(
///         RecipientGenerateKeysPlanParams {
///             chain_forms: SuiteChainFormsIdentifier::Evm,
///             signer_commitment_form:
///                 HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         },
///     ),
/// };
/// let p_cat5_pq = EnvelopeCallParams {
///     identifier: EnvelopeIdentifier::MlweCat5,
///     plan_params: EnvelopeStagePlanParams::RecipientGenerateKeys(
///         RecipientGenerateKeysPlanParams {
///             chain_forms: SuiteChainFormsIdentifier::ChainPq,
///             signer_commitment_form:
///                 HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         },
///     ),
/// };
/// let p_pairwise = EnvelopeCallParams {
///     identifier: EnvelopeIdentifier::MlKem1024,
///     plan_params: EnvelopeStagePlanParams::PairwiseGenerateKeys(
///         PairwiseGenerateKeysPlanParams {
///             hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///         },
///     ),
/// };
///
/// // Act
/// let debug_text = format!("{deps:?}");
/// let ordered: Vec<EnvelopeCallParams> = [p_pairwise, p_cat5_pq, p_cat5_evm]
///     .into_iter()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(debug_text, "EnvelopeCallDeps { members: [\"mlwe_cat5\", \"ml_kem_1024\"] }");
/// assert!(!debug_text.contains("SecretBearingConcretePort"));
/// assert_eq!(ordered, vec![p_cat5_evm, p_cat5_pq, p_pairwise]);
/// ```
#[derive(Clone)]
pub struct EnvelopeCallDeps {
    /// Registered `envelope-port` concrete members keyed in ascending [`EnvelopeIdentifier`] order.
    pub members: EnvelopeMemberMap,
}

/// Stage call parameters pairing the selected [`EnvelopeIdentifier`] with pre-run [`EnvelopeStagePlanParams`] (`CR-04`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeCallParams {
    /// Selected `envelope-port` concrete member identifier.
    pub identifier: EnvelopeIdentifier,
    /// Pre-run stage plan parameters admitted by DAG fold composition.
    pub plan_params: EnvelopeStagePlanParams,
}

/// Move-only closed family-call input sum uniting all four cohesive [`IEnvelopePort`] operation inputs (`CR-04`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v3, IW-05@v3, BRANCH-CALL-INPUT-AND-OUTPUT-PROJECTIONS, BRANCH-CALL-EXTRACT-UNCONSUMED-WRAP-COINS
/// // Contract: EnvelopeCallInput projects operation, channel_role, and EnvelopeInputForms by shared reference without consuming single-use WrapCoinsProduct, and into_unconsumed_single_use_inputs recovers WrapCoinsProduct by move on Wrap while returning empty on non-Wrap invocations.
/// // Arrange: a Q17g pairwise Wrap EnvelopeCallInput carrying MlKem1024PairwiseSecretSync WrapCoinsProduct and a ResumeByKey EnvelopeCallInvocation.
/// // Act: inspect operation, channel_role, and input_forms on the borrowed Wrap input, then extract unconsumed single-use inputs by move from both invocations.
/// // Assert: operation is Wrap, channel_role is PairwiseDevicePairing, input_forms equals the whole expected PairwiseWrapInputForms bundle carrying MlKem1024PairwiseSecretSync, Wrap recovery yields Some(WrapCoinsProduct), and ResumeByKey recovery yields None.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use envelope_port::call::{EnvelopeCallInput, EnvelopeCallInvocation};
/// use envelope_port::declaration::{
///     EnvelopeChannelRole, EnvelopeInputForms, EnvelopeOperation,
///     MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, PairwiseWrapInputForms,
/// };
/// use envelope_port::port::{EnvelopeWrapInput, PairwiseWrapInput};
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
///     EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView,
///     FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES, FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
///     MlKem1024PairwisePublicKeyView, MlKem1024PairwiseWrapCoinsView, WrapCoinsFormDescriptor,
///     WrapCoinsProduct, WrapCoinsProductConstructorParams, WrapCoinsView,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let root_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0xBD_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let reader_anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0xAC_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let pairwise_pk = EnvelopePublicKeyProduct::try_new(
///     EnvelopePublicKeyProductConstructorParams {
///         form_descriptor: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///         view: EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
///             MlKem1024PairwisePublicKeyView {
///                 reader_pq_key_commitment: reader_anchor.clone(),
///                 encapsulation_key_ek: vec![
///                     0x01_u8;
///                     FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES
///                 ],
///             },
///         ),
///     },
/// )?;
/// let secrets = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
///         declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
///     },
///     secret_bytes: vec![0x55_u8; MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES],
/// })?;
/// let wrap_coins = WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///     form_descriptor: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///     view: WrapCoinsView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView {
///         transcript_digest: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///         hedged_mlkem_coin_m: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///                 declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
///             },
///             secret_bytes: vec![0x99_u8; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES],
///         })?,
///     }),
/// })?;
/// let wrap_input = EnvelopeCallInput::Wrap(Box::new(EnvelopeWrapInput::PairwiseDevicePairing(
///     PairwiseWrapInput {
///         recipient_public_key: pairwise_pk,
///         root_pq_anchor: root_anchor,
///         reader_pq_anchor: reader_anchor,
///         pairwise_secrets_payload: secrets,
///         wrap_coins,
///     },
/// )));
/// let resume_invocation = EnvelopeCallInvocation::ResumeByKey;
///
/// // Act
/// let op = wrap_input.operation();
/// let role = wrap_input.channel_role();
/// let forms = wrap_input.input_forms();
/// let recovered_wrap = wrap_input.into_unconsumed_single_use_inputs().into_wrap_coins();
/// let recovered_resume = resume_invocation.into_unconsumed_single_use_inputs().into_wrap_coins();
///
/// // Assert
/// assert_eq!(op, EnvelopeOperation::Wrap);
/// assert_eq!(role, EnvelopeChannelRole::PairwiseDevicePairing);
/// assert_eq!(
///     forms,
///     EnvelopeInputForms::PairwiseWrap(PairwiseWrapInputForms {
///         recipient_public_key_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///         root_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         reader_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         pairwise_secrets_form: SecretFormDescriptor::RecipientEnvelopeSecret {
///             declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
///         },
///         wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///     })
/// );
/// assert_eq!(
///     recovered_wrap.as_ref().map(WrapCoinsProduct::form_descriptor),
///     Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync)
/// );
/// assert!(recovered_resume.is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeCallInput {
    /// Recipient or `Q17g` pairwise key-pair generation input.
    GenerateKeys(EnvelopeGenerateKeysInput),
    /// Recipient registration PoP or `Q17g` pairwise device-binding verification input.
    VerifyPop(EnvelopeVerifyPopInput),
    /// Move-only boxed recipient bearer-credential or `Q17g` pairwise secret-sync wrapping input carrying single-use `WrapCoinsProduct`.
    Wrap(Box<EnvelopeWrapInput>),
    /// Recipient bearer-credential or `Q17g` pairwise secret-sync unwrapping input.
    Unwrap(EnvelopeUnwrapInput),
}

/// Move-only uniform stage invocation envelope for [`super::call_envelope`] (`CR-04`, `IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeCallInvocation {
    /// Fresh stage invocation moving boxed [`EnvelopeCallInput`] into the selected concrete member.
    Fresh(Box<EnvelopeCallInput>),
    /// Key-only idempotency resume probe (forwarded to the selected member and refused pre-effect as `UnsupportedKeyOnlyResume`).
    ResumeByKey,
}

/// Move-only four-slot payload for [`super::call_envelope`] pairing [`StageIdempotencyKey`] with [`EnvelopeCallInvocation`] (`CR-04`, `IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EnvelopeCallPayload {
    /// Stage execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh operation input or key-only resume invocation.
    pub invocation: EnvelopeCallInvocation,
}

/// Closed family-call output sum uniting all four cohesive [`IEnvelopePort`] operation outputs (`CR-04`, `IW-05`).
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum EnvelopeCallOutput {
    /// Generated recipient or `Q17g` pairwise key-pair (and recipient registration PoP) output.
    GenerateKeys(EnvelopeGenerateKeysOutput),
    /// Verified recipient registration or `Q17g` pairwise device-binding witness output.
    VerifyPop(EnvelopeVerifyPopOutput),
    /// Wrapped recipient credential or `Q17g` pairwise secret-sync envelope and single-use commit receipt.
    Wrap(EnvelopeWrapOutput),
    /// Unwrapped `MemoryOnly` recipient credential or `CustodyProtected` `Q17g` pairwise secret bundle.
    Unwrap(EnvelopeUnwrapOutput),
}

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK, EnvelopeAcceptedGenerateKeysFixtureStrategy,
    EnvelopeAcceptedStageFixture, EnvelopeCallInputStrategy, EnvelopeConsumerContractCheck,
    EnvelopeConsumerContractDeps, EnvelopeConsumerContractError, EnvelopeConsumerContractFn,
    EnvelopeConsumerContractParams, EnvelopeConsumerContractPayload,
    EnvelopeConsumerContractReturn, EnvelopeConsumerContractSuccessReturn,
    EnvelopeConsumerRegressionCase, EnvelopeConsumerRegressionSample, EnvelopeMalformedCallCase,
    EnvelopeMalformedCallCaseStrategy, EnvelopeOutputConformanceFailure,
    EnvelopeProducerContractCheck, EnvelopeProducerContractDeps, EnvelopeProducerContractError,
    EnvelopeProducerContractFn, EnvelopeProducerContractParams, EnvelopeProducerContractPayload,
    EnvelopeProducerContractReturn, EnvelopeProducerContractSuccessReturn,
    EnvelopeProducerRegressionCase, EnvelopeStagePlanParamsStrategy, EnvelopeUnacceptedCallCase,
    EnvelopeUnacceptedCallCaseStrategy, MAX_CONTRACT_FUTURE_POLLS,
    MAX_GENERATED_CONTRACT_CASES_PER_CHECK, SecretWrapperStrategy,
};
