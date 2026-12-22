//! Dynamically dispatchable [`IIdentityStagePort`] trait for [`super`].

use crate::declaration::{IdentityStagePayload, IdentityStagePortParams};

use super::interface_types::IdentityStageCallFuture;
#[cfg(doc)]
use super::interface_types::IdentityStageCallReturn;

/// Cohesive, concrete-independent, dynamically dispatchable (`dyn`-compatible) port trait for the in-process `identity-stage-port` family covering identity binding, envelope-key registration, `ML-DSA-87` `pq_key_commitment` rotation (`X33`), `Q17g` reader-pairing coordination, device admission, rescoping, and revocation, revoked-device local purge (`EC-04`), in-place custody upgrade, identity recovery, and authority rotation across `Fresh` and `ResumeByKey` envelopes.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, X33
/// // Contract: Box<dyn IIdentityStagePort> is Send + Sync object-safe and dispatches all 11 identity-stage operations over Fresh envelopes as well as key-only ResumeByKey resumption through one cohesive invoke method while failing closed on mismatched operations with intact SignedIntent move recovery.
/// // Arrange: an in-memory IIdentityStagePort implementer boxed as Box<dyn IIdentityStagePort>, valid Fresh inputs for BindIdentity, RegisterEnvelopeKeys, RotatePqKeyCommitment, CoordinateQ17gPairing, AdmitDevice, RescopeDevice, RevokeDevice, PurgeRevokedDeviceLocalState, UpgradeCustodyInPlace, RecoverIdentity, and RotateAuthority, one ResumeByKey invocation, and one mismatched-operation Fresh request.
/// // Act: assert Send + Sync on Box<dyn IIdentityStagePort> and dyn IIdentityStagePort, dispatch all 11 Fresh operations, ResumeByKey, and the mismatched Fresh request through Box<dyn IIdentityStagePort>, and poll each returned IdentityStageCallFuture to completion.
/// // Assert: every Fresh operation returns the exact matching IdentityStageOutputFormDescriptor, ResumeByKey returns the settled output without re-supplying single-use wrappers, and the mismatched Fresh request fails closed with ValueRefusal ReceiptFormRefusal carrying the unconsumed SignedIntentProduct intact.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Mutex;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
///     build_execution_stage_idempotency_key,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
///     build_secret_wrapper,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
///     SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
/// };
/// use identity_stage_port::declaration::{
///     AdmitDevicePlanParams, BindIdentityFreshInput, BindIdentityPlanParams, BoundIdentityOutput,
///     CoordinateQ17gPairingFreshInput, CoordinateQ17gPairingFreshInputConstructorParams,
///     CoordinateQ17gPairingPlanParams, DeviceMutationFreshInput, DeviceRegistryMutationOutput,
///     IdentityCustodyCapability, IdentityDevicePermission, IdentityDeviceRole,
///     IdentityLocalPurgeTarget, IdentityRecoveryMode, IdentitySigningOrigin,
///     IdentityStageFieldInheritance, IdentityStageFreshInput, IdentityStageInputSlot,
///     IdentityStageInvocationEnvelope, IdentityStageOperationKind, IdentityStageOperationPlanParams,
///     IdentityStageOutput, IdentityStageOutputField, IdentityStageOutputFormBundle,
///     IdentityStageOutputFormBundleConstructorParams, IdentityStageOutputFormDescriptor,
///     IdentityStagePayload, IdentityStagePlanParameters,
///     IdentityStagePlanParametersConstructorParams, IdentityStagePortParams,
///     IdentityStageUnconsumedInputs, IdentitySubmissionMode, MIN_CUSTODY_ADAPTER_VERSION,
///     PairedReaderEnvelopeSyncOutput, PairedReaderEnvelopeSyncOutputConstructorParams,
///     PurgeRevokedDeviceFreshInput, PurgeRevokedDeviceFreshInputConstructorParams,
///     PurgeRevokedDevicePlanParams, PurgedRevokedDeviceOutput,
///     PurgedRevokedDeviceOutputConstructorParams, Q17gPairingChannelMode,
///     RecoverIdentityFreshInput, RecoverIdentityPlanParams, RecoveredIdentityOutput,
///     RegisterEnvelopeKeysFreshInput, RegisterEnvelopeKeysPlanParams,
///     RegisteredEnvelopeKeysOutput, RescopeDevicePlanParams, RevokeDevicePlanParams,
///     RevokedDeviceOutput, RotateAuthorityFreshInput, RotateAuthorityFreshInputConstructorParams,
///     RotateAuthorityPlanParams, RotatePqKeyCommitmentFreshInput, RotatePqKeyCommitmentPlanParams,
///     RotatedAuthorityOutput, RotatedAuthorityOutputConstructorParams,
///     RotatedPqKeyCommitmentOutput, UpgradeCustodyInPlaceFreshInput,
///     UpgradeCustodyInPlaceFreshInputConstructorParams, UpgradeCustodyInPlacePlanParams,
///     UpgradedCustodyOutput, UpgradedCustodyOutputConstructorParams,
/// };
/// use identity_stage_port::error::{
///     IdentityStageError, IdentityStageFailedCapability, IdentityStagePreEffectRefusalDetail,
///     IdentityStagePreEffectRefusalParams, IdentityStageSettledOrInFlightRefusalDetail,
///     IdentityStageSettledOrInFlightRefusalParams,
/// };
/// use identity_stage_port::port::{
///     IIdentityStagePort, IdentityStageCallFuture, IdentityStageCallReturn,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementConstructorParamsOverrides, DeploymentAuthorityPosture,
///     SuiteChainFormsIdentifier, build_compatibility_statement_product,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
///     DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
///     EvmBytes20PrincipalViewOverrides, ParameterSetDigestConstructorParamsOverrides,
///     PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
///     SettlementTierIdentifier, build_compatibility_suite_id, build_deployment_id,
///     build_evm_bytes20_principal_view, build_parameter_set_digest, build_principal_id,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeAlgebraIdentifier, EnvelopeProductConstructorParamsOverrides,
///     EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
///     EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
///     EnvelopeSecretKeyProductConstructorParamsOverrides, PopStatementFormDescriptor,
///     PopStatementProductConstructorParamsOverrides, WrapCoinsFormDescriptor,
///     WrapCoinsProductConstructorParamsOverrides, build_envelope_product,
///     build_envelope_public_key_product, build_envelope_secret_key_product,
///     build_pop_statement_product, build_wrap_coins_product,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
///     SignedIntentConstructorParamsOverrides, build_signed_intent_product,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
///     HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
///     build_did_document_anchor, build_handshake_key_commitment, build_pq_key_commitment,
/// };
///
/// struct ExampleIdentityStagePort {
///     settled: Mutex<BTreeMap<ExecutionStageIdempotencyKey, IdentityStageOutput>>,
/// }
///
/// fn make_output_bundle(
///     op: IdentityStageOperationKind,
///     principal_form: PrincipalIdFormDescriptor,
/// ) -> IdentityStageOutputFormBundle {
///     IdentityStageOutputFormBundle::try_new(IdentityStageOutputFormBundleConstructorParams {
///         operation_kind: op,
///         output_form: IdentityStageOutputFormDescriptor::from_operation_kind(op),
///         principal_form,
///         inherited_fields: BTreeSet::from([IdentityStageFieldInheritance {
///             output_field: IdentityStageOutputField::PrincipalForm,
///             inherited_from_slot: IdentityStageInputSlot::Principal,
///         }]),
///     })
///     .expect("valid output form bundle")
/// }
///
/// impl IIdentityStagePort for ExampleIdentityStagePort {
///     fn invoke<'a>(
///         &'a self,
///         params: IdentityStagePortParams,
///         payload: IdentityStagePayload,
///     ) -> IdentityStageCallFuture<'a> {
///         Box::pin(async move {
///             let op = params.plan_params.operation_kind();
///             let principal_form = params.plan_params.expected_principal_form();
///             let input = match payload.envelope {
///                 IdentityStageInvocationEnvelope::ResumeByKey => {
///                     let settled = self.settled.lock().expect("lock").get(&payload.idempotency_key).cloned();
///                     return settled.ok_or_else(|| {
///                         IdentityStageError::settled_or_in_flight_refusal(
///                             IdentityStageSettledOrInFlightRefusalParams {
///                                 detail: IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
///                                 failed_capability: IdentityStageFailedCapability::from_operation_kind(op),
///                             },
///                         )
///                     });
///                 }
///                 IdentityStageInvocationEnvelope::Fresh(input) => *input,
///             };
///             if input.operation_kind() != op {
///                 return Err(IdentityStageError::pre_effect_refusal(
///                     IdentityStagePreEffectRefusalParams {
///                         detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
///                             operation: op,
///                             expected_slot: IdentityStageInputSlot::SignedIntent,
///                         },
///                         unconsumed_inputs: input.into_unconsumed_single_use_inputs(),
///                     },
///                 ));
///             }
///             let output_form_bundle = make_output_bundle(op, principal_form);
///             let output = match input {
///                 IdentityStageFreshInput::BindIdentity(req) => IdentityStageOutput::BoundIdentity(BoundIdentityOutput {
///                     principal: req.principal,
///                     handshake_key_commitment: req.handshake_key_commitment,
///                     pq_key_commitment: req.pq_key_commitment,
///                     did_document_anchor: req.did_document_anchor,
///                     output_form_bundle,
///                 }),
///                 IdentityStageFreshInput::RegisterEnvelopeKeys(req) => IdentityStageOutput::RegisteredEnvelopeKeys(RegisteredEnvelopeKeysOutput {
///                     principal: req.principal,
///                     envelope_public_key: req.envelope_public_key,
///                     output_form_bundle,
///                 }),
///                 IdentityStageFreshInput::RotatePqKeyCommitment(req) => IdentityStageOutput::RotatedPqKeyCommitment(RotatedPqKeyCommitmentOutput {
///                     principal: req.principal,
///                     pq_key_commitment: req.next_pq_key_commitment,
///                     output_form_bundle,
///                 }),
///                 IdentityStageFreshInput::CoordinateQ17gPairing(req) => IdentityStageOutput::PairedReaderEnvelopeSync(
///                     PairedReaderEnvelopeSyncOutput::try_new(PairedReaderEnvelopeSyncOutputConstructorParams {
///                         principal: req.principal().clone(),
///                         pairwise_envelope: build_envelope_product(EnvelopeProductConstructorParamsOverrides {
///                             form_descriptor: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
///                             view: None,
///                         }),
///                         output_form_bundle,
///                     })
///                     .expect("valid pairwise sync output"),
///                 ),
///                 IdentityStageFreshInput::AdmitDevice(req) => IdentityStageOutput::AdmittedDevice(DeviceRegistryMutationOutput {
///                     principal: req.principal,
///                     device_key_commitment: req.device_key_commitment,
///                     target_device_role: IdentityDeviceRole::Reader,
///                     active_permissions: BTreeSet::from([IdentityDevicePermission::GrantAndDelivery]),
///                     output_form_bundle,
///                 }),
///                 IdentityStageFreshInput::RescopeDevice(req) => IdentityStageOutput::RescopedDevice(DeviceRegistryMutationOutput {
///                     principal: req.principal,
///                     device_key_commitment: req.device_key_commitment,
///                     target_device_role: IdentityDeviceRole::Reader,
///                     active_permissions: BTreeSet::from([IdentityDevicePermission::ReadAuthorizationAssertion]),
///                     output_form_bundle,
///                 }),
///                 IdentityStageFreshInput::RevokeDevice(req) => IdentityStageOutput::RevokedDevice(RevokedDeviceOutput {
///                     principal: req.principal,
///                     device_key_commitment: req.device_key_commitment,
///                     revocation_tier: SettlementTierIdentifier::Hard,
///                     output_form_bundle,
///                 }),
///                 IdentityStageFreshInput::PurgeRevokedDeviceLocalState(req) => IdentityStageOutput::PurgedRevokedDevice(
///                     PurgedRevokedDeviceOutput::try_new(PurgedRevokedDeviceOutputConstructorParams {
///                         principal: req.principal().clone(),
///                         device_key_commitment: req.device_key_commitment().clone(),
///                         purged_targets: BTreeSet::from([
///                             IdentityLocalPurgeTarget::PersistedEnvelopes,
///                             IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
///                         ]),
///                         output_form_bundle,
///                     })
///                     .expect("valid purge output"),
///                 ),
///                 IdentityStageFreshInput::UpgradeCustodyInPlace(req) => IdentityStageOutput::UpgradedCustody(
///                     UpgradedCustodyOutput::try_new(UpgradedCustodyOutputConstructorParams {
///                         principal: req.principal().clone(),
///                         retired_previous_adapter_version: req.previous_adapter_version(),
///                         active_adapter_version: req.previous_adapter_version().saturating_add(1),
///                         output_form_bundle,
///                     })
///                     .expect("valid custody upgrade output"),
///                 ),
///                 IdentityStageFreshInput::RecoverIdentity(req) => IdentityStageOutput::RecoveredIdentity(RecoveredIdentityOutput {
///                     principal: req.principal,
///                     pq_key_commitment: req.pq_key_commitment,
///                     envelope_public_key: req.recipient_envelope_public_key,
///                     output_form_bundle,
///                 }),
///                 IdentityStageFreshInput::RotateAuthority(req) => IdentityStageOutput::RotatedAuthority(
///                     RotatedAuthorityOutput::try_new(RotatedAuthorityOutputConstructorParams {
///                         previous_authority: req.current_authority().clone(),
///                         successor_authority: req.successor_authority().clone(),
///                         successor_pq_key_commitment: req.successor_pq_key_commitment().clone(),
///                         preserved_parameter_set: req.preserved_parameter_set().clone(),
///                         preserved_suite: req.preserved_suite().clone(),
///                         preserved_deployment: req.preserved_deployment().clone(),
///                         output_form_bundle,
///                     })
///                     .expect("valid authority rotation output"),
///                 ),
///             };
///             self.settled
///                 .lock()
///                 .expect("lock")
///                 .insert(payload.idempotency_key, output.clone());
///             Ok(output)
///         })
///     }
/// }
///
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// fn poll_ready(mut fut: IdentityStageCallFuture<'_>) -> IdentityStageCallReturn {
///     let mut cx = Context::from_waker(Waker::noop());
///     match fut.as_mut().poll(&mut cx) {
///         Poll::Ready(res) => res,
///         Poll::Pending => panic!("example future unexpectedly pending"),
///     }
/// }
///
/// fn make_evm_params(op_params: IdentityStageOperationPlanParams) -> IdentityStagePortParams {
///     let caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///         namespace: Caip2ChainNamespace::Eip155,
///         chain_id: 8453,
///     })
///     .expect("valid caip2");
///     let plan_params = IdentityStagePlanParameters::try_new(
///         IdentityStagePlanParametersConstructorParams {
///             chain_forms: SuiteChainFormsIdentifier::Evm,
///             caip2_chain_id: caip2,
///             signing_origin: IdentitySigningOrigin::LocalCustodyKey,
///             acting_device_role: IdentityDeviceRole::Root,
///             required_custody_capabilities: BTreeSet::from([
///                 IdentityCustodyCapability::Signing,
///                 IdentityCustodyCapability::EnvelopeKey,
///             ]),
///             admit_crash_repetition: false,
///             operation_params: op_params,
///         },
///     )
///     .expect("valid plan params");
///     IdentityStagePortParams { plan_params }
/// }
///
/// // Arrange
/// let port: Box<dyn IIdentityStagePort> = Box::new(ExampleIdentityStagePort {
///     settled: Mutex::new(BTreeMap::new()),
/// });
/// let key = build_execution_stage_idempotency_key(
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
/// );
/// let principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
/// let successor = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
///     view: Some(PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(
///         EvmBytes20PrincipalViewOverrides {
///             bytes: Some([0x77_u8; EVM_PRINCIPAL_ID_BYTES]),
///         },
///     ))),
/// });
/// let intent = || build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
/// let hs = || build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides::default());
/// let pq = || build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default());
/// let rot_pq = || build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
///     form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
///     view: None,
/// });
/// let epk = || build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides::default());
/// let cases = vec![
///     (
///         make_evm_params(IdentityStageOperationPlanParams::BindIdentity(BindIdentityPlanParams {
///             handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///             submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///         })),
///         IdentityStageFreshInput::BindIdentity(BindIdentityFreshInput {
///             principal: principal.clone(),
///             signed_intent: intent(),
///             handshake_key_commitment: hs(),
///             pq_key_commitment: pq(),
///             did_document_anchor: build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides::default()),
///         }),
///         IdentityStageOutputFormDescriptor::BoundIdentity,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(RegisterEnvelopeKeysPlanParams {
///             envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///             credential_form: CredentialForm::C12MpCat5Asset,
///             submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///         })),
///         IdentityStageFreshInput::RegisterEnvelopeKeys(RegisterEnvelopeKeysFreshInput {
///             principal: principal.clone(),
///             signed_intent: intent(),
///             envelope_public_key: epk(),
///             pop_statement: build_pop_statement_product(PopStatementProductConstructorParamsOverrides::default()),
///             compatibility_statement: build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides::default()),
///         }),
///         IdentityStageOutputFormDescriptor::RegisteredEnvelopeKeys,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::RotatePqKeyCommitment(RotatePqKeyCommitmentPlanParams {
///             submission_mode: IdentitySubmissionMode::RelayerSubmitted,
///         })),
///         IdentityStageFreshInput::RotatePqKeyCommitment(RotatePqKeyCommitmentFreshInput {
///             principal: principal.clone(),
///             signed_intent: intent(),
///             current_pq_key_commitment: pq(),
///             next_pq_key_commitment: rot_pq(),
///         }),
///         IdentityStageOutputFormDescriptor::RotatedPqKeyCommitment,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::CoordinateQ17gPairing(CoordinateQ17gPairingPlanParams {
///             channel_mode: Q17gPairingChannelMode::QrCommitment512,
///             pairwise_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
///             recipient_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///             target_device_role: IdentityDeviceRole::Reader,
///         })),
///         IdentityStageFreshInput::CoordinateQ17gPairing(CoordinateQ17gPairingFreshInput::try_new(
///             CoordinateQ17gPairingFreshInputConstructorParams {
///                 principal: principal.clone(),
///                 pairwise_public_key: build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
///                     form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
///                     view: None,
///                 }),
///                 pairwise_pop: build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
///                     form_descriptor: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
///                     view: None,
///                 }),
///                 recipient_envelope_secret: build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
///                     form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
///                     view: None,
///                 }),
///                 pairwise_wrap_coins: build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
///                     form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
///                     view: None,
///                 }),
///                 presence_confirmation: build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
///                     form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
///                         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///                         declared_byte_length: 32,
///                     }),
///                     material: None,
///                 }),
///             },
///         )?),
///         IdentityStageOutputFormDescriptor::PairedReaderEnvelopeSync,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::AdmitDevice(AdmitDevicePlanParams {
///             target_device_role: IdentityDeviceRole::Reader,
///             target_device_scheme: SignatureSchemeId::MlDsa87,
///             granted_permissions: BTreeSet::from([IdentityDevicePermission::GrantAndDelivery]),
///             submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///         })),
///         IdentityStageFreshInput::AdmitDevice(DeviceMutationFreshInput { principal: principal.clone(), signed_intent: intent(), device_key_commitment: hs() }),
///         IdentityStageOutputFormDescriptor::AdmittedDevice,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::RescopeDevice(RescopeDevicePlanParams {
///             target_device_role: IdentityDeviceRole::Reader,
///             target_device_scheme: SignatureSchemeId::MlDsa87,
///             updated_permissions: BTreeSet::from([IdentityDevicePermission::ReadAuthorizationAssertion]),
///             submission_mode: IdentitySubmissionMode::SelfFunded,
///         })),
///         IdentityStageFreshInput::RescopeDevice(DeviceMutationFreshInput { principal: principal.clone(), signed_intent: intent(), device_key_commitment: hs() }),
///         IdentityStageOutputFormDescriptor::RescopedDevice,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::RevokeDevice(RevokeDevicePlanParams {
///             target_device_role: IdentityDeviceRole::Reader,
///             target_device_scheme: SignatureSchemeId::MlDsa87,
///             submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///         })),
///         IdentityStageFreshInput::RevokeDevice(DeviceMutationFreshInput { principal: principal.clone(), signed_intent: intent(), device_key_commitment: hs() }),
///         IdentityStageOutputFormDescriptor::RevokedDevice,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(PurgeRevokedDevicePlanParams {
///             minimum_revocation_tier: SettlementTierIdentifier::Hard,
///             max_view_age_seconds: 300,
///             purge_targets: BTreeSet::from([IdentityLocalPurgeTarget::PersistedEnvelopes, IdentityLocalPurgeTarget::RecipientEnvelopeSecrets]),
///         })),
///         IdentityStageFreshInput::PurgeRevokedDeviceLocalState(PurgeRevokedDeviceFreshInput::try_new(PurgeRevokedDeviceFreshInputConstructorParams {
///             principal: principal.clone(),
///             device_key_commitment: hs(),
///             revocation_tier: SettlementTierIdentifier::Hard,
///             revocation_view_age_seconds: 30,
///         })?),
///         IdentityStageOutputFormDescriptor::PurgedRevokedDevice,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(UpgradeCustodyInPlacePlanParams {
///             target_adapter_version: MIN_CUSTODY_ADAPTER_VERSION.saturating_add(1),
///             recipient_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///             protected_secret_kinds: BTreeSet::from([SecretMaterialKind::IdentitySigningKey]),
///         })),
///         IdentityStageFreshInput::UpgradeCustodyInPlace(UpgradeCustodyInPlaceFreshInput::try_new(UpgradeCustodyInPlaceFreshInputConstructorParams {
///             principal: principal.clone(),
///             previous_adapter_version: MIN_CUSTODY_ADAPTER_VERSION,
///             wrapping_key_id: [0x41_u8; BYTES64_IDENTIFIER_BYTES],
///             derivation_params_digest: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
///             custody_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
///                 form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey { declared_byte_length: 32 }),
///                 secret_bytes: None,
///             }),
///         })?),
///         IdentityStageOutputFormDescriptor::UpgradedCustody,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::RecoverIdentity(RecoverIdentityPlanParams {
///             recovery_mode: IdentityRecoveryMode::PreservePrincipalFromRootSeed,
///             recipient_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///         })),
///         IdentityStageFreshInput::RecoverIdentity(RecoverIdentityFreshInput { principal: principal.clone(), pq_key_commitment: pq(), recipient_envelope_public_key: epk() }),
///         IdentityStageOutputFormDescriptor::RecoveredIdentity,
///     ),
///     (
///         make_evm_params(IdentityStageOperationPlanParams::RotateAuthority(RotateAuthorityPlanParams {
///             authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///             successor_pq_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
///             submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///         })),
///         IdentityStageFreshInput::RotateAuthority(RotateAuthorityFreshInput::try_new(RotateAuthorityFreshInputConstructorParams {
///             current_authority: principal.clone(),
///             successor_authority: successor,
///             signed_intent: intent(),
///             successor_pq_key_commitment: rot_pq(),
///             preserved_parameter_set: build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default()),
///             preserved_suite: build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default()),
///             preserved_deployment: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
///         })?),
///         IdentityStageOutputFormDescriptor::RotatedAuthority,
///     ),
/// ];
/// let resume_params = make_evm_params(IdentityStageOperationPlanParams::RotateAuthority(
///     RotateAuthorityPlanParams {
///         authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///         successor_pq_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
///         submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///     },
/// ));
/// let mismatch_params = make_evm_params(IdentityStageOperationPlanParams::BindIdentity(
///     BindIdentityPlanParams {
///         handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///         submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///     },
/// ));
/// let mismatch_payload = IdentityStagePayload {
///     idempotency_key: key,
///     envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
///         IdentityStageFreshInput::RotatePqKeyCommitment(RotatePqKeyCommitmentFreshInput {
///             principal,
///             signed_intent: build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
///             current_pq_key_commitment: build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default()),
///             next_pq_key_commitment: build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
///                 form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
///                 view: None,
///             }),
///         }),
///     )),
/// };
/// let expected_mismatch_intent =
///     build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
/// let expected_mismatch_err = IdentityStageError::pre_effect_refusal(
///     IdentityStagePreEffectRefusalParams {
///         detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
///             operation: IdentityStageOperationKind::BindIdentity,
///             expected_slot: IdentityStageInputSlot::SignedIntent,
///         },
///         unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
///             build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
///         )),
///     },
/// );
///
/// // Act
/// assert_send_sync::<dyn IIdentityStagePort>();
/// assert_send_sync::<Box<dyn IIdentityStagePort>>();
/// let mut actual_forms = Vec::new();
/// let mut expected_forms = Vec::new();
/// let mut last_settled_output = None;
/// for (params, fresh_input, expected_form) in cases {
///     let out = poll_ready(port.invoke(
///         params,
///         IdentityStagePayload {
///             idempotency_key: key,
///             envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(fresh_input)),
///         },
///     ))?;
///     actual_forms.push(out.form_descriptor());
///     expected_forms.push(expected_form);
///     last_settled_output = Some(out);
/// }
/// let resumed = poll_ready(port.invoke(
///     resume_params,
///     IdentityStagePayload {
///         idempotency_key: key,
///         envelope: IdentityStageInvocationEnvelope::ResumeByKey,
///     },
/// ))?;
/// let mismatch_err = match poll_ready(port.invoke(mismatch_params, mismatch_payload)) {
///     Ok(_) => return Err("expected refusal on mismatched Fresh operation".into()),
///     Err(err) => err,
/// };
///
/// // Assert
/// assert_eq!(actual_forms, expected_forms);
/// assert_eq!(Some(&resumed), last_settled_output.as_ref());
/// assert_eq!(mismatch_err, expected_mismatch_err);
/// match mismatch_err.into_unconsumed_inputs() {
///     IdentityStageUnconsumedInputs::SignedIntent(recovered_intent) => {
///         assert_eq!(*recovered_intent, expected_mismatch_intent);
///     }
///     IdentityStageUnconsumedInputs::None
///     | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
///         return Err("expected SignedIntent unconsumed inputs".into());
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IIdentityStagePort: Send + Sync {
    /// Executes one identity-stage operation or key-only resume (`Fresh` or `ResumeByKey`) governed by `params.plan_params` and `payload.idempotency_key`, returning a heap-allocated `Send` future that resolves directly to [`IdentityStageCallReturn`].
    fn invoke<'a>(
        &'a self,
        params: IdentityStagePortParams,
        payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a>;
}
