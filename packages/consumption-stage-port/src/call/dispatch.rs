//! Sole exported production `consumption-stage-port` family call entrypoint ([`call_consumption_stage`]) enforcing member registration, operation parity, batch and single-use bounds, move recovery, and poll-scoped `tracing` instrumentation.

use std::time::Instant;

use crate::declaration::ConsumptionStagePayload;
use crate::port::ConsumptionStageCallFuture;

use super::dispatch_helpers::execute_consumption_stage_call;
use super::instrumentation::{instrument_call_future, make_call_span};
use super::interface::{ConsumptionStageCallDeps, ConsumptionStageCallParams};

/// Sole exported production `consumption-stage-port` family call entrypoint validating member registration, operation/input parity, single-use and batch/range bounds, and output parity inside a poll-scoped `consumption_stage_call` `tracing` span (`EC-03`..`EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
///
/// # Examples
///
/// ```
/// // Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10, BRANCH-CALL-DEPS-DEBUG-SECRET-FREE, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-OPERATION-INPUT-MISMATCH, BRANCH-CALL-MEMBER-SUCCESS
/// // Contract: call_consumption_stage formats secret-free deps Debug, refuses unregistered members and operation mismatches ahead of dispatch with move recovery, and resolves matching member calls directly to Ok(ConsumptionStageOutput).
/// // Arrange: an empty ConsumptionStageCallDeps and a populated deps registering a ReadPath IConsumptionStagePort stub, alongside valid AuthorizeAttempt params/payload and a mismatched EvaluateIntervalZeroization payload.
/// // Act: inspect Debug on populated deps, poll call_consumption_stage on empty deps, poll mismatched payload on registered deps, and poll valid AuthorizeAttempt on registered deps.
/// // Assert: Debug lists only "read_path", unselected member yields UnselectedIdentifier, mismatch yields ReceiptFormRefusal(AttemptContext), and matching call resolves directly to Ok(AttemptAuthorization).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::{Future, ready};
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides,
///     InputFingerprintConstructorParamsOverrides, build_execution_stage_idempotency_key,
///     build_input_fingerprint,
/// };
/// use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use consumption_stage_port::call::{
///     ConsumptionStageCallDeps, ConsumptionStageCallFn, ConsumptionStageCallParams,
///     call_consumption_stage,
/// };
/// use consumption_stage_port::declaration::{
///     AcquisitionSourceKind, AttemptAuthorizationFormDescriptor, AttemptAuthorizationFormParams,
///     AttemptAuthorizationOutput, AttemptAuthorizationResult, AttemptContext,
///     AttemptContextConstructorParams, AuthorizationDecisionKind, AuthorizeAttemptInput,
///     ConsumptionInputSlot, ConsumptionOperationKind, ConsumptionStageExecutionContext,
///     ConsumptionStageExecutionContextParams, ConsumptionStageIdentifier, ConsumptionStageInput,
///     ConsumptionStageOutput, ConsumptionStagePayload, ConsumptionStagePlanParams,
///     ConsumptionStagePlanParamsConstructorParams, DecryptAndZeroizationFormDescriptor,
///     DecryptAndZeroizationFormParams, DeviceAuthorizationStatus,
///     EvaluateIntervalZeroizationInput, HardZeroizationPolicy,
///     HardZeroizationPolicyConstructorParams, PendingSettlementBackoffBounds,
///     PendingSettlementBackoffParams, PieceAcquisitionReceiptFormDescriptor,
///     PieceAcquisitionReceiptFormParams, PreDecapsulationReceiptFormDescriptor,
///     PreDecapsulationReceiptFormParams, QuorumAgreementOutcome, QuorumViewPolicy,
///     QuorumViewPolicyConstructorParams, SETTLEMENT_REFERENCE_DIGEST_BYTES, SettlementReference,
///     SettlementReferenceConstructorParams,
/// };
/// use consumption_stage_port::error::{
///     ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
///     ConsumptionStageError, ConsumptionStageRefusalDetail, ConsumptionStageRefusalErrorParams,
/// };
/// use consumption_stage_port::port::{
///     ConsumptionStageCallFuture, ConsumptionStagePortParams, IConsumptionStagePort,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PIECE_GROUP_KEY_ENCODED_BYTES,
///     PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
///     WrappedPieceGroupKeyFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::credential_forms::{
///     CredentialForm, CredentialProductFormDescriptor, ParameterSetFormDescriptor,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
///     EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, EntitlementIdView,
///     IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, IntervalIndexView,
///     ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64EntitlementViewOverrides,
///     ProtocolBytes64PrincipalViewOverrides, SettlementTierIdentifier, build_deployment_id,
///     build_entitlement_id, build_interval_index, build_parameter_set_digest, build_principal_id,
///     build_protocol_bytes64_entitlement_view, build_protocol_bytes64_principal_view,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
///     build_handshake_key_commitment,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootConstructorParamsOverrides,
///     MerkleRootForm, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode, build_merkle_root,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, ExtentWireWidth, GroupIndexConstructorParamsOverrides, GroupIndexForm,
///     PieceGeometryForm, build_group_index,
/// };
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};
///
/// struct ReadyAuthorizePort;
///
/// impl IConsumptionStagePort for ReadyAuthorizePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: ConsumptionStagePortParams,
///         payload: ConsumptionStagePayload,
///     ) -> ConsumptionStageCallFuture<'a> {
///         let results = match payload.input {
///             ConsumptionStageInput::AuthorizeAttempt(auth_in) => auth_in
///                 .attempt_contexts
///                 .into_iter()
///                 .map(|attempt_context| AttemptAuthorizationResult {
///                     attempt_context,
///                     decision: AuthorizationDecisionKind::Authorized,
///                     quorum_outcome: QuorumAgreementOutcome::QuorumAgreed,
///                     device_status: DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
///                     observed_tier: Some(SettlementTierIdentifier::Soft),
///                 })
///                 .collect(),
///             ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(_)
///             | ConsumptionStageInput::EvaluateIntervalZeroization(_) => Vec::new(),
///         };
///         Box::pin(ready(Ok(ConsumptionStageOutput::AttemptAuthorization(
///             AttemptAuthorizationOutput {
///                 results,
///                 page_offset: 0,
///                 has_more: false,
///             },
///         ))))
///     }
/// }
///
/// // Arrange
/// let call_fn: ConsumptionStageCallFn = call_consumption_stage;
/// let empty_deps = ConsumptionStageCallDeps {
///     members: BTreeMap::new(),
/// };
/// let mut members: BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>> =
///     BTreeMap::new();
/// members.insert(
///     ConsumptionStageIdentifier::ReadPath,
///     Box::new(ReadyAuthorizePort),
/// );
/// let populated_deps = ConsumptionStageCallDeps { members };
/// let pre_decap = PreDecapsulationReceiptFormDescriptor::try_new(
///     PreDecapsulationReceiptFormParams {
///         hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
///         statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         piece_geometry_form: PieceGeometryForm::EvmAbi {
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             extent_width: ExtentWireWidth::SixtyFour,
///         },
///         group_index_form: GroupIndexForm::EvmAbi,
///         sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
///         sidecar_root_form: MerkleRootForm::Sidecar {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: MerkleCodecKind::EvmAbi,
///         },
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     },
/// )?;
/// let acquisition = PieceAcquisitionReceiptFormDescriptor::try_new(
///     PieceAcquisitionReceiptFormParams {
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         ciphertext_slice_form: MerkleVerifiedSliceForm::Ciphertext {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: MerkleCodecKind::EvmAbi,
///         },
///         sidecar_slice_form: MerkleVerifiedSliceForm::Sidecar {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: MerkleCodecKind::EvmAbi,
///         },
///         plaintext_root_form: MerkleRootForm::PlaintextPublic {
///             codec_kind: MerkleCodecKind::EvmAbi,
///         },
///         plaintext_outboard_form: Some(MerkleOutboardForm::PlaintextPublic {
///             codec_kind: MerkleCodecKind::EvmAbi,
///         }),
///         verification_secret_form: None,
///         ciphertext_locator_form: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: SwarmCodecKind::EvmAbi,
///         },
///         sidecar_locator_form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: SwarmCodecKind::EvmAbi,
///         },
///         source_kind: AcquisitionSourceKind::MultiHomedCombined,
///     },
/// )?;
/// let authorization = AttemptAuthorizationFormDescriptor::try_new(
///     AttemptAuthorizationFormParams {
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         principal_form: SuiteChainFormsIdentifier::ChainPq.principal_form(),
///         entitlement_form: SuiteChainFormsIdentifier::ChainPq.entitlement_form(),
///         interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
///         handshake_key_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         device_key_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         min_settlement_tier: SettlementTierIdentifier::Soft,
///         is_priced: true,
///         require_chain_pq_state_and_receipt_proofs: true,
///     },
/// )?;
/// let decrypt = DecryptAndZeroizationFormDescriptor::try_new(DecryptAndZeroizationFormParams {
///     credential_form: CredentialForm::C12MpCat5Asset,
///     envelope_form: EnvelopeProductFormDescriptor::from_credential_form(
///         CredentialForm::C12MpCat5Asset,
///     ),
///     envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
///     parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///     credential_product_form: CredentialProductFormDescriptor::C12MpCat5Asset,
///     capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
///     encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///     piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
///     single_use_decrypt_input_form: SingleUseFormDescriptor::Unscoped {
///         secret_form: SecretFormDescriptor::PieceGroupKey {
///             declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
///         },
///     },
///     stop_attempts_tier: SettlementTierIdentifier::Soft,
///     zeroization_tier: SettlementTierIdentifier::Hard,
/// })?;
/// let quorum_policy = QuorumViewPolicy::try_new(QuorumViewPolicyConstructorParams {
///     configured_node_count: 3,
///     required_agreement_count: 2,
///     tau_soft_seconds: 120,
///     tau_wallet_seconds: 300,
///     require_chain_pq_proofs: true,
/// })?;
/// let backoff = PendingSettlementBackoffBounds::try_new(PendingSettlementBackoffParams {
///     max_attempts: 8,
///     initial_delay_millis: 250,
///     max_delay_millis: 16_000,
///     total_deadline_millis: 120_000,
///     jitter_basis_points: 2_000,
/// })?;
/// let zeroization = HardZeroizationPolicy::try_new(HardZeroizationPolicyConstructorParams {
///     stop_attempts_tier: SettlementTierIdentifier::Soft,
///     destroy_decrypt_material_tier: SettlementTierIdentifier::Hard,
///     retain_persistent_custody_on_interval_end: true,
///     purge_envelopes_on_device_revocation: true,
///     memory_only_material_kinds: BTreeSet::from([
///         SecretMaterialKind::DecryptedCredential,
///         SecretMaterialKind::PieceGroupKey,
///         SecretMaterialKind::CipherState,
///         SecretMaterialKind::DerivedKeyMaterial,
///     ]),
/// })?;
/// let auth_params = ConsumptionStageCallParams {
///     identifier: ConsumptionStageIdentifier::ReadPath,
///     plan_params: ConsumptionStagePlanParams::try_new(
///         ConsumptionStagePlanParamsConstructorParams {
///             operation: ConsumptionOperationKind::AuthorizeAttempt,
///             pre_decapsulation_form: pre_decap,
///             acquisition_form: acquisition,
///             authorization_form: authorization,
///             decrypt_form: decrypt,
///             quorum_policy,
///             pending_settlement_backoff: backoff,
///             zeroization_policy: zeroization,
///             max_batch_size: 32,
///         },
///     )?,
/// };
/// let attempt_context = AttemptContext::try_new(AttemptContextConstructorParams {
///     asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides::default()),
///     deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
///     parameter_set_digest: build_parameter_set_digest(
///         ParameterSetDigestConstructorParamsOverrides::default(),
///     ),
///     group_index: build_group_index(GroupIndexConstructorParamsOverrides::default()),
///     entitlement_contract: build_principal_id(PrincipalIdConstructorParamsOverrides {
///         form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///         view: Some(PrincipalIdView::ProtocolBytes64(
///             build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
///                 bytes: Some([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
///             }),
///         )),
///     }),
///     entitlement_id: build_entitlement_id(EntitlementIdConstructorParamsOverrides {
///         form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
///         view: Some(EntitlementIdView::ProtocolBytes64(
///             build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides {
///                 bytes: Some([0x33_u8; BYTES64_IDENTIFIER_BYTES]),
///             }),
///         )),
///     }),
///     holder_identity: build_principal_id(PrincipalIdConstructorParamsOverrides {
///         form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
///         view: Some(PrincipalIdView::ProtocolBytes64(
///             build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
///                 bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
///             }),
///         )),
///     }),
///     bound_handshake_key: build_handshake_key_commitment(
///         HandshakeKeyCommitmentConstructorParamsOverrides::default(),
///     ),
///     device_key_commitment: build_handshake_key_commitment(
///         HandshakeKeyCommitmentConstructorParamsOverrides::default(),
///     ),
///     interval_index: build_interval_index(IntervalIndexConstructorParamsOverrides {
///         form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
///         view: Some(IntervalIndexView { interval: 0 }),
///     }),
///     declared_tier: SettlementTierIdentifier::Soft,
///     settlement_reference: SettlementReference::try_new(SettlementReferenceConstructorParams {
///         ordinal: 1,
///         opaque_digest: [0x55_u8; SETTLEMENT_REFERENCE_DIGEST_BYTES],
///     })?,
/// })?;
/// let execution_context =
///     ConsumptionStageExecutionContext::new(ConsumptionStageExecutionContextParams {
///         run_key: build_execution_stage_idempotency_key(
///             ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
///         ),
///         input_fingerprint: build_input_fingerprint(
///             InputFingerprintConstructorParamsOverrides::default(),
///         ),
///     });
/// let make_auth_payload = || ConsumptionStagePayload {
///     execution_context,
///     input: ConsumptionStageInput::AuthorizeAttempt(AuthorizeAttemptInput {
///         attempt_contexts: vec![attempt_context.clone()],
///         page_offset: 0,
///         page_limit: 1,
///     }),
/// };
/// let mismatched_payload = ConsumptionStagePayload {
///     execution_context,
///     input: ConsumptionStageInput::EvaluateIntervalZeroization(Box::new(
///         EvaluateIntervalZeroizationInput {
///             attempt_context: attempt_context.clone(),
///             observed_transfer_out_tier: None,
///             device_status: DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
///             live_single_use_inputs: Vec::new(),
///         },
///     )),
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let deps_debug = format!("{populated_deps:?}");
/// let Poll::Ready(unselected) = call_fn(&empty_deps, auth_params.clone(), make_auth_payload())
///     .as_mut()
///     .poll(&mut cx)
/// else {
///     panic!("unselected refusal resolves immediately");
/// };
/// let Poll::Ready(mismatch) = call_fn(&populated_deps, auth_params.clone(), mismatched_payload)
///     .as_mut()
///     .poll(&mut cx)
/// else {
///     panic!("mismatch refusal resolves immediately");
/// };
/// let Poll::Ready(success) = call_fn(&populated_deps, auth_params, make_auth_payload())
///     .as_mut()
///     .poll(&mut cx)
/// else {
///     panic!("ready stub resolves immediately");
/// };
///
/// // Assert
/// assert_eq!(
///     deps_debug,
///     "ConsumptionStageCallDeps { members: [\"read_path\"] }"
/// );
/// let expected_unselected = ConsumptionStageError::try_from_refusal(
///     ConsumptionStageRefusalErrorParams {
///         disposition: ConsumptionStageDisposition::ValueRefusal,
///         operation: ConsumptionOperationKind::AuthorizeAttempt,
///         failed_capability: ConsumptionFailedCapability::FamilyDispatch,
///         recovery_action: ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
///         detail: ConsumptionStageRefusalDetail::UnselectedIdentifier {
///             identifier: ConsumptionStageIdentifier::ReadPath,
///         },
///         unconsumed_single_use_inputs: Vec::new(),
///     },
/// )?;
/// let expected_mismatch = ConsumptionStageError::try_from_refusal(
///     ConsumptionStageRefusalErrorParams {
///         disposition: ConsumptionStageDisposition::ValueRefusal,
///         operation: ConsumptionOperationKind::AuthorizeAttempt,
///         failed_capability: ConsumptionFailedCapability::ReceiptValidation,
///         recovery_action: ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
///         detail: ConsumptionStageRefusalDetail::ReceiptFormRefusal {
///             expected_slot: ConsumptionInputSlot::AttemptContext,
///         },
///         unconsumed_single_use_inputs: Vec::new(),
///     },
/// )?;
/// let Err(unselected_err) = unselected else {
///     panic!("unselected member must refuse");
/// };
/// let Err(mismatch_err) = mismatch else {
///     panic!("operation mismatch must refuse");
/// };
/// assert_eq!(unselected_err, expected_unselected);
/// assert_eq!(mismatch_err, expected_mismatch);
/// assert!(matches!(
///     success,
///     Ok(ConsumptionStageOutput::AttemptAuthorization(_))
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_consumption_stage<'a>(
    deps: &'a ConsumptionStageCallDeps,
    params: ConsumptionStageCallParams,
    payload: ConsumptionStagePayload,
) -> ConsumptionStageCallFuture<'a> {
    let started_at = Instant::now();
    let expected_operation = params.plan_params.operation();
    let member_id = params.identifier.name();
    let span = make_call_span(&params, &payload);
    let inner: ConsumptionStageCallFuture<'a> =
        Box::pin(async move { execute_consumption_stage_call(deps, params, payload).await });
    instrument_call_future(span, member_id, expected_operation, started_at, inner)
}
