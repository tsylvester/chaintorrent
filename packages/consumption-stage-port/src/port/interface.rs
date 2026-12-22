//! Public `dyn`-compatible `Send`-future [`IConsumptionStagePort`] trait, direct return and future aliases, and [`ConsumptionStagePortParams`] for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::{
    ConsumptionStageOutput, ConsumptionStagePayload, ConsumptionStagePlanParams,
};
use crate::error::ConsumptionStageError;

/// Direct two-arm return alias pairing move-only [`ConsumptionStageOutput`] and uniquely owned thread-safe [`ConsumptionStageError`] with zero per-function wrapper (`EC-03`..`EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
pub type ConsumptionStageCallReturn = Result<ConsumptionStageOutput, ConsumptionStageError>;

/// Family-named heap-allocated `Send` future alias returned by [`IConsumptionStagePort::invoke`] so read-path consumption concretes compose future-returning adapter families across multithreaded async runtimes without `async fn` or `impl Trait` opaque return types (`EC-03`..`EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
pub type ConsumptionStageCallFuture<'a> =
    Pin<Box<dyn Future<Output = ConsumptionStageCallReturn> + Send + 'a>>;

/// Plain public call-parameter object handed to [`IConsumptionStagePort::invoke`], carrying fold-admitted [`ConsumptionStagePlanParams`] with zero collaborator handles and zero redundant validating constructor (`EC-03`..`EC-08`, `CR-01`, `CR-04`, `CR-08`, `XA-06`, `XA-10`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsumptionStagePortParams {
    /// Fold-admitted read-path consumption stage plan parameters enforcing form descriptors, 2-of-3 quorum policy, `PENDING_SETTLEMENT` backoff bounds, `HARD`-tier zeroization policy, and paginated batch limits.
    pub plan_params: ConsumptionStagePlanParams,
}

/// Dynamically dispatchable `Send`-future family port enforcing per-attempt 2-of-3 quorum authorization, recipient envelope unwrap, streaming `AES-256-CTR` decryption, and `HARD`-tier zeroization without leaking concrete, adapter, algebraic, or vendor types (`EC-03`..`EC-08`, `CR-01`, `CR-04`, `CR-07`, `CR-08`, `XA-06`, `XA-10`).
///
/// # Examples
///
/// ```
/// // Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10
/// // Contract: ConsumptionStagePortParams preserves Clone, Eq, Ord, Hash, and Debug over fold-admitted ConsumptionStagePlanParams, and IConsumptionStagePort dispatches uniformly from BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>> returning a Send ConsumptionStageCallFuture that yields ConsumptionStageCallReturn directly, refuses mismatched operations fail-closed without leaking secret bytes, and returns unconsumed single-use inputs by move.
/// // Arrange: two validated ConsumptionStagePortParams (AuthorizeAttempt and UnwrapCredentialAndDecryptGroup), a boxed IConsumptionStagePort implementer registered under ConsumptionStageIdentifier::ReadPath, and an EvaluateIntervalZeroization payload carrying a MemoryOnly single-use secret canary.
/// // Act: check Clone/Ord/Hash/Debug on ConsumptionStagePortParams, dispatch through BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>>, assert the returned future is Send, poll once with Waker::noop(), format Debug/Display, and extract unconsumed single-use inputs by move.
/// // Assert: port params clone equal, format Debug containing ConsumptionStagePortParams, order and hash deterministically with all plan invariants preserved, poll returns Ready(Err(err)) with ValueRefusal, UnwrapCredentialAndDecryptGroup, ReceiptFormRefusal on HashCard, secret-free Debug/Display, and one single-use input recovered by move with matching SingleUseFormDescriptor.
/// use std::collections::{BTreeMap, BTreeSet, HashSet};
/// use std::future::{Future, ready};
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides,
///     InputFingerprintConstructorParamsOverrides, build_execution_stage_idempotency_key,
///     build_input_fingerprint,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use consumption_stage_port::declaration::{
///     AcquisitionSourceKind, AttemptAuthorizationFormDescriptor, AttemptAuthorizationFormParams,
///     AttemptContext, AttemptContextConstructorParams, ConsumptionDecryptSingleUseInputs,
///     ConsumptionInputSlot, ConsumptionOperationKind, ConsumptionStageExecutionContext,
///     ConsumptionStageExecutionContextParams, ConsumptionStageIdentifier, ConsumptionStageInput,
///     ConsumptionStagePayload, ConsumptionStagePlanParams,
///     ConsumptionStagePlanParamsConstructorParams, DecryptAndZeroizationFormDescriptor,
///     DecryptAndZeroizationFormParams, DeviceAuthorizationStatus,
///     EvaluateIntervalZeroizationInput, HardZeroizationPolicy,
///     HardZeroizationPolicyConstructorParams, MemoryOnlySingleUseDecryptSecret,
///     MemoryOnlySingleUseDecryptSecretParams, PendingSettlementBackoffBounds,
///     PendingSettlementBackoffParams, PieceAcquisitionReceiptFormDescriptor,
///     PieceAcquisitionReceiptFormParams, PreDecapsulationReceiptFormDescriptor,
///     PreDecapsulationReceiptFormParams, QuorumViewPolicy, QuorumViewPolicyConstructorParams,
///     SETTLEMENT_REFERENCE_DIGEST_BYTES, SettlementReference, SettlementReferenceConstructorParams,
/// };
/// use consumption_stage_port::error::{
///     ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
///     ConsumptionStageError, ConsumptionStageRefusalDetail, ConsumptionStageRefusalErrorParams,
/// };
/// use consumption_stage_port::port::{
///     ConsumptionStageCallFuture, ConsumptionStageCallReturn, ConsumptionStagePortParams,
///     IConsumptionStagePort,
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
///     IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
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
/// struct OperationCheckingPort;
///
/// impl IConsumptionStagePort for OperationCheckingPort {
///     fn invoke<'a>(
///         &'a self,
///         params: ConsumptionStagePortParams,
///         payload: ConsumptionStagePayload,
///     ) -> ConsumptionStageCallFuture<'a> {
///         let unconsumed = match payload.input {
///             ConsumptionStageInput::AuthorizeAttempt(_) => Vec::new(),
///             ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(input) => {
///                 input.single_use_decrypt_inputs
///             }
///             ConsumptionStageInput::EvaluateIntervalZeroization(input) => {
///                 input.live_single_use_inputs
///             }
///         };
///         let result: ConsumptionStageCallReturn = match ConsumptionStageError::try_from_refusal(
///             ConsumptionStageRefusalErrorParams {
///                 disposition: ConsumptionStageDisposition::ValueRefusal,
///                 operation: params.plan_params.operation(),
///                 failed_capability: ConsumptionFailedCapability::ReceiptValidation,
///                 recovery_action: ConsumptionRecoveryAction::AlignPlanDeclarationAndRetry,
///                 detail: ConsumptionStageRefusalDetail::ReceiptFormRefusal {
///                     expected_slot: ConsumptionInputSlot::HashCard,
///                 },
///                 unconsumed_single_use_inputs: unconsumed,
///             },
///         ) {
///             Ok(err) => Err(err),
///             Err(build_err) => unreachable!("valid refusal error builds: {build_err}"),
///         };
///         Box::pin(ready(result))
///     }
/// }
///
/// fn assert_send_future<T: Send>(_value: &T) {}
///
/// // Arrange
/// let mut members: BTreeMap<ConsumptionStageIdentifier, Box<dyn IConsumptionStagePort>> =
///     BTreeMap::new();
/// members.insert(
///     ConsumptionStageIdentifier::ReadPath,
///     Box::new(OperationCheckingPort),
/// );
/// let raw_canary = *b"SECRET_PORT_GROUP_KEY_CANARY_32B";
/// let secret_form = SecretFormDescriptor::PieceGroupKey {
///     declared_byte_length: raw_canary.len(),
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let single_use = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
///     MemoryOnlySingleUseDecryptSecret::try_new(MemoryOnlySingleUseDecryptSecretParams {
///         wrapper: SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///             form_descriptor: single_use_form,
///             material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///                 SecretWrapperConstructorParams {
///                     form_descriptor: secret_form,
///                     secret_bytes: raw_canary.to_vec(),
///                 },
///             )?),
///         })?,
///     })?,
/// );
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
/// let auth_params = ConsumptionStagePortParams {
///     plan_params: ConsumptionStagePlanParams::try_new(
///         ConsumptionStagePlanParamsConstructorParams {
///             operation: ConsumptionOperationKind::AuthorizeAttempt,
///             pre_decapsulation_form: pre_decap,
///             acquisition_form: acquisition,
///             authorization_form: authorization,
///             decrypt_form: decrypt,
///             quorum_policy,
///             pending_settlement_backoff: backoff,
///             zeroization_policy: zeroization.clone(),
///             max_batch_size: 32,
///         },
///     )?,
/// };
/// let decrypt_params = ConsumptionStagePortParams {
///     plan_params: ConsumptionStagePlanParams::try_new(
///         ConsumptionStagePlanParamsConstructorParams {
///             operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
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
///     interval_index: build_interval_index(IntervalIndexConstructorParamsOverrides::default()),
///     declared_tier: SettlementTierIdentifier::Soft,
///     settlement_reference: SettlementReference::try_new(SettlementReferenceConstructorParams {
///         ordinal: 1,
///         opaque_digest: [0x3A_u8; SETTLEMENT_REFERENCE_DIGEST_BYTES],
///     })?,
/// })?;
/// let payload = ConsumptionStagePayload {
///     execution_context: ConsumptionStageExecutionContext::new(
///         ConsumptionStageExecutionContextParams {
///             run_key: build_execution_stage_idempotency_key(
///                 ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
///             ),
///             input_fingerprint: build_input_fingerprint(
///                 InputFingerprintConstructorParamsOverrides::default(),
///             ),
///         },
///     ),
///     input: ConsumptionStageInput::EvaluateIntervalZeroization(Box::new(
///         EvaluateIntervalZeroizationInput {
///             attempt_context,
///             observed_transfer_out_tier: Some(SettlementTierIdentifier::Soft),
///             device_status: DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
///             live_single_use_inputs: vec![single_use],
///         },
///     )),
/// };
///
/// // Act
/// let cloned_auth = auth_params.clone();
/// let params_debug = format!("{auth_params:?}");
/// let ordered: BTreeSet<ConsumptionStagePortParams> =
///     BTreeSet::from([decrypt_params.clone(), auth_params.clone()]);
/// let hashed: HashSet<ConsumptionStagePortParams> =
///     HashSet::from([auth_params.clone(), cloned_auth.clone(), decrypt_params.clone()]);
/// let port = members
///     .get(&ConsumptionStageIdentifier::ReadPath)
///     .expect("ReadPath member registered");
/// let mut fut = port.invoke(decrypt_params.clone(), payload);
/// assert_send_future(&fut);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = Future::poll(fut.as_mut(), &mut cx);
///
/// // Assert
/// assert_eq!(auth_params, cloned_auth);
/// assert!(params_debug.contains("ConsumptionStagePortParams"));
/// assert_eq!(
///     ordered.into_iter().collect::<Vec<_>>(),
///     vec![auth_params.clone(), decrypt_params]
/// );
/// assert_eq!(hashed.len(), 2);
/// assert_eq!(auth_params.plan_params.operation(), ConsumptionOperationKind::AuthorizeAttempt);
/// assert_eq!(auth_params.plan_params.pre_decapsulation_form(), pre_decap);
/// assert_eq!(auth_params.plan_params.acquisition_form(), acquisition);
/// assert_eq!(auth_params.plan_params.authorization_form(), authorization);
/// assert_eq!(auth_params.plan_params.decrypt_form(), decrypt);
/// assert_eq!(auth_params.plan_params.quorum_policy(), quorum_policy);
/// assert_eq!(auth_params.plan_params.pending_settlement_backoff(), backoff);
/// assert_eq!(
///     auth_params.plan_params.zeroization_policy().destroy_decrypt_material_tier(),
///     SettlementTierIdentifier::Hard
/// );
/// assert_eq!(auth_params.plan_params.max_batch_size(), 32);
/// match outcome {
///     Poll::Ready(Err(err)) => {
///         let debug_text = format!("{err:?}");
///         let display_text = format!("{err}");
///         assert_eq!(err.disposition(), ConsumptionStageDisposition::ValueRefusal);
///         assert_eq!(
///             err.operation(),
///             ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup
///         );
///         assert_eq!(
///             err.refusal_detail(),
///             Some(&ConsumptionStageRefusalDetail::ReceiptFormRefusal {
///                 expected_slot: ConsumptionInputSlot::HashCard,
///             })
///         );
///         assert!(!debug_text.contains("SECRET_PORT_GROUP_KEY_CANARY"));
///         assert!(!display_text.contains("SECRET_PORT_GROUP_KEY_CANARY"));
///         let recovered = err.into_unconsumed_single_use_inputs();
///         assert_eq!(recovered.len(), 1);
///         assert_eq!(recovered[0].form_descriptor(), single_use_form);
///     }
///     Poll::Ready(Ok(_)) | Poll::Pending => unreachable!("stub port resolves Ready(Err)"),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IConsumptionStagePort: Send + Sync {
    /// Invokes the read-path consumption operation selected by `params.plan_params` over fresh-only move-only `payload`, returning [`ConsumptionStageOutput`] or [`ConsumptionStageError`] directly inside [`ConsumptionStageCallFuture`].
    fn invoke<'a>(
        &'a self,
        params: ConsumptionStagePortParams,
        payload: ConsumptionStagePayload,
    ) -> ConsumptionStageCallFuture<'a>;
}
