//! Dynamically dispatchable `Send`-future port trait and return/future aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::{
    ResolutionStageOutput, ResolutionStagePayload, ResolutionStagePortParams,
};
use crate::error::ResolutionStageError;

/// Direct two-arm return type for [`IResolutionStagePort::invoke`], carrying validated [`ResolutionStageOutput`] or concrete-independent [`ResolutionStageError`] without any per-function return wrapper.
///
/// # Examples
///
/// ```
/// // Covers: PR-03, PR-06, PR-07, PR-08, SI-20
/// // Contract: ResolutionStageCallReturn returns validated ResolutionStageOutput directly on success (plaintext CAS isolation with zero decryption authorization and non-blocking serve) and concrete-independent ResolutionStageError directly on refusal (PR-07 ciphertext authorization gate and SI-20 cache-only violation).
/// // Arrange: a validated LocalPlaintextCas ResolvedPackageOutput, a PR-07 CiphertextAuthorizationRequired error, and a SI-20 CacheOnlyModeViolation error.
/// // Act: construct three direct ResolutionStageCallReturn values (one Ok and two Err).
/// // Assert: Ok carries the exact ResolvedPackageOutput with decryption_authorized == false and served_without_blocking_background == true; both Err outcomes equal their whole expected ResolutionStageError values.
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
/// };
/// use resolution_stage_port::declaration::{
///     ResolutionOperatingMode, ResolutionPathReason, ResolutionSourceStage,
///     ResolutionStageOperationKind, ResolutionStageOutput, ResolutionStageOutputForm,
///     ResolutionStageUnconsumedSingleUseInputs, ResolvedPackageOutput,
///     ResolvedPackageOutputConstructorParams,
/// };
/// use resolution_stage_port::error::{
///     CiphertextSourceStage, DefaultHedgedOnlyOperation, ResolutionFailedCapability,
///     ResolutionRecoveryAction, ResolutionStageDisposition, ResolutionStageError,
///     ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParams,
/// };
/// use resolution_stage_port::port::ResolutionStageCallReturn;
///
/// fn build_refusal(
///     operating_mode: ResolutionOperatingMode,
///     operation_kind: ResolutionStageOperationKind,
///     failed_capability: ResolutionFailedCapability,
///     recovery_action: ResolutionRecoveryAction,
///     detail: ResolutionStageRefusalDetail,
/// ) -> Result<ResolutionStageError, Box<dyn std::error::Error>> {
///     Ok(ResolutionStageError::try_from_refusal(
///         ResolutionStageRefusalErrorParams {
///             disposition: ResolutionStageDisposition::ValueRefusal,
///             operating_mode,
///             operation_kind,
///             failed_capability,
///             recovery_action,
///             detail,
///             unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
///         },
///     )?)
/// }
///
/// // Arrange
/// let asset_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
/// let resolved = ResolvedPackageOutput::try_new(ResolvedPackageOutputConstructorParams {
///     output_form: ResolutionStageOutputForm::ResolvedPackageHedged {
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
///         non_blocking_upstream_serve: true,
///     },
///     asset_root,
///     chosen_stage: ResolutionSourceStage::LocalPlaintextCas,
///     path_reason: ResolutionPathReason::PlaintextCasHit,
///     served_without_blocking_background: true,
///     decryption_authorized: false,
///     marked_deployment_dead: None,
///     background_grant_request_queued: false,
///     background_prefetch_queued: false,
/// })?;
/// let auth_detail = ResolutionStageRefusalDetail::CiphertextAuthorizationRequired {
///     asset_root,
///     source_stage: CiphertextSourceStage::SwarmCiphertextHeldCredential,
/// };
/// let auth_refusal = build_refusal(
///     ResolutionOperatingMode::DefaultHedged,
///     ResolutionStageOperationKind::ResolvePackage,
///     ResolutionFailedCapability::CiphertextAuthorization,
///     ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow,
///     auth_detail.clone(),
/// )?;
/// let expected_auth_refusal = build_refusal(
///     ResolutionOperatingMode::DefaultHedged,
///     ResolutionStageOperationKind::ResolvePackage,
///     ResolutionFailedCapability::CiphertextAuthorization,
///     ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow,
///     auth_detail,
/// )?;
/// let cache_only_detail = ResolutionStageRefusalDetail::CacheOnlyModeViolation {
///     forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
/// };
/// let cache_only_refusal = build_refusal(
///     ResolutionOperatingMode::CacheOnly,
///     ResolutionStageOperationKind::EnqueueGrantRequestBatch,
///     ResolutionFailedCapability::CacheOnlyIsolation,
///     ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
///     cache_only_detail.clone(),
/// )?;
/// let expected_cache_only_refusal = build_refusal(
///     ResolutionOperatingMode::CacheOnly,
///     ResolutionStageOperationKind::EnqueueGrantRequestBatch,
///     ResolutionFailedCapability::CacheOnlyIsolation,
///     ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
///     cache_only_detail,
/// )?;
///
/// // Act
/// let ok_return: ResolutionStageCallReturn =
///     Ok(ResolutionStageOutput::ResolvedPackage(resolved.clone()));
/// let auth_err_return: ResolutionStageCallReturn = Err(auth_refusal);
/// let cache_only_err_return: ResolutionStageCallReturn = Err(cache_only_refusal);
///
/// // Assert
/// assert_eq!(
///     ok_return,
///     Ok(ResolutionStageOutput::ResolvedPackage(resolved))
/// );
/// if let Ok(ResolutionStageOutput::ResolvedPackage(output)) = &ok_return {
///     assert_eq!(output.chosen_stage(), ResolutionSourceStage::LocalPlaintextCas);
///     assert!(!output.decryption_authorized());
///     assert!(output.served_without_blocking_background());
/// }
/// assert_eq!(auth_err_return, Err(expected_auth_refusal));
/// assert_eq!(cache_only_err_return, Err(expected_cache_only_refusal));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub type ResolutionStageCallReturn = Result<ResolutionStageOutput, ResolutionStageError>;

/// Family-named heap-allocated `Send` future returned by [`IResolutionStagePort::invoke`], borrowing `&'a self` across the call lifetime `'a`.
///
/// # Examples
///
/// ```
/// // Covers: PR-09, PR-11
/// // Contract: ResolutionStageCallFuture<'a> satisfies Send and borrows &'a state across its lifetime, resolving without blocking to validated PR-09 outage packument synthesis and PR-11 SET_MATCH prefetch outputs.
/// // Arrange: a validated SynthesizedOutagePackumentOutput (dist_tags_best_effort == true) and a validated PrefetchedSetMatchOutput (MatchedHeldDeployment) held by shared reference.
/// // Act: construct two ResolutionStageCallFuture<'a> values borrowing those outputs, prove Send via a bound helper, and poll each to Poll::Ready using Waker::noop().
/// // Assert: both futures satisfy Send and resolve to their exact SynthesizedOutagePackument and PrefetchedSetMatch outputs with dist_tags_best_effort == true and set_match_status().satisfies_set_match() == true.
/// use std::collections::BTreeSet;
/// use std::task::{Context, Poll, Waker};
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     DeploymentIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
///     build_deployment_id, build_parameter_set_digest,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
/// };
/// use protocol_products::swarm_locators::SwarmLocatorKind;
/// use resolution_stage_port::declaration::{
///     OutageAliasEvidenceKind, PrefetchedSetMatchOutput,
///     PrefetchedSetMatchOutputConstructorParams, ResolutionStageFinalityMode,
///     ResolutionStageOutput, ResolutionStageOutputForm, SetMatchStatus,
///     SynthesizedOutagePackumentOutput, SynthesizedOutagePackumentOutputConstructorParams,
/// };
/// use resolution_stage_port::port::{ResolutionStageCallFuture, ResolutionStageCallReturn};
///
/// fn assert_send_future<'a>(
///     future: ResolutionStageCallFuture<'a>,
/// ) -> ResolutionStageCallFuture<'a> {
///     fn require_send<T: Send>(_value: &T) {}
///     require_send(&future);
///     future
/// }
///
/// fn poll_ready(mut future: ResolutionStageCallFuture<'_>) -> Option<ResolutionStageCallReturn> {
///     let mut cx = Context::from_waker(Waker::noop());
///     match future.as_mut().poll(&mut cx) {
///         Poll::Ready(outcome) => Some(outcome),
///         Poll::Pending => None,
///     }
/// }
///
/// // Arrange
/// let asset_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
/// let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
/// let held_set =
///     build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
/// let outage = SynthesizedOutagePackumentOutput::try_new(
///     SynthesizedOutagePackumentOutputConstructorParams {
///         output_form: ResolutionStageOutputForm::SynthesizedOutagePackument {
///             commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///             dist_tags_best_effort: true,
///         },
///         resolved_roots: vec![asset_root],
///         evidence_kind: OutageAliasEvidenceKind::SignedStatementMatchingIntegrity,
///         dist_tags_best_effort: true,
///         competing_roots: Vec::new(),
///     },
/// )?;
/// let prefetch = PrefetchedSetMatchOutput::try_new(PrefetchedSetMatchOutputConstructorParams {
///     output_form: ResolutionStageOutputForm::PrefetchedSetMatch {
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         locator_kind: SwarmLocatorKind::BitTorrentV1,
///         credential_form: CredentialForm::C12MpCat5Asset,
///         finality_mode: ResolutionStageFinalityMode::Resumable,
///     },
///     asset_root,
///     deployment_id,
///     held_parameter_set_digest: held_set,
///     set_match_status: SetMatchStatus::MatchedHeldDeployment,
///     pinned_and_seeding: true,
///     deferred_by: BTreeSet::new(),
/// })?;
/// let outage_ref: &SynthesizedOutagePackumentOutput = &outage;
/// let prefetch_ref: &PrefetchedSetMatchOutput = &prefetch;
///
/// // Act
/// let outage_future: ResolutionStageCallFuture<'_> = assert_send_future(Box::pin(async move {
///     Ok(ResolutionStageOutput::SynthesizedOutagePackument(
///         outage_ref.clone(),
///     ))
/// }));
/// let prefetch_future: ResolutionStageCallFuture<'_> = assert_send_future(Box::pin(async move {
///     Ok(ResolutionStageOutput::PrefetchedSetMatch(
///         prefetch_ref.clone(),
///     ))
/// }));
/// let outage_result = poll_ready(outage_future);
/// let prefetch_result = poll_ready(prefetch_future);
///
/// // Assert
/// assert_eq!(
///     outage_result,
///     Some(Ok(ResolutionStageOutput::SynthesizedOutagePackument(outage)))
/// );
/// assert!(matches!(
///     outage_result,
///     Some(Ok(ResolutionStageOutput::SynthesizedOutagePackument(ref out)))
///         if out.dist_tags_best_effort()
/// ));
/// assert_eq!(
///     prefetch_result,
///     Some(Ok(ResolutionStageOutput::PrefetchedSetMatch(prefetch)))
/// );
/// assert!(matches!(
///     prefetch_result,
///     Some(Ok(ResolutionStageOutput::PrefetchedSetMatch(ref out)))
///         if out.set_match_status().satisfies_set_match()
/// ));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub type ResolutionStageCallFuture<'a> =
    Pin<Box<dyn Future<Output = ResolutionStageCallReturn> + Send + 'a>>;

/// Dynamically dispatchable `Send + Sync` family port implemented by every `resolution-stage-port` concrete (`ResolutionStageIdentifier::HedgedResolution`) and invoked exclusively through `call` and `reconcile`.
///
/// # Examples
///
/// ```
/// // Covers: PR-03, PR-10, PR-12, LC-12, SI-13, SI-20
/// // Contract: IResolutionStagePort is dyn-compatible across Send + Sync object boundaries and dispatches invoke(&self, params, payload) -> ResolutionStageCallFuture<'_> directly for PR-10/LC-12 grant-request batching (zero decryption authorization on open state) and PR-12/SI-13/SI-20 independence and active readiness evaluation.
/// // Arrange: a minimal Send + Sync implementer boxed as Box<dyn IResolutionStagePort>, plus validated DefaultHedged plan params and Fresh payloads for EnqueueGrantRequestBatch and EvaluateIndependenceHealth.
/// // Act: invoke both operations through &dyn IResolutionStagePort and poll each returned Send future to completion.
/// // Assert: Box<dyn IResolutionStagePort> satisfies Send + Sync, EnqueueGrantRequestBatch yields EnqueuedGrantRequestBatchOutput whose DurableGrantRequestState::Open confers zero decryption authorization, and EvaluateIndependenceHealth yields EvaluatedIndependenceHealthOutput with project_independent() == true and overall_ready() == true.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::ready;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     SettlementOutcomeRecordVersion, build_execution_stage_idempotency_key, build_fencing_token,
///     build_input_fingerprint,
/// };
/// use boundary_wrappers::secret_wrapper::SecretCustodyClass;
/// use boundary_wrappers::single_use_wrapper::build_single_use_commit_receipt;
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, ReleaseCompatibilitySetFormDescriptor,
/// };
/// use protocol_products::deployment_identity::{
///     PrincipalIdFormDescriptor, build_deployment_id, build_parameter_set_digest, build_principal_id,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, SignedIntentFormDescriptor, build_caip2_chain_id,
///     build_signed_intent_product,
/// };
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
/// use protocol_products::merkle_commitment::build_ct_merkle_512_root;
/// use resolution_stage_port::declaration::{
///     ActiveHealthProbeStatus, AssetIndependenceReport, AssetIndependenceReportConstructorParams,
///     AssetIndependenceState, DurableGrantRequestState, EnqueueGrantRequestBatchInput,
///     EnqueuedGrantRequestBatchOutput, EnqueuedGrantRequestBatchOutputConstructorParams,
///     EvaluateIndependenceHealthInput, EvaluatedIndependenceHealthOutput,
///     EvaluatedIndependenceHealthOutputConstructorParams, GrantRequestAssetDisposition,
///     GrantRequestBatchEntry, HealthProbeComponent, MIN_GRANT_REQUEST_BATCH_SIZE,
///     MIN_GRANT_WAIT_BUDGET_MILLIS, MIN_HEALTH_PROBE_DEADLINE_MILLIS, MIN_HEDGE_DELAY_MILLIS,
///     MIN_PREFETCH_CONCURRENCY, ResolutionConsentState, ResolutionConsentStateConstructorParams,
///     ResolutionGrantRequestBatchPolicy, ResolutionGrantRequestBatchPolicyConstructorParams,
///     ResolutionHealthProbePolicy, ResolutionHealthProbePolicyConstructorParams,
///     ResolutionHedgeDeadlinePolicy, ResolutionHedgeDeadlinePolicyConstructorParams,
///     ResolutionOperatingMode, ResolutionPrefetchPolicy, ResolutionPrefetchPolicyConstructorParams,
///     ResolutionStageExecutionContext, ResolutionStageExecutionContextConstructorParams,
///     ResolutionStageFinalityMode, ResolutionStageFreshInput, ResolutionStageInputForm,
///     ResolutionStageInvocationEnvelope, ResolutionStageOperationKind, ResolutionStageOutput,
///     ResolutionStageOutputForm, ResolutionStagePayload, ResolutionStagePlanParameters,
///     ResolutionStagePlanParametersConstructorParams, ResolutionStagePortParams,
///     ResolutionStageUnconsumedSingleUseInputs,
/// };
/// use resolution_stage_port::error::{
///     ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
///     ResolutionStageError, ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParams,
/// };
/// use resolution_stage_port::port::{
///     IResolutionStagePort, ResolutionStageCallFuture, ResolutionStageCallReturn,
/// };
///
/// struct ExamplePort;
///
/// impl IResolutionStagePort for ExamplePort {
///     fn invoke<'a>(
///         &'a self,
///         params: ResolutionStagePortParams,
///         payload: ResolutionStagePayload,
///     ) -> ResolutionStageCallFuture<'a> {
///         let outcome: ResolutionStageCallReturn = match payload.envelope {
///             ResolutionStageInvocationEnvelope::Fresh(fresh) => match *fresh {
///                 ResolutionStageFreshInput::EnqueueGrantRequestBatch(input) => {
///                     let submitted = input
///                         .asset_entries
///                         .iter()
///                         .map(|entry| entry.asset_root)
///                         .collect();
///                     match EnqueuedGrantRequestBatchOutput::try_new(
///                         EnqueuedGrantRequestBatchOutputConstructorParams {
///                             output_form: params.expected_output_form,
///                             requester_principal: input.requester_principal,
///                             request_state: DurableGrantRequestState::Open,
///                             submitted_asset_roots: submitted,
///                             withdrawn_asset_roots: BTreeSet::new(),
///                             priced_notice_asset_roots: BTreeSet::new(),
///                             explicit_publisher_routed_roots: BTreeSet::new(),
///                             commit_receipts: vec![build_single_use_commit_receipt(
///                                 Default::default(),
///                             )],
///                         },
///                     ) {
///                         Ok(output) => Ok(ResolutionStageOutput::EnqueuedGrantRequestBatch(output)),
///                         Err(_) => unreachable!("validated example grant-batch output"),
///                     }
///                 }
///                 ResolutionStageFreshInput::EvaluateIndependenceHealth(input) => {
///                     let reports: Vec<AssetIndependenceReport> = input
///                         .asset_roots
///                         .iter()
///                         .map(|&asset_root| {
///                             AssetIndependenceReport::try_new(
///                                 AssetIndependenceReportConstructorParams {
///                                     asset_root,
///                                     plaintext_held: true,
///                                     ciphertext_and_sidecar_held: true,
///                                     credential_held: true,
///                                     set_matched: true,
///                                     state: AssetIndependenceState::Independent,
///                                     pending_reasons: BTreeSet::new(),
///                                 },
///                             )
///                             .expect("valid AssetIndependenceReport")
///                         })
///                         .collect();
///                     let probes: BTreeMap<HealthProbeComponent, ActiveHealthProbeStatus> = input
///                         .probe_components
///                         .iter()
///                         .map(|&component| {
///                             (component, ActiveHealthProbeStatus::ReadyActiveProbePassed)
///                         })
///                         .collect();
///                     match EvaluatedIndependenceHealthOutput::try_new(
///                         EvaluatedIndependenceHealthOutputConstructorParams {
///                             output_form: params.expected_output_form,
///                             operating_mode: params.plan_parameters.operating_mode(),
///                             asset_reports: reports,
///                             project_independent: true,
///                             component_probes: probes,
///                             overall_ready: true,
///                         },
///                     ) {
///                         Ok(output) => {
///                             Ok(ResolutionStageOutput::EvaluatedIndependenceHealth(output))
///                         }
///                         Err(_) => unreachable!("validated example health output"),
///                     }
///                 }
///                 ResolutionStageFreshInput::ResolvePackage(_)
///                 | ResolutionStageFreshInput::SynthesizeOutagePackument(_)
///                 | ResolutionStageFreshInput::PrefetchSetMatch(_) => Err(unexpected_refusal(
///                     params.plan_parameters.operating_mode(),
///                     payload.execution_context.operation_kind(),
///                 )),
///             },
///             ResolutionStageInvocationEnvelope::ResumeByKey(_) => Err(unexpected_refusal(
///                 params.plan_parameters.operating_mode(),
///                 payload.execution_context.operation_kind(),
///             )),
///         };
///         Box::pin(ready(outcome))
///     }
/// }
///
/// fn unexpected_refusal(
///     operating_mode: ResolutionOperatingMode,
///     operation_kind: ResolutionStageOperationKind,
/// ) -> ResolutionStageError {
///     ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
///         disposition: ResolutionStageDisposition::ValueRefusal,
///         operating_mode,
///         operation_kind,
///         failed_capability: ResolutionFailedCapability::FamilyDispatch,
///         recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
///         detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
///         unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
///     })
///     .expect("valid refusal error")
/// }
///
/// fn assert_send_sync_object(_port: &dyn IResolutionStagePort) {
///     fn require_send_sync<T: Send + Sync + ?Sized>() {}
///     require_send_sync::<dyn IResolutionStagePort>();
///     require_send_sync::<Box<dyn IResolutionStagePort>>();
/// }
///
/// fn poll_ready(mut future: ResolutionStageCallFuture<'_>) -> Option<ResolutionStageCallReturn> {
///     let mut cx = Context::from_waker(Waker::noop());
///     match future.as_mut().poll(&mut cx) {
///         Poll::Ready(outcome) => Some(outcome),
///         Poll::Pending => None,
///     }
/// }
///
/// // Arrange
/// let port: Box<dyn IResolutionStagePort> = Box::new(ExamplePort);
/// assert_send_sync_object(port.as_ref());
/// let mode = ResolutionOperatingMode::DefaultHedged;
/// let consent = ResolutionConsentState::try_new(ResolutionConsentStateConstructorParams {
///     operating_mode: mode,
///     automatic_grant_requests_consented: true,
///     ciphertext_prefetch_consented: true,
///     first_run_doubling_disclosed: true,
/// })?;
/// let hedge = ResolutionHedgeDeadlinePolicy::try_new(ResolutionHedgeDeadlinePolicyConstructorParams {
///     operating_mode: mode,
///     hedge_delay_millis: MIN_HEDGE_DELAY_MILLIS,
///     bounded_grant_wait_millis: MIN_GRANT_WAIT_BUDGET_MILLIS,
///     source_sequence: mode.canonical_source_sequence().to_vec(),
///     non_blocking_upstream_serve: true,
/// })?;
/// let batch_policy = ResolutionGrantRequestBatchPolicy::try_new(
///     ResolutionGrantRequestBatchPolicyConstructorParams {
///         max_batch_size: MIN_GRANT_REQUEST_BATCH_SIZE,
///         caip2_namespace: Caip2ChainNamespace::Eip155,
///         require_zero_price_on_base: true,
///         skip_held_absent_and_dead_roots: true,
///         priced_assets_notice_only: true,
///         require_key_and_pop_registration_ahead: true,
///     },
/// )?;
/// let prefetch_policy =
///     ResolutionPrefetchPolicy::try_new(ResolutionPrefetchPolicyConstructorParams {
///         max_concurrency: MIN_PREFETCH_CONCURRENCY,
///         respect_bandwidth_limit: true,
///         defer_on_metered_network: true,
///         defer_on_battery_power: true,
///         enforce_ciphertext_store_quota: true,
///         pin_and_seed_until_grant_lands: true,
///         refetch_on_set_mismatch: true,
///     })?;
/// let probe_policy =
///     ResolutionHealthProbePolicy::try_new(ResolutionHealthProbePolicyConstructorParams {
///         operating_mode: mode,
///         probe_deadline_millis: MIN_HEALTH_PROBE_DEADLINE_MILLIS,
///         required_components: BTreeSet::from(HealthProbeComponent::ALL),
///     })?;
/// let asset_root = build_ct_merkle_512_root(Default::default());
/// let make_plan = |operation_kind| {
///     ResolutionStagePlanParameters::try_new(ResolutionStagePlanParametersConstructorParams {
///         operating_mode: mode,
///         operation_kind,
///         consent_state: consent,
///         hedge_policy: hedge.clone(),
///         grant_batch_policy: Some(batch_policy),
///         prefetch_policy: Some(prefetch_policy),
///         health_probe_policy: probe_policy.clone(),
///         finality_mode: ResolutionStageFinalityMode::Compensable,
///         outage_packument_max_versions: 1,
///         admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
///     })
/// };
/// let make_context = |operation_kind, fencing_token| {
///     ResolutionStageExecutionContext::try_new(ResolutionStageExecutionContextConstructorParams {
///         operation_kind,
///         idempotency_key: build_execution_stage_idempotency_key(Default::default()),
///         fencing_token,
///         input_fingerprint: build_input_fingerprint(Default::default()),
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     })
/// };
/// let batch_input_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     caip2_namespace: Caip2ChainNamespace::Eip155,
///     finality_mode: ResolutionStageFinalityMode::Compensable,
/// };
/// let batch_params = ResolutionStagePortParams {
///     plan_parameters: make_plan(ResolutionStageOperationKind::EnqueueGrantRequestBatch)?,
///     accepted_input_form: batch_input_form,
///     expected_output_form: ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         caip2_namespace: Caip2ChainNamespace::Eip155,
///         finality_mode: ResolutionStageFinalityMode::Compensable,
///         open_request_authorizes_nothing: true,
///     },
/// };
/// let batch_payload = ResolutionStagePayload {
///     execution_context: make_context(
///         ResolutionStageOperationKind::EnqueueGrantRequestBatch,
///         Some(build_fencing_token(Default::default())),
///     )?,
///     envelope: ResolutionStageInvocationEnvelope::Fresh(Box::new(
///         ResolutionStageFreshInput::EnqueueGrantRequestBatch(EnqueueGrantRequestBatchInput {
///             input_form: batch_input_form,
///             requester_principal: build_principal_id(Default::default()),
///             caip2_chain_id: build_caip2_chain_id(Default::default()),
///             asset_entries: vec![GrantRequestBatchEntry {
///                 asset_root,
///                 deployment_id: Some(build_deployment_id(Default::default())),
///                 parameter_set_digest: Some(build_parameter_set_digest(Default::default())),
///                 authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
///                 is_priced: false,
///                 disposition: GrantRequestAssetDisposition::EligibleBatchedFree,
///             }],
///             signed_intents: vec![build_signed_intent_product(Default::default())],
///         }),
///     )),
/// };
/// let health_input_form = ResolutionStageInputForm::EvaluateIndependenceHealth {
///     operating_mode: mode,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     secret_custody_class: SecretCustodyClass::CustodyProtected,
/// };
/// let health_params = ResolutionStagePortParams {
///     plan_parameters: make_plan(ResolutionStageOperationKind::EvaluateIndependenceHealth)?,
///     accepted_input_form: health_input_form,
///     expected_output_form: ResolutionStageOutputForm::EvaluatedIndependenceHealth {
///         operating_mode: mode,
///         active_probe_verified: true,
///     },
/// };
/// let health_payload = ResolutionStagePayload {
///     execution_context: make_context(ResolutionStageOperationKind::EvaluateIndependenceHealth, None)?,
///     envelope: ResolutionStageInvocationEnvelope::Fresh(Box::new(
///         ResolutionStageFreshInput::EvaluateIndependenceHealth(EvaluateIndependenceHealthInput {
///             input_form: health_input_form,
///             asset_roots: BTreeSet::from([asset_root]),
///             probe_components: BTreeSet::from(HealthProbeComponent::ALL),
///         }),
///     )),
/// };
///
/// // Act
/// let batch_result = poll_ready(port.invoke(batch_params, batch_payload));
/// let health_result = poll_ready(port.invoke(health_params, health_payload));
///
/// // Assert
/// assert!(matches!(
///     batch_result,
///     Some(Ok(ResolutionStageOutput::EnqueuedGrantRequestBatch(ref out)))
///         if out.request_state() == DurableGrantRequestState::Open
///             && !out.request_state().confers_authorization_without_entitlement_view()
/// ));
/// assert!(matches!(
///     health_result,
///     Some(Ok(ResolutionStageOutput::EvaluatedIndependenceHealth(ref out)))
///         if out.project_independent() && out.overall_ready()
/// ));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IResolutionStagePort: Send + Sync {
    /// Executes one resolution-stage operation under validated [`ResolutionStagePortParams`] and move-only [`ResolutionStagePayload`], returning a `Send` future over [`ResolutionStageCallReturn`].
    fn invoke<'a>(
        &'a self,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a>;
}
