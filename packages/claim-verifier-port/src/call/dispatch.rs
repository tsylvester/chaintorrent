//! Keys-only `Debug` for [`ClaimVerifierCallDeps`] and the sole production family call entrypoint [`call_claim_verifier`] with secret-free `tracing` telemetry and move-only single-use recovery.

use std::fmt::{Debug, Formatter};
use std::time::Instant;

use tracing::Instrument;

use crate::declaration::{ClaimVerifierIdentifier, ClaimVerifierPayload, ClaimVerifierPayloadBody};
use crate::error::{
    ClaimVerifierError, ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};
use crate::port::{ClaimVerifierCallFuture, ClaimVerifierPortParams};

use super::interface::{ClaimVerifierCallDeps, ClaimVerifierCallFn, ClaimVerifierCallParams};
use super::telemetry::{HexBytes, RefusalDetailSummary, elapsed_micros};

impl Debug for ClaimVerifierCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_keys: Vec<ClaimVerifierIdentifier> = self.members.keys().copied().collect();
        f.debug_struct("ClaimVerifierCallDeps")
            .field("members", &member_keys)
            .finish()
    }
}

/// Sole production family call entrypoint into the non-irreversible `claim-verifier-port` family (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
///
/// Dispatches exclusively over dynamically dispatchable [`crate::port::IClaimVerifierPort`] handles
/// keyed by closed [`ClaimVerifierIdentifier`] in [`ClaimVerifierCallDeps`], recovers every
/// unconsumed single-use input (`SingleUseWrapper` or `ClaimVoucherProduct`) by move on refusal,
/// emits secret-free structured `tracing` span and outcome events without holding any span-entry
/// guard across `.await`, and returns [`crate::declaration::ClaimVerifierOutput`] or
/// [`ClaimVerifierError`] directly inside [`ClaimVerifierCallFuture`].
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-MEMBER-DISPATCH-SUCCESS, BRANCH-CALL-MEMBER-DISPATCH-ERROR
/// // Contract: ClaimVerifierCallDeps::fmt renders sorted keys only, unselected identifiers return ValueRefusal/UnselectedIdentifier with single-use move recovery, registered members dispatch directly returning ClaimVerifierOutput, and member errors propagate unchanged.
/// // Arrange: an empty ClaimVerifierCallDeps alongside a populated ClaimVerifierCallDeps holding an in-memory IClaimVerifierPort returning Ok(QueriedKeys) for QueryKeys and Err(PreEffectFailure) with move recovery for RequestVoucher.
/// // Act: inspect Debug on populated deps, invoke call_claim_verifier on empty deps for RequestVoucher, and invoke call_claim_verifier on populated deps for both QueryKeys and RequestVoucher.
/// // Assert: Debug lists [Attestor], empty deps returns UnselectedIdentifier on Attestor recovering VoucherRequest(Some), QueryKeys returns Ok(QueriedKeys), and RequestVoucher error preserves PreEffectFailure, downcastable ExamplePortError source, and VoucherRequest(Some).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::{Future, ready};
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides,
///     InputFingerprintConstructorParamsOverrides, build_execution_stage_idempotency_key,
///     build_input_fingerprint,
/// };
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides,
///     build_single_use_wrapper,
/// };
/// use claim_verifier_port::call::{
///     ClaimVerifierCallDeps, ClaimVerifierCallParams, call_claim_verifier,
/// };
/// use claim_verifier_port::declaration::{
///     ClaimSetEstablishmentPolicy, ClaimVerifierCallContext,
///     ClaimVerifierCallContextConstructorParams, ClaimVerifierIdentifier,
///     ClaimVerifierOperationKind, ClaimVerifierOutput, ClaimVerifierOutputBody,
///     ClaimVerifierPayload, ClaimVerifierPayloadBody, ClaimVerifierPlanParams,
///     ClaimVerifierPlanParamsConstructorParams, ClaimVerifierUpstreamTargetConstructorParams,
///     ClaimVerifierUpstreamTargetDescriptor, ClaimVerifierVoucherVersion,
///     ClaimVoucherRequestInput, ClaimVoucherRequestInputConstructorParams,
///     QueriedVerifierKeysOutputForm, VerifierKeyFormDescriptor, VerifierKeyQueryInput,
///     VerifierKeyQueryInputConstructorParams, VerifierKeyQueryInputForm, VerifierKeyQueryOutput,
///     VerifierKeyQueryOutputConstructorParams, VerifierKeyRecord,
///     VerifierKeyRecordConstructorParams, VerifierKeySet, VerifierKeySetConstructorParams,
///     VerifierKeyStatus, VerifierKeyValidityWindow, VerifierKeyValidityWindowConstructorParams,
///     VoucherReplayKeyingPolicy, VoucherRequestInputForm,
/// };
/// use claim_verifier_port::error::{
///     ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
///     ClaimVerifierRecoveryAction, ClaimVerifierRefusalDetail, ClaimVerifierUnconsumedInput,
/// };
/// use claim_verifier_port::port::{
///     ClaimVerifierCallFuture, ClaimVerifierPortParams, IClaimVerifierPort,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
///     ParameterSetDigestConstructorParamsOverrides, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, build_parameter_set_digest,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, ClaimProofClassIdentifier,
///     ClaimVoucherFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     SignatureSchemeId, TlsProfileDescriptorConstructorParamsOverrides,
///     TlsProfileDescriptorFormDescriptor, build_tls_profile_descriptor,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ExamplePortError;
/// impl std::fmt::Display for ExamplePortError {
///     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         f.write_str("example port unavailable")
///     }
/// }
/// impl std::error::Error for ExamplePortError {}
///
/// struct ExampleVerifierPort;
/// impl IClaimVerifierPort for ExampleVerifierPort {
///     fn invoke<'a>(
///         &'a self,
///         params: ClaimVerifierPortParams,
///         payload: ClaimVerifierPayload,
///     ) -> ClaimVerifierCallFuture<'a> {
///         let outcome = match payload.body {
///             ClaimVerifierPayloadBody::KeyQuery(query) => {
///                 let form = query.input_form();
///                 let window = VerifierKeyValidityWindow::try_new(
///                     VerifierKeyValidityWindowConstructorParams {
///                         valid_from_unix_seconds: 1_700_000_000,
///                         valid_until_unix_seconds: 1_700_100_000,
///                     },
///                 )
///                 .expect("valid window");
///                 let record = VerifierKeyRecord::try_new(VerifierKeyRecordConstructorParams {
///                     verifier_key_id: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///                     key_form: form.verifier_key_form,
///                     scheme_id: SignatureSchemeId::MlDsa87,
///                     key_commitment: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
///                     status: VerifierKeyStatus::Active,
///                     validity_window: window,
///                 })
///                 .expect("valid key record");
///                 let keys = VerifierKeySet::try_new(VerifierKeySetConstructorParams {
///                     records: vec![record],
///                 })
///                 .expect("valid key set");
///                 let output =
///                     VerifierKeyQueryOutput::try_new(VerifierKeyQueryOutputConstructorParams {
///                         output_form: QueriedVerifierKeysOutputForm {
///                             caip2_namespace: form.caip2_namespace,
///                             principal_form: form.principal_form,
///                             verifier_key_form: form.verifier_key_form,
///                             max_keys_returned: form.max_keys_returned,
///                         },
///                         keys,
///                     })
///                     .expect("valid query output");
///                 Ok(ClaimVerifierOutput {
///                     body: ClaimVerifierOutputBody::QueriedKeys(output),
///                 })
///             }
///             ClaimVerifierPayloadBody::VoucherRequest(req) => Err(
///                 ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
///                     member_id: params.plan_params.member_id(),
///                     unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
///                         req.into_parts().raw_proof_material,
///                     )),
///                     source: Box::new(ExamplePortError),
///                 }),
///             ),
///             ClaimVerifierPayloadBody::VoucherVerification(verify) => Err(
///                 ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
///                     member_id: params.plan_params.member_id(),
///                     unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(
///                         Box::new(verify.into_parts().voucher),
///                     )),
///                     source: Box::new(ExamplePortError),
///                 }),
///             ),
///         };
///         Box::pin(ready(outcome))
///     }
/// }
///
/// fn poll_now(
///     mut fut: ClaimVerifierCallFuture<'_>,
/// ) -> claim_verifier_port::port::ClaimVerifierPortReturn {
///     let mut cx = Context::from_waker(Waker::noop());
///     match Future::poll(fut.as_mut(), &mut cx) {
///         Poll::Ready(out) => out,
///         Poll::Pending => panic!("ready future unexpectedly pending"),
///     }
/// }
///
/// fn make_request_payload(
///     chain_id: &Caip2ChainId,
///     registry: &PrincipalId,
///     claimant: &PrincipalId,
///     context: ClaimVerifierCallContext,
/// ) -> ClaimVerifierPayload {
///     let proof_form = SingleUseFormDescriptor::Unscoped {
///         secret_form: SecretFormDescriptor::VerificationSecret {
///             declared_byte_length: 32,
///         },
///     };
///     let req = ClaimVoucherRequestInput::try_new(ClaimVoucherRequestInputConstructorParams {
///         input_form: VoucherRequestInputForm {
///             voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///             voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
///             caip2_namespace: Caip2ChainNamespace::Eip155,
///             principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///             proof_class: ClaimProofClassIdentifier::Provenance,
///             tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///             proof_material_form: proof_form,
///             replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
///             claim_set_policy: ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification,
///             max_covered_records: 32,
///         },
///         chain_id: chain_id.clone(),
///         registry_contract: registry.clone(),
///         claimant_identity: claimant.clone(),
///         claimant_pq_commitment: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///         claimant_param_set_digest: build_parameter_set_digest(
///             ParameterSetDigestConstructorParamsOverrides::default(),
///         ),
///         proof_class: ClaimProofClassIdentifier::Provenance,
///         upstream_target: ClaimVerifierUpstreamTargetDescriptor::try_new(
///             ClaimVerifierUpstreamTargetConstructorParams {
///                 package_identifier: String::from("@chaintorrent/example-pkg"),
///                 version_specifier_digest: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///                 requested_max_covered_records: 32,
///             },
///         )
///         .expect("valid target"),
///         tls_profile: build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
///             form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
///             view: None,
///         }),
///         raw_proof_material: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
///             form_descriptor: Some(proof_form),
///             material: None,
///         }),
///         evidence_fingerprint: build_input_fingerprint(
///             InputFingerprintConstructorParamsOverrides::default(),
///         ),
///     })
///     .expect("valid request");
///     ClaimVerifierPayload {
///         context,
///         body: ClaimVerifierPayloadBody::VoucherRequest(req),
///     }
/// }
///
/// // Arrange
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8_453,
/// })?;
/// let registry = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let claimant = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let context = ClaimVerifierCallContext::try_new(ClaimVerifierCallContextConstructorParams {
///     idempotency_key: build_execution_stage_idempotency_key(
///         ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
///     ),
///     call_timestamp_unix_seconds: 1_700_000_000,
/// })?;
/// let key_forms = BTreeSet::from([
///     VerifierKeyFormDescriptor::MlDsa87Primary,
///     VerifierKeyFormDescriptor::BaseDualClassical,
/// ]);
/// let empty_deps = ClaimVerifierCallDeps {
///     members: BTreeMap::new(),
/// };
/// let deps = ClaimVerifierCallDeps {
///     members: BTreeMap::from([(
///         ClaimVerifierIdentifier::Attestor,
///         Arc::new(ExampleVerifierPort) as Arc<dyn IClaimVerifierPort>,
///     )]),
/// };
/// let req_params = ClaimVerifierCallParams {
///     plan_params: ClaimVerifierPlanParams::try_new(ClaimVerifierPlanParamsConstructorParams {
///         member_id: ClaimVerifierIdentifier::Attestor,
///         operation_kind: ClaimVerifierOperationKind::RequestVoucher,
///         caip2_chain_id: chain_id.clone(),
///         required_voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///         required_tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         admitted_proof_classes: BTreeSet::from([ClaimProofClassIdentifier::Provenance]),
///         admitted_verifier_key_forms: key_forms.clone(),
///         allow_rotated_keys_for_verification: true,
///         max_voucher_ttl_seconds: 3_600,
///         call_deadline_millis: 15_000,
///         max_retry_attempts: 2,
///     })?,
/// };
/// let query_params = ClaimVerifierCallParams {
///     plan_params: ClaimVerifierPlanParams::try_new(ClaimVerifierPlanParamsConstructorParams {
///         member_id: ClaimVerifierIdentifier::Attestor,
///         operation_kind: ClaimVerifierOperationKind::QueryKeys,
///         caip2_chain_id: chain_id.clone(),
///         required_voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///         required_tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         admitted_proof_classes: BTreeSet::from([ClaimProofClassIdentifier::Provenance]),
///         admitted_verifier_key_forms: key_forms,
///         allow_rotated_keys_for_verification: true,
///         max_voucher_ttl_seconds: 3_600,
///         call_deadline_millis: 15_000,
///         max_retry_attempts: 2,
///     })?,
/// };
/// let req_payload_a = make_request_payload(&chain_id, &registry, &claimant, context);
/// let req_payload_b = make_request_payload(&chain_id, &registry, &claimant, context);
/// let query_payload = ClaimVerifierPayload {
///     context,
///     body: ClaimVerifierPayloadBody::KeyQuery(VerifierKeyQueryInput::try_new(
///         VerifierKeyQueryInputConstructorParams {
///             input_form: VerifierKeyQueryInputForm {
///                 caip2_namespace: Caip2ChainNamespace::Eip155,
///                 principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///                 verifier_key_form: VerifierKeyFormDescriptor::MlDsa87Primary,
///                 tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///                 max_keys_returned: 16,
///             },
///             chain_id,
///             registry_contract: registry,
///             tls_profile: build_tls_profile_descriptor(
///                 TlsProfileDescriptorConstructorParamsOverrides {
///                     form_descriptor: Some(
///                         TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///                     ),
///                     view: None,
///                 },
///             ),
///             filter_verifier_key_id: None,
///         },
///     )?),
/// };
///
/// // Act
/// let debug_text = format!("{deps:?}");
/// let unselected_err = poll_now(call_claim_verifier(&empty_deps, req_params.clone(), req_payload_a))
///     .expect_err("empty deps refuses unselected member");
/// let query_output = poll_now(call_claim_verifier(&deps, query_params, query_payload))
///     .expect("registered member returns queried keys");
/// let member_err = poll_now(call_claim_verifier(&deps, req_params, req_payload_b))
///     .expect_err("registered member propagates pre-effect failure");
///
/// // Assert
/// assert_eq!(debug_text, "ClaimVerifierCallDeps { members: [Attestor] }");
/// assert_eq!(unselected_err.member_id(), ClaimVerifierIdentifier::Attestor);
/// assert_eq!(unselected_err.operation_kind(), ClaimVerifierOperationKind::RequestVoucher);
/// assert_eq!(unselected_err.disposition(), ClaimVerifierDisposition::ValueRefusal);
/// assert_eq!(
///     unselected_err.refusal_detail(),
///     Some(&ClaimVerifierRefusalDetail::UnselectedIdentifier)
/// );
/// assert_eq!(
///     unselected_err.recovery_action(),
///     ClaimVerifierRecoveryAction::SelectConfiguredMember
/// );
/// assert!(unselected_err.member_source().is_none());
/// assert!(matches!(
///     unselected_err.into_unconsumed(),
///     ClaimVerifierUnconsumedInput::VoucherRequest(Some(_))
/// ));
/// assert_eq!(query_output.operation_kind(), ClaimVerifierOperationKind::QueryKeys);
/// assert_eq!(member_err.member_id(), ClaimVerifierIdentifier::Attestor);
/// assert_eq!(member_err.operation_kind(), ClaimVerifierOperationKind::RequestVoucher);
/// assert_eq!(member_err.disposition(), ClaimVerifierDisposition::PreEffectFailure);
/// assert_eq!(
///     member_err
///         .member_source()
///         .and_then(|src| src.downcast_ref::<ExamplePortError>()),
///     Some(&ExamplePortError)
/// );
/// assert!(matches!(
///     member_err.into_unconsumed(),
///     ClaimVerifierUnconsumedInput::VoucherRequest(Some(_))
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_claim_verifier<'a>(
    deps: &'a ClaimVerifierCallDeps,
    params: ClaimVerifierCallParams,
    payload: ClaimVerifierPayload,
) -> ClaimVerifierCallFuture<'a> {
    let member_id = params.plan_params.member_id();
    let operation_kind = params.plan_params.operation_kind();
    let input_form = payload.input_form_descriptor();
    let idempotency_key = payload.context.idempotency_key();
    let span = tracing::info_span!(
        "claim_verifier_port.call_claim_verifier",
        scope_kind = idempotency_key.execution_scope_kind().name(),
        issued_at_unix_millis = idempotency_key.issued_at_unix_millis(),
        correlation_id = %HexBytes(idempotency_key.correlation_id()),
        stage_identity_digest = %HexBytes(idempotency_key.stage_identity_digest()),
        call_timestamp_unix_seconds = payload.context.call_timestamp_unix_seconds(),
        member = member_id.name(),
        operation = operation_kind.name(),
        input_form = ?input_form,
    );
    let member = deps.members.get(&member_id);

    Box::pin(
        async move {
            let started_at = Instant::now();
            match member {
                None => {
                    let unconsumed = match payload.body {
                        ClaimVerifierPayloadBody::VoucherRequest(req) => {
                            ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                                req.into_parts().raw_proof_material,
                            ))
                        }
                        ClaimVerifierPayloadBody::KeyQuery(_) => {
                            ClaimVerifierUnconsumedInput::KeyQuery
                        }
                        ClaimVerifierPayloadBody::VoucherVerification(verify) => {
                            ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                                verify.into_parts().voucher,
                            )))
                        }
                    };
                    let error =
                        ClaimVerifierError::family_refusal(ClaimVerifierRefusalConstructorParams {
                            member_id,
                            unconsumed,
                            detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
                        });
                    tracing::warn!(
                        correlation_id = %HexBytes(idempotency_key.correlation_id()),
                        stage_identity_digest = %HexBytes(idempotency_key.stage_identity_digest()),
                        member = error.member_id().name(),
                        operation = error.operation_kind().name(),
                        input_form = ?input_form,
                        disposition = error.disposition().name(),
                        refusal_detail = %RefusalDetailSummary(error.refusal_detail()),
                        recovery_action = error.recovery_action().name(),
                        duration_micros = elapsed_micros(started_at),
                        "claim_verifier family call refused: unselected identifier"
                    );
                    Err(error)
                }
                Some(port) => {
                    let outcome = port
                        .invoke(
                            ClaimVerifierPortParams {
                                plan_params: params.plan_params,
                            },
                            payload,
                        )
                        .await;
                    match outcome {
                        Ok(output) => {
                            let output_form = output.output_form_descriptor();
                            tracing::info!(
                                member = member_id.name(),
                                operation = output.operation_kind().name(),
                                output_form = ?output_form,
                                duration_micros = elapsed_micros(started_at),
                                "claim_verifier family call succeeded"
                            );
                            Ok(output)
                        }
                        Err(error) => {
                            tracing::warn!(
                                member = error.member_id().name(),
                                operation = error.operation_kind().name(),
                                disposition = error.disposition().name(),
                                recovery_action = error.recovery_action().name(),
                                refusal_detail = %RefusalDetailSummary(error.refusal_detail()),
                                duration_micros = elapsed_micros(started_at),
                                "claim_verifier family call returned error"
                            );
                            Err(error)
                        }
                    }
                }
            }
        }
        .instrument(span),
    )
}

const _: ClaimVerifierCallFn = call_claim_verifier;
