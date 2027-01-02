//! Public `dyn`-compatible `Send`-future [`IClaimVerifierPort`] trait, return aliases, and [`ClaimVerifierPortParams`] for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::{ClaimVerifierOutput, ClaimVerifierPayload, ClaimVerifierPlanParams};
use crate::error::ClaimVerifierError;

/// Named two-arm return alias pairing [`ClaimVerifierOutput`] and [`ClaimVerifierError`] directly with zero per-function wrapper (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
pub type ClaimVerifierPortReturn = Result<ClaimVerifierOutput, ClaimVerifierError>;

/// Family-named heap-allocated `Send` future alias returned by [`IClaimVerifierPort::invoke`] so trait-object invocations cross multithreaded async runtimes without `async fn` or `impl Trait` opaque returns (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
pub type ClaimVerifierCallFuture<'a> =
    Pin<Box<dyn Future<Output = ClaimVerifierPortReturn> + Send + 'a>>;

/// Call parameters handed to [`IClaimVerifierPort::invoke`], carrying validated stage [`ClaimVerifierPlanParams`] with zero collaborator handles and zero unvalidated boundary fields (`PC-03`, `PC-07`, `XA-11`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-07@v2, XA-11
/// // Contract: ClaimVerifierPortParams carries validated ClaimVerifierPlanParams with Clone, Eq, Ord, and Hash and zero collaborators.
/// // Arrange: two validated ClaimVerifierPlanParams for Attestor on eip155:8453 requiring CtClaimVoucherV1, PinnedMlDsa87Channel, MlDsa87Primary, and BaseDualClassical.
/// // Act: wrap both in ClaimVerifierPortParams, clone the first, insert into a BTreeSet and a HashSet, and read plan_params accessors.
/// // Assert: clone equals original, BTreeSet preserves deterministic ordering across both entries, HashSet deduplicates the clone to two entries, and plan_params retains Attestor, CtClaimVoucherV1 (PC-03), MlDsa87Primary + BaseDualClassical key forms (PC-07), and PinnedMlDsa87Channel (XA-11).
/// use std::collections::{BTreeSet, HashSet};
/// use claim_verifier_port::declaration::{
///     ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierPlanParams,
///     ClaimVerifierPlanParamsConstructorParams, ClaimVerifierVoucherVersion,
///     VerifierKeyFormDescriptor,
/// };
/// use claim_verifier_port::port::ClaimVerifierPortParams;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, ClaimProofClassIdentifier,
/// };
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
///
/// // Arrange
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8_453,
/// })?;
/// let key_forms = BTreeSet::from([
///     VerifierKeyFormDescriptor::MlDsa87Primary,
///     VerifierKeyFormDescriptor::BaseDualClassical,
/// ]);
/// let request_plan = ClaimVerifierPlanParams::try_new(ClaimVerifierPlanParamsConstructorParams {
///     member_id: ClaimVerifierIdentifier::Attestor,
///     operation_kind: ClaimVerifierOperationKind::RequestVoucher,
///     caip2_chain_id: chain_id.clone(),
///     required_voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///     required_tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     admitted_proof_classes: BTreeSet::from([ClaimProofClassIdentifier::Provenance]),
///     admitted_verifier_key_forms: key_forms.clone(),
///     allow_rotated_keys_for_verification: true,
///     max_voucher_ttl_seconds: 3_600,
///     call_deadline_millis: 15_000,
///     max_retry_attempts: 2,
/// })?;
/// let verify_plan = ClaimVerifierPlanParams::try_new(ClaimVerifierPlanParamsConstructorParams {
///     member_id: ClaimVerifierIdentifier::Attestor,
///     operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
///     caip2_chain_id: chain_id,
///     required_voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///     required_tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     admitted_proof_classes: BTreeSet::from([ClaimProofClassIdentifier::Provenance]),
///     admitted_verifier_key_forms: key_forms,
///     allow_rotated_keys_for_verification: true,
///     max_voucher_ttl_seconds: 3_600,
///     call_deadline_millis: 15_000,
///     max_retry_attempts: 2,
/// })?;
///
/// // Act
/// let first = ClaimVerifierPortParams {
///     plan_params: request_plan,
/// };
/// let second = ClaimVerifierPortParams {
///     plan_params: verify_plan,
/// };
/// let cloned = first.clone();
/// let ordered: BTreeSet<ClaimVerifierPortParams> =
///     BTreeSet::from([second.clone(), first.clone()]);
/// let hashed: HashSet<ClaimVerifierPortParams> =
///     HashSet::from([first.clone(), cloned.clone(), second.clone()]);
///
/// // Assert
/// assert_eq!(first, cloned);
/// assert_eq!(ordered.into_iter().collect::<Vec<_>>(), vec![first.clone(), second]);
/// assert_eq!(hashed.len(), 2);
/// assert_eq!(first.plan_params.member_id(), ClaimVerifierIdentifier::Attestor);
/// assert_eq!(
///     first.plan_params.required_voucher_version(),
///     ClaimVerifierVoucherVersion::CtClaimVoucherV1
/// );
/// assert_eq!(
///     first.plan_params.admitted_verifier_key_forms(),
///     &BTreeSet::from([
///         VerifierKeyFormDescriptor::MlDsa87Primary,
///         VerifierKeyFormDescriptor::BaseDualClassical,
///     ])
/// );
/// assert_eq!(
///     first.plan_params.required_tls_profile_form(),
///     TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierPortParams {
    /// Admitted stage plan parameters fixing member selection, operation kind, `CAIP-2` chain, voucher schema version, `XA-11` TLS profile, key forms, TTL, deadline, and retry bounds.
    pub plan_params: ClaimVerifierPlanParams,
}

/// Dynamically dispatchable `Send`-future family port requesting `CT-CLAIM-VOUCHER-V1` vouchers, querying active `VerifierKeys`, and verifying `ML-DSA-87` and `Base` dual signatures without leaking concrete, adapter, or vendor types (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-04, PC-06@v2, PC-07@v2, XA-11, X33
/// // Contract: IClaimVerifierPort is dyn-compatible behind Arc<dyn IClaimVerifierPort>, returns a Send ClaimVerifierCallFuture yielding ClaimVerifierPortReturn directly, and returns unconsumed single-use inputs by move on refusal.
/// // Arrange: an Arc<dyn IClaimVerifierPort> implementer refusing a RequestVoucher payload carrying a VerificationSecret SingleUseWrapper and First-Finder-independent upstream target over PinnedMlDsa87Channel.
/// // Act: invoke through Arc<dyn IClaimVerifierPort>, verify the returned future is Send, poll once with Waker::noop(), and consume the refusal via into_unconsumed.
/// // Assert: poll returns Ready(Err(err)) with ValueRefusal, RequestVoucher, None member_refusal_category, ExplicitNonceDeduplication refusal detail, and recovered SingleUseWrapper matching the original form descriptor.
/// use std::collections::BTreeSet;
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
/// use claim_verifier_port::declaration::{
///     ClaimSetEstablishmentPolicy, ClaimVerifierCallContext,
///     ClaimVerifierCallContextConstructorParams, ClaimVerifierIdentifier,
///     ClaimVerifierOperationKind, ClaimVerifierPayload, ClaimVerifierPayloadBody,
///     ClaimVerifierPlanParams, ClaimVerifierPlanParamsConstructorParams, ClaimVerifierSlotRelation,
///     ClaimVerifierUpstreamTargetConstructorParams, ClaimVerifierUpstreamTargetDescriptor,
///     ClaimVerifierVoucherVersion, ClaimVoucherRequestInput,
///     ClaimVoucherRequestInputConstructorParams, VerifierKeyFormDescriptor,
///     VoucherReplayKeyingPolicy, VoucherRequestInputForm,
/// };
/// use claim_verifier_port::error::{
///     ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierRefusalConstructorParams,
///     ClaimVerifierRefusalDetail, ClaimVerifierUnconsumedInput,
/// };
/// use claim_verifier_port::port::{
///     ClaimVerifierCallFuture, ClaimVerifierPortParams, ClaimVerifierPortReturn, IClaimVerifierPort,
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
///     TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
///     build_tls_profile_descriptor,
/// };
///
/// struct RefusingVerifierPort;
///
/// impl IClaimVerifierPort for RefusingVerifierPort {
///     fn invoke<'a>(
///         &'a self,
///         params: ClaimVerifierPortParams,
///         payload: ClaimVerifierPayload,
///     ) -> ClaimVerifierCallFuture<'a> {
///         let unconsumed = match payload.body {
///             ClaimVerifierPayloadBody::VoucherRequest(req) => {
///                 ClaimVerifierUnconsumedInput::VoucherRequest(Some(req.into_parts().raw_proof_material))
///             }
///             ClaimVerifierPayloadBody::KeyQuery(_) => ClaimVerifierUnconsumedInput::KeyQuery,
///             ClaimVerifierPayloadBody::VoucherVerification(verify) => {
///                 ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
///                     verify.into_parts().voucher,
///                 )))
///             }
///         };
///         let result: ClaimVerifierPortReturn = Err(ClaimVerifierError::family_refusal(
///             ClaimVerifierRefusalConstructorParams {
///                 member_id: params.plan_params.member_id(),
///                 unconsumed,
///                 detail: ClaimVerifierRefusalDetail::SlotRelationRefusal {
///                     relation: ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
///                 },
///             },
///         ));
///         Box::pin(ready(result))
///     }
/// }
///
/// fn assert_send_future<T: Send>(_value: &T) {}
///
/// // Arrange
/// let port: Arc<dyn IClaimVerifierPort> = Arc::new(RefusingVerifierPort);
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8_453,
/// })?;
/// let proof_form = SingleUseFormDescriptor::Unscoped {
///     secret_form: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: 32,
///     },
/// };
/// let raw_proof = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
///     form_descriptor: Some(proof_form),
///     material: None,
/// });
/// let request = ClaimVoucherRequestInput::try_new(ClaimVoucherRequestInputConstructorParams {
///     input_form: VoucherRequestInputForm {
///         voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///         voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
///         caip2_namespace: Caip2ChainNamespace::Eip155,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         proof_class: ClaimProofClassIdentifier::Provenance,
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         proof_material_form: proof_form,
///         replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
///         claim_set_policy: ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification,
///         max_covered_records: 32,
///     },
///     chain_id: chain_id.clone(),
///     registry_contract: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///             bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///         }),
///     })?,
///     claimant_identity: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///             bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///         }),
///     })?,
///     claimant_pq_commitment: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     claimant_param_set_digest: build_parameter_set_digest(
///         ParameterSetDigestConstructorParamsOverrides::default(),
///     ),
///     proof_class: ClaimProofClassIdentifier::Provenance,
///     upstream_target: ClaimVerifierUpstreamTargetDescriptor::try_new(
///         ClaimVerifierUpstreamTargetConstructorParams {
///             package_identifier: String::from("@chaintorrent/example-pkg"),
///             version_specifier_digest: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///             requested_max_covered_records: 32,
///         },
///     )?,
///     tls_profile: build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
///         form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
///         view: None,
///     }),
///     raw_proof_material: raw_proof,
///     evidence_fingerprint: build_input_fingerprint(
///         InputFingerprintConstructorParamsOverrides::default(),
///     ),
/// })?;
/// let payload = ClaimVerifierPayload {
///     context: ClaimVerifierCallContext::try_new(ClaimVerifierCallContextConstructorParams {
///         idempotency_key: build_execution_stage_idempotency_key(
///             ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
///         ),
///         call_timestamp_unix_seconds: 1_700_000_000,
///     })?,
///     body: ClaimVerifierPayloadBody::VoucherRequest(request),
/// };
/// let params = ClaimVerifierPortParams {
///     plan_params: ClaimVerifierPlanParams::try_new(ClaimVerifierPlanParamsConstructorParams {
///         member_id: ClaimVerifierIdentifier::Attestor,
///         operation_kind: ClaimVerifierOperationKind::RequestVoucher,
///         caip2_chain_id: chain_id,
///         required_voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///         required_tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         admitted_proof_classes: BTreeSet::from([ClaimProofClassIdentifier::Provenance]),
///         admitted_verifier_key_forms: BTreeSet::from([
///             VerifierKeyFormDescriptor::MlDsa87Primary,
///             VerifierKeyFormDescriptor::BaseDualClassical,
///         ]),
///         allow_rotated_keys_for_verification: true,
///         max_voucher_ttl_seconds: 3_600,
///         call_deadline_millis: 15_000,
///         max_retry_attempts: 2,
///     })?,
/// };
///
/// // Act
/// let mut fut = port.invoke(params, payload);
/// assert_send_future(&fut);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = Future::poll(fut.as_mut(), &mut cx);
///
/// // Assert
/// match outcome {
///     Poll::Ready(Err(err)) => {
///         assert_eq!(err.disposition(), ClaimVerifierDisposition::ValueRefusal);
///         assert_eq!(err.operation_kind(), ClaimVerifierOperationKind::RequestVoucher);
///         assert_eq!(err.member_refusal_category(), None);
///         assert_eq!(
///             err.refusal_detail(),
///             Some(&ClaimVerifierRefusalDetail::SlotRelationRefusal {
///                 relation: ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
///             })
///         );
///         assert!(matches!(
///             err.into_unconsumed(),
///             ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered))
///                 if recovered.form_descriptor() == proof_form
///         ));
///     }
///     Poll::Ready(Ok(_)) | Poll::Pending => unreachable!("stub port resolves Ready(Err)"),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IClaimVerifierPort: Send + Sync {
    /// Invokes the claim-verifier capability selected by `params.plan_params` over move-only `payload`, returning [`ClaimVerifierOutput`] or [`ClaimVerifierError`] directly inside [`ClaimVerifierCallFuture`].
    fn invoke<'a>(
        &'a self,
        params: ClaimVerifierPortParams,
        payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a>;
}
