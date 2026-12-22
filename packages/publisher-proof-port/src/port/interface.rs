//! Dynamically dispatchable [`IPublisherProofPort`] trait, direct two-arm [`PublisherProofPortReturn`] and `Send` [`PublisherProofPortFuture`] aliases, and [`PublisherProofPortParams`] and [`PublisherProofPortPayload`] boundary structs for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::declaration::{
    PublisherProofEvidenceProduct, PublisherProofPlanParams, PublisherProofVerdictProduct,
};
use crate::error::PublisherProofError;

/// Direct two-arm port return pairing [`PublisherProofVerdictProduct`] with [`PublisherProofError`] without a per-function return wrapper (`PC-01`, `PC-02`, `PC-03`).
pub type PublisherProofPortReturn = Result<PublisherProofVerdictProduct, PublisherProofError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`IPublisherProofPort::verify_proof`] across multi-threaded async runtimes (`PC-01`, `PC-02`, `PC-03`).
pub type PublisherProofPortFuture<'a> =
    Pin<Box<dyn Future<Output = PublisherProofPortReturn> + Send + 'a>>;

/// Validated port call parameter object carrying pre-validated [`PublisherProofPlanParams`] across [`IPublisherProofPort::verify_proof`] without member-routing or vendor fields (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03
/// // Contract: PublisherProofPortParams wraps pre-validated PublisherProofPlanParams enforcing ExplicitPublisher versus FirstFinderEscrow separation and Sigstore provenance strength precedence over maintainer OAuth.
/// // Arrange: construct validated ExplicitPublishing (Available provenance) and EscrowClaim (Absent provenance) PublisherProofPlanParams instances.
/// // Act: wrap both in PublisherProofPortParams, copy and compare them via Eq/Ord, and query admits_member for Provenance and MaintainerOauth.
/// // Assert: copied_params equals explicit_params, explicit_params orders before escrow_params, ExplicitPublishing preserves ExplicitPublisher, admits Provenance, and refuses MaintainerOauth under Available provenance, while EscrowClaim preserves FirstFinderEscrow and admits both classes when provenance is Absent.
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
/// use publisher_proof_port::declaration::{
///     PackageProvenanceAvailability, PublisherProofIdentifier, PublisherProofPlanParams,
///     PublisherProofPlanParamsConstructorParams, PublisherProofPurpose,
/// };
/// use publisher_proof_port::port::PublisherProofPortParams;
///
/// // Arrange
/// let explicit_plan = PublisherProofPlanParams::try_new(
///     PublisherProofPlanParamsConstructorParams {
///         proof_purpose: PublisherProofPurpose::ExplicitPublishing,
///         authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         provenance_availability: PackageProvenanceAvailability::Available,
///         minimum_proof_class: ClaimProofClassIdentifier::Provenance,
///         max_proof_validity_window_seconds: 3_600,
///     },
/// )?;
/// let escrow_plan = PublisherProofPlanParams::try_new(
///     PublisherProofPlanParamsConstructorParams {
///         proof_purpose: PublisherProofPurpose::EscrowClaim,
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         provenance_availability: PackageProvenanceAvailability::Absent,
///         minimum_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
///         max_proof_validity_window_seconds: 1_800,
///     },
/// )?;
///
/// // Act
/// let explicit_params = PublisherProofPortParams {
///     plan_params: explicit_plan,
/// };
/// let copied_params = explicit_params;
/// let escrow_params = PublisherProofPortParams {
///     plan_params: escrow_plan,
/// };
///
/// // Assert
/// assert_eq!(copied_params, explicit_params);
/// assert!(explicit_params < escrow_params);
/// assert_eq!(
///     explicit_params.plan_params.authority_posture(),
///     DeploymentAuthorityPosture::ExplicitPublisher
/// );
/// assert!(explicit_params
///     .plan_params
///     .admits_member(PublisherProofIdentifier::Provenance));
/// assert!(!explicit_params
///     .plan_params
///     .admits_member(PublisherProofIdentifier::MaintainerOauth));
/// assert_eq!(
///     escrow_params.plan_params.authority_posture(),
///     DeploymentAuthorityPosture::FirstFinderEscrow
/// );
/// assert!(escrow_params
///     .plan_params
///     .admits_member(PublisherProofIdentifier::Provenance));
/// assert!(escrow_params
///     .plan_params
///     .admits_member(PublisherProofIdentifier::MaintainerOauth));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherProofPortParams {
    /// Pre-validated stage plan parameters fixing proof purpose, authority posture, principal form, provenance availability, minimum proof class, and maximum proof validity window.
    pub plan_params: PublisherProofPlanParams,
}

/// Per-run port call payload pairing a narrowed [`ExecutionStageIdempotencyKey`] with fresh secret-wrapped [`PublisherProofEvidenceProduct`] custody for [`IPublisherProofPort::verify_proof`] (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03
/// // Contract: PublisherProofPortPayload carries an execution-scoped ExecutionStageIdempotencyKey and cloneable PublisherProofEvidenceProduct while rendering only non-secret metadata and evidence form descriptor in Debug.
/// // Arrange: construct an ExecutionStageIdempotencyKey (StageExecution) and a SigstoreProvenance PublisherProofEvidenceProduct holding sentinel OAuth token bytes.
/// // Act: assemble PublisherProofPortPayload, clone it, and format it via std::fmt::Debug.
/// // Assert: cloned metadata and evidence form descriptor match, Debug names PublisherProofPortPayload and SigstoreProvenance, and Debug omits the raw OAuth token bytes.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::compatibility_suite::UpstreamAttestationPresence;
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
/// use publisher_proof_port::declaration::{
///     PublisherProofEvidenceConstructorParams, PublisherProofEvidenceFormDescriptor,
///     PublisherProofEvidenceProduct, PublisherProofEvidenceView, PublisherProofPurpose,
///     SigstoreProvenanceEvidenceView, SigstoreTransparencyPolicy,
/// };
/// use publisher_proof_port::port::PublisherProofPortPayload;
///
/// // Arrange
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let range_digest = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x33_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let token = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: 24,
///     },
///     secret_bytes: b"SECRET_OAUTH_SENTINEL_99".to_vec(),
/// })?;
/// let form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
///     purpose: PublisherProofPurpose::ExplicitPublishing,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
/// };
/// let evidence = PublisherProofEvidenceProduct::try_new(PublisherProofEvidenceConstructorParams {
///     form_descriptor: form,
///     view: PublisherProofEvidenceView::SigstoreProvenance(SigstoreProvenanceEvidenceView {
///         purpose: PublisherProofPurpose::ExplicitPublishing,
///         transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///         claimant_principal: principal,
///         package_namespace: "npm".to_owned(),
///         package_name: "@chaintorrent/example".to_owned(),
///         target_version_range_digest: range_digest,
///         upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
///         sigstore_signature_scheme: SignatureSchemeId::EcdsaP256,
///         sigstore_bundle_bytes: vec![0xA5_u8; 32],
///         repository_uri: "https://github.com/chaintorrent/example".to_owned(),
///         github_oauth_token: token,
///         presented_at_unix_seconds: 1_700_000_100,
///     }),
/// })?;
///
/// // Act
/// let payload = PublisherProofPortPayload {
///     idempotency_key,
///     evidence,
/// };
/// let cloned = payload.clone();
/// let debug_text = format!("{payload:?}");
///
/// // Assert
/// assert_eq!(
///     cloned.idempotency_key.execution_scope_kind(),
///     ExecutionIdempotencyScopeKind::StageExecution
/// );
/// assert_eq!(
///     cloned.evidence.form_descriptor(),
///     PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
///         purpose: PublisherProofPurpose::ExplicitPublishing,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///     }
/// );
/// assert!(debug_text.contains("PublisherProofPortPayload"));
/// assert!(debug_text.contains("SigstoreProvenance"));
/// assert!(!debug_text.contains("SECRET_OAUTH_SENTINEL_99"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PublisherProofPortPayload {
    /// Narrowed execution-scoped idempotency key carrying non-secret per-run tracing and request correlation context.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Fresh secret-wrapped evidence boundary product for the sole `PublisherProofInputSlot::Evidence` slot.
    pub evidence: PublisherProofEvidenceProduct,
}

/// Cohesive, `dyn`-compatible `Send + Sync` publisher-proof family port verifying strength-ordered Sigstore provenance and maintainer OAuth evidence (`PC-01`, `PC-02`, `PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, PC-03
/// // Contract: IPublisherProofPort dispatches dynamically behind &dyn and Box<dyn>, returning a Send PublisherProofPortFuture that emits a verified PublisherProofVerdictProduct on valid provenance evidence and ValueRefusal on authority-posture mismatch.
/// // Arrange: a local ExampleProvenancePort implementing IPublisherProofPort, ExplicitPublishing plan parameters, a matching SigstoreProvenance payload, and an EscrowClaim evidence payload.
/// // Act: dispatch verify_proof via &dyn IPublisherProofPort for valid evidence and via Box<dyn IPublisherProofPort> for mismatched authority posture, polling each Send future.
/// // Assert: the valid call resolves to Ok(PublisherProofVerdictProduct) matching the expected Provenance verdict form descriptor with ExplicitPublisher posture, Provenance proof class, and SignedSourceStatement attestation presence, while the mismatched call resolves to the exact expected whole PublisherProofError carrying ValueRefusal, Provenance member identifier, and AuthorityPostureMismatch.
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, UpstreamAttestationPresence,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
/// use protocol_products::key_commitment::SignatureSchemeId;
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
/// use publisher_proof_port::declaration::{
///     PackageProvenanceAvailability, PublisherProofEvidenceConstructorParams,
///     PublisherProofEvidenceFormDescriptor, PublisherProofEvidenceProduct,
///     PublisherProofEvidenceReceiptParams, PublisherProofEvidenceView, PublisherProofIdentifier,
///     PublisherProofPlanParams, PublisherProofPlanParamsConstructorParams, PublisherProofPurpose,
///     PublisherProofVerdictConstructorParams, PublisherProofVerdictFormDescriptor,
///     PublisherProofVerdictProduct, PublisherProofVerdictReceiptParams, PublisherProofVerdictView,
///     SigstoreProvenanceEvidenceView, SigstoreTransparencyPolicy, VerifiedProvenanceVerdictView,
/// };
/// use publisher_proof_port::error::{
///     PublisherProofDisposition, PublisherProofError, PublisherProofRefusalDetail,
///     PublisherProofRefusalErrorParams,
/// };
/// use publisher_proof_port::port::{
///     IPublisherProofPort, PublisherProofPortFuture, PublisherProofPortParams,
///     PublisherProofPortPayload,
/// };
///
/// struct ExampleProvenancePort;
///
/// impl IPublisherProofPort for ExampleProvenancePort {
///     fn verify_proof<'a>(
///         &'a self,
///         params: PublisherProofPortParams,
///         payload: PublisherProofPortPayload,
///     ) -> PublisherProofPortFuture<'a> {
///         Box::pin(async move {
///             let evidence_form = payload.evidence.form_descriptor();
///             if evidence_form.purpose() != params.plan_params.proof_purpose() {
///                 return Err(PublisherProofError::from_refusal_detail(
///                     PublisherProofRefusalErrorParams {
///                         disposition: PublisherProofDisposition::ValueRefusal,
///                         member_identifier: Some(PublisherProofIdentifier::Provenance),
///                         detail: PublisherProofRefusalDetail::AuthorityPostureMismatch {
///                             purpose: params.plan_params.proof_purpose(),
///                             expected_posture: params.plan_params.authority_posture(),
///                             actual_posture: evidence_form.required_authority_posture(),
///                         },
///                     },
///                 ));
///             }
///             let decoded = payload
///                 .evidence
///                 .decode_receipt(PublisherProofEvidenceReceiptParams {
///                     accepted_form: evidence_form,
///                 })
///                 .map_err(|err| {
///                     PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
///                         disposition: PublisherProofDisposition::ValueRefusal,
///                         member_identifier: Some(PublisherProofIdentifier::Provenance),
///                         detail: PublisherProofRefusalDetail::Declaration(err),
///                     })
///                 })?;
///             let view = match decoded {
///                 PublisherProofEvidenceView::SigstoreProvenance(view) => view,
///                 PublisherProofEvidenceView::MaintainerOauth(_) => {
///                     return Err(PublisherProofError::from_refusal_detail(
///                         PublisherProofRefusalErrorParams {
///                             disposition: PublisherProofDisposition::ValueRefusal,
///                             member_identifier: Some(PublisherProofIdentifier::Provenance),
///                             detail: PublisherProofRefusalDetail::ProvenanceRequired {
///                                 availability: params.plan_params.provenance_availability(),
///                                 presented_identifier: PublisherProofIdentifier::MaintainerOauth,
///                             },
///                         },
///                     ));
///                 }
///             };
///             let verified_at = view.presented_at_unix_seconds;
///             let expires_at = verified_at
///                 .saturating_add(params.plan_params.max_proof_validity_window_seconds());
///             let bundle_digest = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///                 bytes: [0x77_u8; MERKLE_ROOT_BYTE_LENGTH],
///             })
///             .map_err(|err| {
///                 PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
///                     disposition: PublisherProofDisposition::ValueRefusal,
///                     member_identifier: Some(PublisherProofIdentifier::Provenance),
///                     detail: PublisherProofRefusalDetail::Declaration(
///                         publisher_proof_port::declaration::PublisherProofDeclarationError::MerkleCommitment(err),
///                     ),
///                 })
///             })?;
///             PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
///                 form_descriptor: evidence_form.emitted_verdict_form(),
///                 view: PublisherProofVerdictView::Provenance(VerifiedProvenanceVerdictView {
///                     purpose: view.purpose,
///                     transparency_policy: view.transparency_policy,
///                     authority_posture: params.plan_params.authority_posture(),
///                     proof_class: ClaimProofClassIdentifier::Provenance,
///                     claimant_principal: view.claimant_principal,
///                     package_namespace: view.package_namespace,
///                     package_name: view.package_name,
///                     claim_set_root: view.target_version_range_digest,
///                     covered_version_count: 1,
///                     upstream_attestation_presence: view.upstream_attestation_presence,
///                     verified_repository_uri: view.repository_uri,
///                     sigstore_bundle_digest: bundle_digest,
///                     verified_at_unix_seconds: verified_at,
///                     expires_at_unix_seconds: expires_at,
///                 }),
///             })
///             .map_err(|err| {
///                 PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
///                     disposition: PublisherProofDisposition::ValueRefusal,
///                     member_identifier: Some(PublisherProofIdentifier::Provenance),
///                     detail: PublisherProofRefusalDetail::Declaration(err),
///                 })
///             })
///         })
///     }
/// }
///
/// fn build_evidence(
///     purpose: PublisherProofPurpose,
/// ) -> Result<PublisherProofEvidenceProduct, Box<dyn std::error::Error>> {
///     let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///             bytes: [0x24_u8; EVM_PRINCIPAL_ID_BYTES],
///         }),
///     })?;
///     let range_digest = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///         bytes: [0x33_u8; MERKLE_ROOT_BYTE_LENGTH],
///     })?;
///     let token = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: SecretFormDescriptor::VerificationSecret {
///             declared_byte_length: 20,
///         },
///         secret_bytes: b"gho_example_token_01".to_vec(),
///     })?;
///     let form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
///         purpose,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///     };
///     Ok(PublisherProofEvidenceProduct::try_new(
///         PublisherProofEvidenceConstructorParams {
///             form_descriptor: form,
///             view: PublisherProofEvidenceView::SigstoreProvenance(SigstoreProvenanceEvidenceView {
///                 purpose,
///                 transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
///                 claimant_principal: principal,
///                 package_namespace: "npm".to_owned(),
///                 package_name: "@chaintorrent/example".to_owned(),
///                 target_version_range_digest: range_digest,
///                 upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
///                 sigstore_signature_scheme: SignatureSchemeId::EcdsaP256,
///                 sigstore_bundle_bytes: vec![0xA5_u8; 32],
///                 repository_uri: "https://github.com/chaintorrent/example".to_owned(),
///                 github_oauth_token: token,
///                 presented_at_unix_seconds: 1_700_000_100,
///             }),
///         },
///     )?)
/// }
///
/// // Arrange
/// let params = PublisherProofPortParams {
///     plan_params: PublisherProofPlanParams::try_new(PublisherProofPlanParamsConstructorParams {
///         proof_purpose: PublisherProofPurpose::ExplicitPublishing,
///         authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         provenance_availability: PackageProvenanceAvailability::Available,
///         minimum_proof_class: ClaimProofClassIdentifier::Provenance,
///         max_proof_validity_window_seconds: 3_600,
///     })?,
/// };
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let valid_evidence = build_evidence(PublisherProofPurpose::ExplicitPublishing)?;
/// let expected_verdict_form = PublisherProofVerdictFormDescriptor::Provenance {
///     purpose: PublisherProofPurpose::ExplicitPublishing,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
/// };
/// let mismatched_evidence = build_evidence(PublisherProofPurpose::EscrowClaim)?;
/// let concrete = ExampleProvenancePort;
/// let ref_port: &dyn IPublisherProofPort = &concrete;
/// let boxed_port: Box<dyn IPublisherProofPort> = Box::new(ExampleProvenancePort);
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut ok_future = ref_port.verify_proof(
///     params,
///     PublisherProofPortPayload {
///         idempotency_key,
///         evidence: valid_evidence,
///     },
/// );
/// let verdict = match Pin::as_mut(&mut ok_future).poll(&mut cx) {
///     Poll::Ready(result) => result?,
///     Poll::Pending => panic!("ready future unexpectedly returned Pending"),
/// };
/// let decoded_verdict = verdict.decode_receipt(PublisherProofVerdictReceiptParams {
///     accepted_form: expected_verdict_form,
/// })?;
/// let mut err_future = boxed_port.verify_proof(
///     params,
///     PublisherProofPortPayload {
///         idempotency_key,
///         evidence: mismatched_evidence,
///     },
/// );
/// let mismatch_err = match Pin::as_mut(&mut err_future).poll(&mut cx) {
///     Poll::Ready(Err(err)) => err,
///     Poll::Ready(Ok(_)) => panic!("mismatched posture unexpectedly admitted"),
///     Poll::Pending => panic!("ready future unexpectedly returned Pending"),
/// };
///
/// // Assert
/// assert_eq!(verdict.form_descriptor(), expected_verdict_form);
/// match decoded_verdict {
///     PublisherProofVerdictView::Provenance(view) => {
///         assert_eq!(
///             view.authority_posture,
///             DeploymentAuthorityPosture::ExplicitPublisher
///         );
///         assert_eq!(view.proof_class, ClaimProofClassIdentifier::Provenance);
///         assert_eq!(
///             view.upstream_attestation_presence,
///             UpstreamAttestationPresence::SignedSourceStatement
///         );
///     }
///     PublisherProofVerdictView::MaintainerOauth(_) => {
///         panic!("expected Provenance verdict view for SigstoreProvenance evidence");
///     }
/// }
/// assert_eq!(
///     mismatch_err,
///     PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams {
///         disposition: PublisherProofDisposition::ValueRefusal,
///         member_identifier: Some(PublisherProofIdentifier::Provenance),
///         detail: PublisherProofRefusalDetail::AuthorityPostureMismatch {
///             purpose: PublisherProofPurpose::ExplicitPublishing,
///             expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
///             actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         },
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IPublisherProofPort: Send + Sync {
    /// Verifies fresh strength-ordered publisher authority evidence against pre-validated plan parameters, returning a `Send` future resolving directly to [`PublisherProofPortReturn`].
    fn verify_proof<'a>(
        &'a self,
        params: PublisherProofPortParams,
        payload: PublisherProofPortPayload,
    ) -> PublisherProofPortFuture<'a>;
}
