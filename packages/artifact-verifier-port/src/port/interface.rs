//! Dynamically dispatchable [`IArtifactVerifierPort`] trait, direct two-arm [`ArtifactVerifierPortReturn`] and `Send` [`ArtifactVerifierCallFuture`] aliases, and [`ArtifactVerifierPortParams`] and move-only [`ArtifactVerifierPortPayload`] boundary structs for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::{
    ArtifactVerifierExecutionContext, ArtifactVerifierInput, ArtifactVerifierOutput,
    ArtifactVerifierPlanParams,
};
use crate::error::ArtifactVerifierError;

/// Direct two-arm port return pairing [`ArtifactVerifierOutput`] with [`ArtifactVerifierError`] without a per-function return wrapper (`SI-04`, `IC-02`, `XA-08`, `S30`).
pub type ArtifactVerifierPortReturn = Result<ArtifactVerifierOutput, ArtifactVerifierError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`IArtifactVerifierPort::verify_artifact`] across multi-threaded async runtimes (`S30`).
pub type ArtifactVerifierCallFuture<'a> =
    Pin<Box<dyn Future<Output = ArtifactVerifierPortReturn> + Send + 'a>>;

/// Fixed fold-admitted stage verification policy parameters for [`IArtifactVerifierPort::verify_artifact`], omitting member-routing [`crate::declaration::ArtifactVerifierIdentifier`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2
/// // Contract: ArtifactVerifierPortParams wraps fold-admitted ArtifactVerifierPlanParams without ArtifactVerifierIdentifier, preserves Clone and Eq, and exposes deterministic expected_output_attestation_form.
/// // Arrange: a Linux x86_64 AtomicUpdatePackage ArtifactVerifierPlanParams with RequireStrictUpgrade floor, a RetiredHistorical trusted signer, and bounded pre-parse ceilings.
/// // Act: construct ArtifactVerifierPortParams via struct literal, clone it, and read expected_output_attestation_form().
/// // Assert: the clone equals the original, expected_output_attestation_form equals AtomicUpgradeCutover, and max_artifact_bytes equals 8_388_608.
/// use std::collections::BTreeMap;
/// use artifact_verifier_port::declaration::{
///     ArtifactReleaseVersion, ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture,
///     ArtifactTargetOs, ArtifactUpdateChannel, ArtifactVerifierPlanParams,
///     ArtifactVerifierPlanParamsConstructorParams, DowngradeComparisonPolicy, NativeArtifactRole,
///     RotationAnchorRequirement, SignerKeyTrustRule, SignerKeyTrustRuleConstructorParams,
///     SignerKeyTrustRuleSpec, SingleUseTicketRequirement, TrustedSignerKeyId,
///     TrustedSignerKeyIdConstructorParams, VerifiedArtifactAttestationFormDescriptor,
/// };
/// use artifact_verifier_port::port::ArtifactVerifierPortParams;
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::key_commitment::SignatureSchemeId;
///
/// // Arrange
/// let floor = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
///     major: 1,
///     minor: 4,
///     patch: 0,
///     build_sequence: 10,
/// })?;
/// let signer_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
///     scheme_id: SignatureSchemeId::MlDsa87,
///     key_commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
/// })?;
/// let signer_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
///     spec: SignerKeyTrustRuleSpec::RetiredHistorical {
///         valid_from_unix_millis: 1_700_000_000_000,
///         retired_at_unix_millis: 1_700_000_500_000,
///     },
/// })?;
/// let plan_params = ArtifactVerifierPlanParams::try_new(
///     ArtifactVerifierPlanParamsConstructorParams {
///         target_os: ArtifactTargetOs::Linux,
///         target_arch: ArtifactTargetArchitecture::X86_64,
///         expected_artifact_role: NativeArtifactRole::AtomicUpdatePackage,
///         required_update_channel: ArtifactUpdateChannel::Stable,
///         installed_version_floor: Some(floor),
///         downgrade_policy: DowngradeComparisonPolicy::RequireStrictUpgrade,
///         rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
///         single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
///         trusted_signers: BTreeMap::from([(signer_id, signer_rule)]),
///         max_artifact_bytes: 8_388_608,
///         max_signature_bundle_bytes: 4_096,
///         max_provenance_payload_bytes: 4_096,
///     },
/// )?;
///
/// // Act
/// let params = ArtifactVerifierPortParams { plan_params };
/// let cloned = params.clone();
/// let attestation_form = params.plan_params.expected_output_attestation_form();
///
/// // Assert
/// assert_eq!(cloned, params);
/// assert_eq!(
///     attestation_form,
///     VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover
/// );
/// assert_eq!(params.plan_params.max_artifact_bytes(), 8_388_608);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierPortParams {
    /// Fold-admitted stage verification policy governing target OS/CPU matrix, role, update channel, release-version downgrade floor, rotation anchor, single-use ticket policy, bounded signer trust store, and pre-parse byte ceilings.
    pub plan_params: ArtifactVerifierPlanParams,
}

/// Move-only per-invocation execution context and fresh verification input envelope for [`IArtifactVerifierPort::verify_artifact`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, XA-08@v2, S30@v2
/// // Contract: ArtifactVerifierPortPayload pairs a narrowed execution context with move-only ArtifactVerifierInput and renders secret-free Debug output omitting raw single-use ticket bytes.
/// // Arrange: an ArtifactVerifierExecutionContext and an ArtifactVerifierInput carrying a VerificationSecret SingleUseWrapper containing ASCII marker "RAW_VERIFY_SECRET_01".
/// // Act: construct ArtifactVerifierPortPayload, inspect input_forms(), and format via std::fmt::Debug.
/// // Assert: input_forms() reports SigstoreCosignBundle and the VerificationSecret form descriptor, while Debug contains ArtifactVerifierPortPayload and omits "RAW_VERIFY_SECRET_01".
/// use artifact_verifier_port::declaration::{
///     ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
///     ArtifactProvenanceBundleView, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
///     ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
///     ArtifactUpdateChannel, ArtifactVerifierExecutionContext,
///     ArtifactVerifierExecutionContextConstructorParams, ArtifactVerifierInput,
///     NativeArtifactRole, SignedArtifactBundle, SignedArtifactBundleConstructorParams,
///     SignedArtifactBundleFormDescriptor, SignedArtifactBundleView,
/// };
/// use artifact_verifier_port::port::ArtifactVerifierPortPayload;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let input_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x33_u8; 64] },
/// })?;
/// let execution_context = ArtifactVerifierExecutionContext::try_new(
///     ArtifactVerifierExecutionContextConstructorParams {
///         idempotency_key,
///         input_fingerprint,
///     },
/// )?;
/// let signed_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
///     form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
///     view: SignedArtifactBundleView {
///         target_os: ArtifactTargetOs::Linux,
///         target_arch: ArtifactTargetArchitecture::X86_64,
///         artifact_role: NativeArtifactRole::StandaloneExecutable,
///         update_channel: ArtifactUpdateChannel::Stable,
///         release_version: ArtifactReleaseVersion::try_new(
///             ArtifactReleaseVersionConstructorParams {
///                 major: 1,
///                 minor: 2,
///                 patch: 3,
///                 build_sequence: 10,
///             },
///         )?,
///         artifact_byte_length: 4_096,
///         artifact_sha512_digest: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///         signer_scheme: SignatureSchemeId::MlDsa87,
///         signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         signature_bundle_bytes: vec![0xAA_u8; 32],
///     },
/// })?;
/// let provenance_bundle = ArtifactProvenanceBundle::try_new(
///     ArtifactProvenanceBundleConstructorParams {
///         form_descriptor: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
///         view: ArtifactProvenanceBundleView {
///             bundle_digest: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
///             compatibility_suite_digest: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///             signed_at_unix_millis: 1_700_000_010_000,
///             transparency_or_ticket_sequence: 1,
///             provenance_payload_bytes: vec![0xBB_u8; 32],
///         },
///     },
/// )?;
/// let compatibility_suite = CompatibilitySuiteId::try_new(
///     CompatibilitySuiteIdConstructorParams {
///         form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///         view: CompatibilitySuiteIdView {
///             bytes: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///         },
///     },
/// )?;
/// let signer_key_commitment = HandshakeKeyCommitment::try_new(
///     HandshakeKeyCommitmentConstructorParams {
///         form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         view: HandshakeKeyCommitmentView {
///             scheme_id: SignatureSchemeId::MlDsa87,
///             commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         },
///     },
/// )?;
/// let secret_form = SecretFormDescriptor::VerificationSecret {
///     declared_byte_length: 20,
/// };
/// let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: b"RAW_VERIFY_SECRET_01".to_vec(),
/// })?;
/// let single_use_ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: ticket_form,
///     material: SingleUseMaterial::Secret(secret),
/// })?;
///
/// // Act
/// let payload = ArtifactVerifierPortPayload {
///     execution_context,
///     input: ArtifactVerifierInput {
///         signed_bundle,
///         provenance_bundle,
///         compatibility_suite,
///         signer_key_commitment,
///         rotation_anchor: None,
///         single_use_ticket: Some(single_use_ticket),
///     },
/// };
/// let forms = payload.input.input_forms();
/// let rendered = format!("{payload:?}");
///
/// // Assert
/// assert_eq!(
///     forms.bundle_form,
///     SignedArtifactBundleFormDescriptor::SigstoreCosignBundle
/// );
/// assert_eq!(forms.single_use_ticket_form, Some(ticket_form));
/// assert!(rendered.contains("ArtifactVerifierPortPayload"));
/// assert!(rendered.contains("VerificationSecret"));
/// assert!(!rendered.contains("RAW_VERIFY_SECRET_01"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ArtifactVerifierPortPayload {
    /// Stage-scoped execution context pairing narrowed [`boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey`] with caller-computed [`boundary_wrappers::idempotency_primitives::InputFingerprint`].
    pub execution_context: ArtifactVerifierExecutionContext,
    /// Move-only verification input bundle carrying signed artifact, provenance, compatibility suite, signer commitment, and optional rotation anchor and single-use ticket.
    pub input: ArtifactVerifierInput,
}

/// Cohesive dynamically dispatchable port trait verifying signed native executable, system-installer, and atomic-update artifacts fail-closed before execution across process boundaries (`SI-04`, `IC-02`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2
/// // Contract: IArtifactVerifierPort dispatches behind &dyn, Box<dyn>, and Arc<dyn> returning a Send ArtifactVerifierCallFuture that commits SingleUseWrapper on verified output and recovers it unconsumed with an opaque downcastable member source on revoked-key refusal.
/// // Arrange: a local dyn-dispatched verifier port evaluating trusted_signers() and SignerKeyTrustRule::evaluate_signing_time, an active signer plan, a revoked signer plan, and VerificationSecret tickets.
/// // Act: invoke verify_artifact through &dyn IArtifactVerifierPort on the active signer and through Arc<dyn IArtifactVerifierPort> on the revoked signer, polling both Send futures.
/// // Assert: the active call returns Ok(ArtifactVerifierOutput) with SingleUseCommitReceipt(OutputEmission), while the revoked call equals the whole expected ValueRefusal ArtifactVerifierError, downcasts its opaque member source to LocalVerifierError(2), and splits out the unconsumed VerificationSecret ticket.
/// use std::collections::BTreeMap;
/// use std::error::Error;
/// use std::fmt::{Display, Formatter};
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use artifact_verifier_port::declaration::{
///     ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
///     ArtifactProvenanceBundleReceiptParams, ArtifactProvenanceBundleView,
///     ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
///     ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
///     ArtifactUpdateChannel, ArtifactVerifierExecutionContext,
///     ArtifactVerifierExecutionContextConstructorParams, ArtifactVerifierIdentifier,
///     ArtifactVerifierInput, ArtifactVerifierOutput, ArtifactVerifierPlanParams,
///     ArtifactVerifierPlanParamsConstructorParams, DowngradeComparisonPolicy, NativeArtifactRole,
///     RotationAnchorRequirement, SignedArtifactBundle, SignedArtifactBundleConstructorParams,
///     SignedArtifactBundleFormDescriptor, SignedArtifactBundleReceiptParams,
///     SignedArtifactBundleView, SignerKeyTrustRule, SignerKeyTrustRuleConstructorParams,
///     SignerKeyTrustRuleSpec, SignerTimestampDecision, SigningKeyLifecycleState,
///     SingleUseTicketRequirement, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
///     VerifiedArtifactAttestation, VerifiedArtifactAttestationConstructorParams,
///     VerifiedArtifactAttestationView,
/// };
/// use artifact_verifier_port::error::{
///     ArtifactVerifierError, PreEffectArtifactVerifierDisposition,
///     PreEffectMemberSourceErrorParams, ValidatedArtifactVerifierErrorParams,
///     ValidatedArtifactVerifierErrorSpec,
/// };
/// use artifact_verifier_port::port::{
///     ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
///     IArtifactVerifierPort,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
///     SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
///     CompatibilitySuiteIdView,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
/// };
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// struct LocalVerifierError(u16);
/// impl Display for LocalVerifierError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "local_verifier_error({})", self.0)
///     }
/// }
/// impl Error for LocalVerifierError {}
///
/// struct ExampleVerifierPort;
/// impl ExampleVerifierPort {
///     fn fail(code: u16, ticket: Option<SingleUseWrapper>) -> ArtifactVerifierError {
///         ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
///             spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
///                 PreEffectMemberSourceErrorParams {
///                     disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
///                     verifier: ArtifactVerifierIdentifier::Sigstore,
///                     source: Box::new(LocalVerifierError(code)),
///                     unconsumed_single_use_ticket: ticket,
///                 },
///             ),
///         })
///     }
/// }
/// impl IArtifactVerifierPort for ExampleVerifierPort {
///     fn verify_artifact<'a>(
///         &'a self,
///         params: ArtifactVerifierPortParams,
///         payload: ArtifactVerifierPortPayload,
///     ) -> ArtifactVerifierCallFuture<'a> {
///         let mut ticket = payload.input.single_use_ticket;
///         let Ok(b) = payload.input.signed_bundle.decode_receipt(SignedArtifactBundleReceiptParams {
///             accepted_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
///         }) else {
///             return Box::pin(async move { Err(Self::fail(3, ticket)) });
///         };
///         let Ok(p) = payload.input.provenance_bundle.decode_receipt(ArtifactProvenanceBundleReceiptParams {
///             accepted_form: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
///         }) else {
///             return Box::pin(async move { Err(Self::fail(3, ticket)) });
///         };
///         let Ok(s) = payload.input.compatibility_suite.decode_receipt(CompatibilitySuiteIdReceiptParams {
///             accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///         }) else {
///             return Box::pin(async move { Err(Self::fail(3, ticket)) });
///         };
///         let decision = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
///             scheme_id: b.signer_scheme,
///             key_commitment: b.signer_key_commitment,
///         })
///         .ok()
///         .and_then(|id| {
///             params
///                 .plan_params
///                 .trusted_signers()
///                 .get(&id)
///                 .map(|rule| rule.evaluate_signing_time(p.signed_at_unix_millis))
///         });
///         let admitted = decision == Some(SignerTimestampDecision::ActiveWindowAdmitted)
///             && b.target_os == params.plan_params.target_os()
///             && b.target_arch == params.plan_params.target_arch()
///             && b.artifact_byte_length <= params.plan_params.max_artifact_bytes()
///             && p.compatibility_suite_digest == s.bytes;
///         let outcome = if !admitted {
///             Err(Self::fail(2, ticket))
///         } else {
///             let att = VerifiedArtifactAttestation::try_new(
///                 VerifiedArtifactAttestationConstructorParams {
///                     form_descriptor: params.plan_params.expected_output_attestation_form(),
///                     view: VerifiedArtifactAttestationView {
///                         verifier: ArtifactVerifierIdentifier::Sigstore,
///                         target_os: b.target_os,
///                         target_arch: b.target_arch,
///                         artifact_role: b.artifact_role,
///                         update_channel: b.update_channel,
///                         release_version: b.release_version,
///                         artifact_byte_length: b.artifact_byte_length,
///                         artifact_sha512_digest: b.artifact_sha512_digest,
///                         verified_signer_scheme: b.signer_scheme,
///                         verified_signer_key_commitment: b.signer_key_commitment,
///                         signer_lifecycle_state: SigningKeyLifecycleState::Active,
///                         compatibility_suite_digest: s.bytes,
///                         verified_at_unix_millis: 1_700_000_020_000,
///                     },
///                 },
///             );
///             match att {
///                 Ok(verified_attestation) => {
///                     let receipt = ticket.take().and_then(|t| {
///                         t.commit(SingleUseCommitParams {
///                             mode: SingleUseCommitMode::OutputEmission,
///                         })
///                         .ok()
///                     });
///                     Ok(ArtifactVerifierOutput {
///                         verified_attestation,
///                         single_use_commit_receipt: receipt,
///                     })
///                 }
///                 Err(_) => Err(Self::fail(1, ticket)),
///             }
///         };
///         Box::pin(async move { outcome })
///     }
/// }
///
/// fn poll_now(mut fut: ArtifactVerifierCallFuture<'_>) -> Option<Result<ArtifactVerifierOutput, ArtifactVerifierError>> {
///     fn assert_send<T: Send>(_: &T) {}
///     assert_send(&fut);
///     let mut cx = Context::from_waker(Waker::noop());
///     match Pin::as_mut(&mut fut).poll(&mut cx) {
///         Poll::Ready(res) => Some(res),
///         Poll::Pending => None,
///     }
/// }
/// fn make_payload(signer_byte: u8) -> Result<ArtifactVerifierPortPayload, Box<dyn Error>> {
///     let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?;
///     let fp = InputFingerprint::try_new(InputFingerprintConstructorParams {
///         digest: KeyedDigest { bytes: [0x33_u8; 64] },
///     })?;
///     let execution_context = ArtifactVerifierExecutionContext::try_new(
///         ArtifactVerifierExecutionContextConstructorParams {
///             idempotency_key: key,
///             input_fingerprint: fp,
///         },
///     )?;
///     let signed_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
///         form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
///         view: SignedArtifactBundleView {
///             target_os: ArtifactTargetOs::Linux,
///             target_arch: ArtifactTargetArchitecture::X86_64,
///             artifact_role: NativeArtifactRole::StandaloneExecutable,
///             update_channel: ArtifactUpdateChannel::Stable,
///             release_version: ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
///                 major: 1, minor: 0, patch: 0, build_sequence: 1,
///             })?,
///             artifact_byte_length: 4_096,
///             artifact_sha512_digest: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///             signer_scheme: SignatureSchemeId::MlDsa87,
///             signer_key_commitment: [signer_byte; BYTES64_IDENTIFIER_BYTES],
///             signature_bundle_bytes: vec![0xAA_u8; 32],
///         },
///     })?;
///     let provenance_bundle = ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
///         form_descriptor: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
///         view: ArtifactProvenanceBundleView {
///             bundle_digest: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
///             compatibility_suite_digest: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///             signed_at_unix_millis: 1_700_000_010_000,
///             transparency_or_ticket_sequence: 1,
///             provenance_payload_bytes: vec![0xBB_u8; 32],
///         },
///     })?;
///     let compatibility_suite = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///         form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///         view: CompatibilitySuiteIdView { bytes: [0x77_u8; BYTES64_IDENTIFIER_BYTES] },
///     })?;
///     let signer_key_commitment = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///         form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         view: HandshakeKeyCommitmentView {
///             scheme_id: SignatureSchemeId::MlDsa87,
///             commitment: [signer_byte; BYTES64_IDENTIFIER_BYTES],
///         },
///     })?;
///     let secret_form = SecretFormDescriptor::VerificationSecret { declared_byte_length: 16 };
///     let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: secret_form,
///         secret_bytes: vec![0x99_u8; 16],
///     })?;
///     let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
///         material: SingleUseMaterial::Secret(secret),
///     })?;
///     Ok(ArtifactVerifierPortPayload {
///         execution_context,
///         input: ArtifactVerifierInput {
///             signed_bundle,
///             provenance_bundle,
///             compatibility_suite,
///             signer_key_commitment,
///             rotation_anchor: None,
///             single_use_ticket: Some(ticket),
///         },
///     })
/// }
///
/// // Arrange
/// let active_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
///     scheme_id: SignatureSchemeId::MlDsa87,
///     key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
/// })?;
/// let revoked_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
///     scheme_id: SignatureSchemeId::MlDsa87,
///     key_commitment: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
/// })?;
/// let plan_params = ArtifactVerifierPlanParams::try_new(
///     ArtifactVerifierPlanParamsConstructorParams {
///         target_os: ArtifactTargetOs::Linux,
///         target_arch: ArtifactTargetArchitecture::X86_64,
///         expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
///         required_update_channel: ArtifactUpdateChannel::Stable,
///         installed_version_floor: None,
///         downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
///         rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
///         single_use_ticket_policy: SingleUseTicketRequirement::RequireVerificationSecret,
///         trusted_signers: BTreeMap::from([
///             (
///                 active_id,
///                 SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
///                     spec: SignerKeyTrustRuleSpec::Active {
///                         valid_from_unix_millis: 1_700_000_000_000,
///                     },
///                 })?,
///             ),
///             (
///                 revoked_id,
///                 SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
///                     spec: SignerKeyTrustRuleSpec::Revoked {
///                         revoked_at_unix_millis: 1_700_000_005_000,
///                     },
///                 })?,
///             ),
///         ]),
///         max_artifact_bytes: 8_388_608,
///         max_signature_bundle_bytes: 4_096,
///         max_provenance_payload_bytes: 4_096,
///     },
/// )?;
/// let boxed_port: Box<dyn IArtifactVerifierPort> = Box::new(ExampleVerifierPort);
/// let ref_port: &dyn IArtifactVerifierPort = boxed_port.as_ref();
/// let arc_port: Arc<dyn IArtifactVerifierPort> = Arc::new(ExampleVerifierPort);
///
/// // Act
/// let ok_res = poll_now(ref_port.verify_artifact(
///     ArtifactVerifierPortParams { plan_params: plan_params.clone() },
///     make_payload(0x55)?,
/// ));
/// let err_res = poll_now(arc_port.verify_artifact(
///     ArtifactVerifierPortParams { plan_params },
///     make_payload(0x66)?,
/// ));
///
/// // Assert
/// let output = ok_res.expect("active future ready")?;
/// assert_eq!(
///     output.single_use_commit_receipt.map(|r| r.commit_mode),
///     Some(SingleUseCommitMode::OutputEmission)
/// );
/// let err = err_res.expect("revoked future ready").expect_err("revoked signer must be refused");
/// let secret_form = SecretFormDescriptor::VerificationSecret { declared_byte_length: 16 };
/// let expected_err = ExampleVerifierPort::fail(2, make_payload(0x66)?.input.single_use_ticket);
/// assert_eq!(err, expected_err);
/// assert_eq!(err.downcast_member_source_ref::<LocalVerifierError>(), Some(&LocalVerifierError(2)));
/// let split = err.split_unconsumed_single_use_ticket();
/// assert_eq!(
///     split.unconsumed_single_use_ticket.map(|t| t.form_descriptor()),
///     Some(SingleUseFormDescriptor::Unscoped { secret_form })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IArtifactVerifierPort: Send + Sync {
    /// Verifies `payload` fail-closed against `params.plan_params` before execution, emitting [`ArtifactVerifierOutput`] or returning [`ArtifactVerifierError`] with any unconsumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] recovered by move on pre-effect failure.
    fn verify_artifact<'a>(
        &'a self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> ArtifactVerifierCallFuture<'a>;
}
