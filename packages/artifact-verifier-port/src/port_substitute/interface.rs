//! Public constants, closed service-mode/tracking/case-group/transition types, stateful substitute types, and substitute error surfaces for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierDeclaration, ArtifactVerifierIdentifier, NativeArtifactRole,
    SignedArtifactBundle, SignedArtifactBundleFormDescriptor, TrustedSignerKeyId,
};

use super::interface_error::ArtifactVerifierSubstituteError;

/// Minimum tracked execution-key capacity admitted for [`InMemoryArtifactVerifierPortSubstitute`] (`1`).
pub const MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS: usize = 1;

/// Maximum tracked execution-key capacity admitted for [`InMemoryArtifactVerifierPortSubstitute`] (`4_096`).
pub const MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS: usize = 4_096;

/// `NIST SP 800-185` `KMAC256` caller context binding [`SignedArtifactBundle::keyed_digest`] inside [`InMemoryArtifactVerifierPortSubstitute`].
pub const SUBSTITUTE_BUNDLE_DIGEST_CONTEXT: &[u8] =
    b"chaintorrent.artifact-verifier.substitute.bundle-digest.v1";

/// `NIST SP 800-185` `KMAC256` customization tag `S` authenticating substitute `signature_bundle_bytes`.
pub const SUBSTITUTE_SIGNATURE_SEAL_CUSTOMIZATION: &[u8] =
    b"chaintorrent.artifact-verifier.substitute.sig-seal.v1";

/// `NIST SP 800-185` `KMAC256` customization tag `S` authenticating substitute `provenance_payload_bytes`.
pub const SUBSTITUTE_PROVENANCE_PAYLOAD_CUSTOMIZATION: &[u8] =
    b"chaintorrent.artifact-verifier.substitute.prov-payload.v1";

/// `NIST SP 800-185` `KMAC256` customization tag `S` sealing the `512`-bit `bundle_digest` linking provenance to [`SignedArtifactBundle`].
pub const SUBSTITUTE_PROVENANCE_SEAL_CUSTOMIZATION: &[u8] =
    b"chaintorrent.artifact-verifier.substitute.prov-seal.v1";

/// Closed operational and outer-edge `PreEffectFailure` service mode for [`InMemoryArtifactVerifierPortSubstitute`] (`SI-04`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierSubstituteServiceMode {
    /// Normal operational verification state evaluating all policy, revocation, and `KMAC256` checks (`"operational"`).
    Operational,
    /// Outer-edge refusal simulating an unavailable host verifier runtime (`"verifier_runtime_unavailable"`).
    VerifierRuntimeUnavailable,
    /// Outer-edge refusal simulating an elapsed process-boundary deadline (`"process_boundary_deadline_elapsed"`).
    ProcessBoundaryDeadlineElapsed,
}

/// Closed policy declaring whether a port implementation enforces cross-call execution-key `InputFingerprint` matching (`SI-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyFingerprintTrackingExpectation {
    /// Port tracks seen [`ExecutionStageIdempotencyKey`] entries and refuses conflicting [`InputFingerprint`] reuse (`"tracks_seen_execution_keys"`).
    TracksSeenExecutionKeys,
    /// Port evaluates each invocation statelessly without cross-call key tracking (`"stateless_across_calls"`).
    StatelessAcrossCalls,
}

/// Closed identifier typing the five port-contract obligation groups beyond [`crate::call::ArtifactVerifierConsumerCaseGroup`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierPortContractCaseGroup {
    /// Rotated historical signing key admitted within its validity window (`"historical_rotated_key"`).
    HistoricalRotatedKey,
    /// Revoked, pre-validity, or post-retirement signer refused fail-closed (`"revoked_or_expired_signer"`).
    RevokedOrExpiredSigner,
    /// Forged signature, tampered artifact, or forged/mismatched provenance refused fail-closed (`"forged_or_tampered_artifact"`).
    ForgedOrTamperedArtifact,
    /// Same-fingerprint execution-key replay and conflicting-fingerprint refusal (`"idempotent_key_replay"`).
    IdempotentKeyReplay,
    /// Outer-edge `PreEffectFailure` refusal preserving opaque member source and unconsumed ticket (`"outer_edge_pre_effect_failure"`).
    OuterEdgePreEffectFailure,
}

/// Thread-safe in-memory authority state transition applied to [`InMemoryArtifactVerifierPortSubstitute`] across `Arc<dyn IArtifactVerifierPort>` wiring (`XA-08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactVerifierSubstituteTransition {
    /// Switches the substitute between operational verification and outer-edge `PreEffectFailure` refusal modes.
    SetServiceMode {
        /// Target service mode to install.
        service_mode: ArtifactVerifierSubstituteServiceMode,
    },
    /// Revokes a trusted signer key at the authority layer ahead of subsequent calls.
    RevokeSignerKey {
        /// Signer key identifier added to the authority revocation set.
        signer_key_id: TrustedSignerKeyId,
    },
    /// Revokes a non-zero `64`-byte artifact `SHA-512` digest at the authority layer ahead of subsequent calls.
    RevokeArtifactDigest {
        /// Non-zero `64`-byte artifact `SHA-512` digest added to the authority revocation set.
        artifact_sha512_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Monotonically advances the minimum accepted transparency-log or stapled-ticket sequence floor.
    AdvanceMinimumTransparencySequence {
        /// New inclusive minimum provenance sequence floor (`>= current_minimum`, `>= 1`).
        minimum_sequence: u64,
    },
    /// Clears all tracked `(ExecutionStageIdempotencyKey, InputFingerprint)` entries.
    ClearTrackedExecutionKeys,
}

/// Immutable point-in-time snapshot of [`InMemoryArtifactVerifierPortSubstitute`] authority state (`SI-04`, `XA-08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierSubstituteStateSnapshot {
    /// Closed verifier member identifier owning the substitute.
    pub verifier: ArtifactVerifierIdentifier,
    /// Current operational or outer-edge `PreEffectFailure` service mode.
    pub service_mode: ArtifactVerifierSubstituteServiceMode,
    /// Authority-revoked signer keys refused across subsequent verifications.
    pub revoked_signers: BTreeSet<TrustedSignerKeyId>,
    /// Authority-revoked `64`-byte artifact `SHA-512` digests refused across subsequent verifications.
    pub revoked_artifact_digests: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Monotonic minimum provenance transparency-log or stapled-ticket sequence floor.
    pub minimum_transparency_sequence: u64,
    /// Next deterministic verification timestamp in Unix milliseconds assigned on authentic emission.
    pub next_verification_unix_millis: u64,
    /// Count of currently tracked execution idempotency keys.
    pub observed_execution_key_count: usize,
    /// Count of authentic verifications emitted by this substitute.
    pub verified_call_count: u64,
    /// Count of refused or pre-effect failed calls observed by this substitute.
    pub refused_call_count: u64,
}

/// Parameters consumed by [`InMemoryArtifactVerifierPortSubstitute::mint_signed_artifact`] to mint an authenticated `(SignedArtifactBundle, ArtifactProvenanceBundle)` pair (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintSignedArtifactParams {
    /// Closed signed-artifact bundle form descriptor.
    pub bundle_form: SignedArtifactBundleFormDescriptor,
    /// Closed artifact provenance form descriptor.
    pub provenance_form: ArtifactProvenanceFormDescriptor,
    /// Target host operating system.
    pub target_os: ArtifactTargetOs,
    /// Target host CPU architecture.
    pub target_arch: ArtifactTargetArchitecture,
    /// Native executable, installer, or atomic-update role.
    pub artifact_role: NativeArtifactRole,
    /// Release update channel.
    pub update_channel: ArtifactUpdateChannel,
    /// Monotonic candidate release version.
    pub release_version: ArtifactReleaseVersion,
    /// Candidate binary byte length.
    pub artifact_byte_length: u64,
    /// Non-zero `64`-byte `SHA-512` digest of the candidate binary.
    pub artifact_sha512_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Closed signature scheme identifying the bundle signer.
    pub signer_scheme: SignatureSchemeId,
    /// Non-zero `64`-byte signer public-key commitment.
    pub signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte compatibility-suite digest bound into provenance.
    pub compatibility_suite_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Nonzero signing timestamp in Unix milliseconds.
    pub signed_at_unix_millis: u64,
    /// Nonzero transparency-log index or stapled-ticket sequence number.
    pub transparency_or_ticket_sequence: u64,
    /// Desired `signature_bundle_bytes` length bounded to `MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES`.
    pub signature_bundle_byte_length: usize,
    /// Desired `provenance_payload_bytes` length bounded to `MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES`.
    pub provenance_payload_byte_length: usize,
}

/// Authenticated boundary-product pair minted by [`InMemoryArtifactVerifierPortSubstitute::mint_signed_artifact`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MintedSignedArtifact {
    /// Authenticated [`SignedArtifactBundle`] sealed with `SUBSTITUTE_SIGNATURE_SEAL_CUSTOMIZATION`.
    pub signed_bundle: SignedArtifactBundle,
    /// Authenticated [`ArtifactProvenanceBundle`] sealed with `SUBSTITUTE_PROVENANCE_PAYLOAD_CUSTOMIZATION` and `SUBSTITUTE_PROVENANCE_SEAL_CUSTOMIZATION`.
    pub provenance_bundle: ArtifactProvenanceBundle,
}

/// Two-arm return alias for [`InMemoryArtifactVerifierPortSubstitute::mint_signed_artifact`].
pub type MintSignedArtifactReturn = Result<MintedSignedArtifact, ArtifactVerifierSubstituteError>;

/// Constructor parameters for [`InMemoryArtifactVerifierPortSubstitute::try_new`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierSubstituteConstructorParams {
    /// Static member declaration governing verifier identity and accepted forms.
    pub declaration: ArtifactVerifierDeclaration,
    /// Zeroize-on-drop `SecretMaterialKind::VerificationSecret` keying deterministic `KMAC256` authority seals.
    pub authority_secret: SecretWrapper,
    /// Explicit initial operational or outer-edge `PreEffectFailure` service mode.
    pub initial_service_mode: ArtifactVerifierSubstituteServiceMode,
    /// Initial set of authority-revoked signer keys.
    pub initial_revoked_signers: BTreeSet<TrustedSignerKeyId>,
    /// Initial set of authority-revoked non-zero `64`-byte artifact `SHA-512` digests.
    pub initial_revoked_artifact_digests: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Initial nonzero minimum transparency-log or stapled-ticket sequence floor.
    pub minimum_transparency_sequence: u64,
    /// Initial nonzero deterministic verification timestamp in Unix milliseconds.
    pub initial_verification_unix_millis: u64,
    /// Nonzero deterministic clock increment per authentic verification in milliseconds.
    pub verification_tick_step_millis: u64,
    /// Inclusive tracked execution-key ceiling bounded to `MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS..=MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS`.
    pub max_tracked_execution_keys: usize,
}

/// Two-arm constructor return alias for [`InMemoryArtifactVerifierPortSubstitute::try_new`].
pub type ArtifactVerifierSubstituteReturn =
    Result<InMemoryArtifactVerifierPortSubstitute, ArtifactVerifierSubstituteError>;

/// Two-arm transition return alias for [`InMemoryArtifactVerifierPortSubstitute::apply_transition`].
pub type ArtifactVerifierSubstituteTransitionReturn =
    Result<ArtifactVerifierSubstituteStateSnapshot, ArtifactVerifierSubstituteError>;

pub(super) struct SubstituteAuthorityState {
    pub(super) service_mode: ArtifactVerifierSubstituteServiceMode,
    pub(super) revoked_signers: BTreeSet<TrustedSignerKeyId>,
    pub(super) revoked_artifact_digests: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub(super) minimum_transparency_sequence: u64,
    pub(super) next_verification_unix_millis: u64,
    pub(super) observed_execution_fingerprints:
        BTreeMap<ExecutionStageIdempotencyKey, InputFingerprint>,
    pub(super) verified_call_count: u64,
    pub(super) refused_call_count: u64,
}

/// Deterministic stateful in-memory `test-support` [`crate::port::IArtifactVerifierPort`] substitute simulating valid, historical-rotated, revoked, forged, and outer-edge `PreEffectFailure` verification without vendor SDKs, wall-clock reads, or live network calls (`SI-04`, `IC-02`, `XA-08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-SUBSTITUTE-TRY-NEW-VALID-AND-SNAPSHOT, BRANCH-MINT-VALID-SEALED-PAIR, BRANCH-VERIFY-AUTHENTIC-ATTESTATION-EMITTED@v3, BRANCH-TRANSITION-APPLIED-AND-SNAPSHOTTED, BRANCH-VERIFY-SIGNER-TRUST-OR-REVOCATION-REFUSED@v4
/// // Contract: InMemoryArtifactVerifierPortSubstitute mints KMAC256-sealed artifacts, emits verified attestations behind Arc<dyn IArtifactVerifierPort>, and refuses subsequent calls after live signer revocation.
/// // Arrange: a Sigstore substitute, a coherent Linux plan with active signer, and a minted SignedArtifactBundle + ArtifactProvenanceBundle pair.
/// // Act: verify the minted artifact through Arc<dyn IArtifactVerifierPort>, revoke the signer via apply_transition, and verify a fresh payload signed by the revoked key.
/// // Assert: the initial call emits an Active attestation with verified_call_count == 1, and the post-revocation call fails with ValueRefusal carrying SignerRevokedByAuthority.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use artifact_verifier_port::declaration::{
///     ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
///     ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
///     ArtifactUpdateChannel, ArtifactVerifierDeclaration, ArtifactVerifierExecutionContext,
///     ArtifactVerifierExecutionContextConstructorParams, ArtifactVerifierIdentifier,
///     ArtifactVerifierInput, ArtifactVerifierPlanParams,
///     ArtifactVerifierPlanParamsConstructorParams, CanonicalMemberDeclarationParams,
///     DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement,
///     SignedArtifactBundleFormDescriptor, SignerKeyTrustRule,
///     SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleSpec, SigningKeyLifecycleState,
///     SingleUseTicketRequirement, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
///     VerifiedArtifactAttestationReceiptParams,
/// };
/// use artifact_verifier_port::error::ArtifactVerifierDisposition;
/// use artifact_verifier_port::port::{
///     ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
///     ArtifactVerifierPortReturn, IArtifactVerifierPort,
/// };
/// use artifact_verifier_port::port_substitute::{
///     ArtifactVerifierSubstituteConstructorParams, ArtifactVerifierSubstituteMemberError,
///     ArtifactVerifierSubstituteMemberReason, ArtifactVerifierSubstituteServiceMode,
///     ArtifactVerifierSubstituteTransition, InMemoryArtifactVerifierPortSubstitute,
///     MintSignedArtifactParams,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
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
/// fn poll_once(mut fut: ArtifactVerifierCallFuture<'_>) -> Option<ArtifactVerifierPortReturn> {
///     let mut cx = Context::from_waker(Waker::noop());
///     match Pin::as_mut(&mut fut).poll(&mut cx) {
///         Poll::Ready(out) => Some(out),
///         Poll::Pending => None,
///     }
/// }
///
/// // Arrange
/// let authority_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x5A_u8; 32],
/// })?;
/// let substitute = Arc::new(InMemoryArtifactVerifierPortSubstitute::try_new(
///     ArtifactVerifierSubstituteConstructorParams {
///         declaration: ArtifactVerifierDeclaration::from_profile(
///             CanonicalMemberDeclarationParams {
///                 identifier: ArtifactVerifierIdentifier::Sigstore,
///             },
///         ),
///         authority_secret,
///         initial_service_mode: ArtifactVerifierSubstituteServiceMode::Operational,
///         initial_revoked_signers: BTreeSet::new(),
///         initial_revoked_artifact_digests: BTreeSet::new(),
///         minimum_transparency_sequence: 1,
///         initial_verification_unix_millis: 1_700_000_020_000,
///         verification_tick_step_millis: 10,
///         max_tracked_execution_keys: 64,
///     },
/// )?);
/// let signer_key = [0x22_u8; BYTES64_IDENTIFIER_BYTES];
/// let suite_digest = [0x44_u8; BYTES64_IDENTIFIER_BYTES];
/// let release_version = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
///     major: 1,
///     minor: 2,
///     patch: 3,
///     build_sequence: 10,
/// })?;
/// let minted = substitute.mint_signed_artifact(MintSignedArtifactParams {
///     bundle_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
///     provenance_form: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
///     target_os: ArtifactTargetOs::Linux,
///     target_arch: ArtifactTargetArchitecture::X86_64,
///     artifact_role: NativeArtifactRole::StandaloneExecutable,
///     update_channel: ArtifactUpdateChannel::Stable,
///     release_version,
///     artifact_byte_length: 4_096,
///     artifact_sha512_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     signer_scheme: SignatureSchemeId::MlDsa87,
///     signer_key_commitment: signer_key,
///     compatibility_suite_digest: suite_digest,
///     signed_at_unix_millis: 1_700_000_010_000,
///     transparency_or_ticket_sequence: 1,
///     signature_bundle_byte_length: 64,
///     provenance_payload_byte_length: 48,
/// })?;
/// let signer_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
///     scheme_id: SignatureSchemeId::MlDsa87,
///     key_commitment: signer_key,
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
///         single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
///         trusted_signers: BTreeMap::from([(
///             signer_id,
///             SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
///                 spec: SignerKeyTrustRuleSpec::Active {
///                     valid_from_unix_millis: 1_700_000_000_000,
///                 },
///             })?,
///         )]),
///         max_artifact_bytes: 8_388_608,
///         max_signature_bundle_bytes: 4_096,
///         max_provenance_payload_bytes: 4_096,
///     },
/// )?;
/// let execution_context = ArtifactVerifierExecutionContext::try_new(
///     ArtifactVerifierExecutionContextConstructorParams {
///         idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///             scope_kind: IdempotencyScopeKind::StageExecution,
///             correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///             stage_identity_digest: [0x32_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         })?,
///         input_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
///             digest: KeyedDigest { bytes: [0x33_u8; 64] },
///         })?,
///     },
/// )?;
/// let make_input = || -> Result<ArtifactVerifierInput, Box<dyn std::error::Error>> {
///     Ok(ArtifactVerifierInput {
///         signed_bundle: minted.signed_bundle.clone(),
///         provenance_bundle: minted.provenance_bundle.clone(),
///         compatibility_suite: CompatibilitySuiteId::try_new(
///             CompatibilitySuiteIdConstructorParams {
///                 form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///                 view: CompatibilitySuiteIdView { bytes: suite_digest },
///             },
///         )?,
///         signer_key_commitment: HandshakeKeyCommitment::try_new(
///             HandshakeKeyCommitmentConstructorParams {
///                 form_descriptor:
///                     HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///                 view: HandshakeKeyCommitmentView {
///                     scheme_id: SignatureSchemeId::MlDsa87,
///                     commitment: signer_key,
///                 },
///             },
///         )?,
///         rotation_anchor: None,
///         single_use_ticket: None,
///     })
/// };
/// let port: Arc<dyn IArtifactVerifierPort> =
///     Arc::<InMemoryArtifactVerifierPortSubstitute>::clone(&substitute);
///
/// // Act
/// let output = poll_once(port.verify_artifact(
///     ArtifactVerifierPortParams {
///         plan_params: plan_params.clone(),
///     },
///     ArtifactVerifierPortPayload {
///         execution_context,
///         input: make_input()?,
///     },
/// ))
/// .expect("ready")?;
/// let snap_after_ok = substitute.snapshot();
/// let snap_after_revoke = substitute.apply_transition(
///     ArtifactVerifierSubstituteTransition::RevokeSignerKey {
///         signer_key_id: signer_id,
///     },
/// )?;
/// let revoked_err = poll_once(port.verify_artifact(
///     ArtifactVerifierPortParams { plan_params },
///     ArtifactVerifierPortPayload {
///         execution_context,
///         input: make_input()?,
///     },
/// ))
/// .expect("ready")
/// .expect_err("revoked signer must be refused");
///
/// // Assert
/// let view = output
///     .verified_attestation
///     .decode_receipt(VerifiedArtifactAttestationReceiptParams {
///         accepted_form: output.output_forms().attestation_form,
///     })?;
/// assert_eq!(view.signer_lifecycle_state, SigningKeyLifecycleState::Active);
/// assert_eq!(snap_after_ok.verified_call_count, 1);
/// assert!(snap_after_revoke.revoked_signers.contains(&signer_id));
/// assert_eq!(revoked_err.disposition(), ArtifactVerifierDisposition::ValueRefusal);
/// assert_eq!(
///     revoked_err
///         .downcast_member_source_ref::<ArtifactVerifierSubstituteMemberError>()
///         .map(ArtifactVerifierSubstituteMemberError::reason),
///     Some(&ArtifactVerifierSubstituteMemberReason::SignerRevokedByAuthority {
///         scheme_id: SignatureSchemeId::MlDsa87,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct InMemoryArtifactVerifierPortSubstitute {
    pub(super) declaration: ArtifactVerifierDeclaration,
    pub(super) authority_secret: SecretWrapper,
    pub(super) verification_tick_step_millis: u64,
    pub(super) max_tracked_execution_keys: usize,
    pub(super) state: Mutex<SubstituteAuthorityState>,
}
