//! Public bounds, transcript-framing constants, unit and parameterized closed-set descriptors, and bounded value primitives for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleOutboardForm, MerkleVerifiedSliceForm,
};

pub use super::interface_declarations::{
    CasCohesiveMemberDeclarationParams, CasCohesiveOperationTable, CasMemberDeclaration,
    CasMemberDeclarationConstructorParams, CasOperationDeclaration,
    CasOperationDeclarationConstructorParams, CasPrimaryFinalityProfile,
    CasProvenanceAcceptanceProfile, CasValidCompensationOperationParams,
    CasValidEvictionOperationParams, CasValidFinalizerOperationParams,
    CasValidOperationDeclarationParams, CasValidPrimaryIrreversibleParams,
    CasValidReadOnlyOperationParams,
};
pub use super::interface_error::{
    CasAdmittedFinalityModeAdmissionReturn, CasCiphertextIsolationFormAdmissionReturn,
    CasCommitProvenanceKindAdmissionReturn, CasCrashRepetitionBehaviorAdmissionReturn,
    CasCrossSlotRelationAdmissionReturn, CasDeclarationDomainAdmissionReturn, CasDeclarationError,
    CasEvictionFormDescriptorAdmissionReturn, CasEvictionWarningKindAdmissionReturn,
    CasFinalityModeAdmissionReturn, CasHitAccessBoundaryFormAdmissionReturn,
    CasIdentifierAdmissionReturn, CasInheritedPropertyAdmissionReturn,
    CasInnerSelectionPolicyAdmissionReturn, CasInputSlotNameAdmissionReturn,
    CasMemberDeclarationTryNewReturn, CasOperationDeclarationTryNewReturn,
    CasOperationKindAdmissionReturn, CasOutputSlotFormsTryNewReturn,
    CasOutputSlotNameAdmissionReturn, CasPinFormDescriptorAdmissionReturn,
    CasPlanFingerprintReturn, CasProjectPinIdTryNewReturn, CasQuotaBytesTryNewReturn,
    CasQuotaModeAdmissionReturn, CasRootFormAdmissionReturn, CasSingleUseSlotCheckReturn,
    CasSymlinkPolicyFormAdmissionReturn, CasTarballByteLimitTryNewReturn,
    CasTarballLimitPresetAdmissionReturn,
};
pub use super::interface_slots::{
    CasAdmittedOutputFormsParams, CasCachePolicyReportFormDescriptor, CasCommitOutputFormsParams,
    CasFinalizeOutputFormsParams, CasInputSlotForms, CasOutputSlotForms,
    CasOutputSlotFormsConstructorParams, CasPinOutcomeFormDescriptor, CasPinOutputFormsParams,
    CasPlanFingerprintParams, CasPolicyOutputFormsParams, CasServeHitOutputFormsParams,
    CasServedArtifactFormDescriptor, CasSlotInheritanceRule, CasStagePlanParams,
};

/// Minimum bounded plaintext CAS quota ceiling in bytes (`1`, refusing `0`-byte bounded ceilings).
pub const MIN_CAS_QUOTA_BYTES: u64 = 1;

/// Minimum declared per-tarball byte ceiling (`1`, while `0`-byte tarballs remain valid runtime artifacts below any positive ceiling).
pub const MIN_CAS_TARBALL_BYTE_LENGTH: u64 = 1;

/// Maximum declared per-tarball byte ceiling (`1_073_741_824`, `1 GiB`, accommodating large SDK tarballs streamed in `1 MiB` verified slices).
pub const MAX_CAS_TARBALL_BYTE_LENGTH: u64 = 1_073_741_824;

/// Nonzero leading transcript frame version tag (`1_u8`) for [`CasStagePlanParams::input_fingerprint`].
pub const CAS_FINGERPRINT_FRAME_VERSION_V1: u8 = 1;

/// Maximum caller context byte length (`32_768`, `32 KiB`) admitted by [`CasStagePlanParams::input_fingerprint`].
pub const MAX_CAS_FINGERPRINT_CONTEXT_BYTES: usize = 32_768;

/// Non-empty `36`-byte `NIST SP 800-185` `KMAC256` customization string isolating `cas-port` stage fingerprints.
pub const CAS_DECLARATION_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.cas-port.declaration.v1";

/// Closed domain identifier typing unknown-spelling and unknown-wire-code refusals without storing closed-set names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasDeclarationDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// CAS family member identifier (`"identifier"`, wire code `2_u8`).
    Identifier,
    /// CAS operation kind (`"operation_kind"`, wire code `3_u8`).
    OperationKind,
    /// Full architectural finality mode (`"finality_mode"`, wire code `4_u8`).
    FinalityMode,
    /// Narrowed CAS-admitted finality mode (`"admitted_finality_mode"`, wire code `5_u8`).
    AdmittedFinalityMode,
    /// Crash repetition behavior (`"crash_repetition_behavior"`, wire code `6_u8`).
    CrashRepetitionBehavior,
    /// Live-project pin form descriptor (`"pin_form"`, wire code `7_u8`).
    PinForm,
    /// Plaintext CAS quota mode (`"quota_mode"`, wire code `8_u8`).
    QuotaMode,
    /// Unpinned eviction policy descriptor (`"eviction_form"`, wire code `9_u8`).
    EvictionForm,
    /// Eviction warning classification (`"eviction_warning_kind"`, wire code `10_u8`).
    EvictionWarningKind,
    /// Symlink policy descriptor (`"symlink_policy"`, wire code `11_u8`).
    SymlinkPolicy,
    /// Ciphertext isolation policy descriptor (`"ciphertext_isolation"`, wire code `12_u8`).
    CiphertextIsolation,
    /// Local CAS hit access boundary descriptor (`"hit_access_boundary"`, wire code `13_u8`).
    HitAccessBoundary,
    /// Commit provenance classification (`"commit_provenance_kind"`, wire code `14_u8`).
    CommitProvenanceKind,
    /// Named CAS input slot identifier (`"input_slot_name"`, wire code `15_u8`).
    InputSlotName,
    /// Named CAS output slot identifier (`"output_slot_name"`, wire code `16_u8`).
    OutputSlotName,
    /// Inherited slot property identifier (`"inherited_property"`, wire code `17_u8`).
    InheritedProperty,
    /// Cross-slot consistency relation identifier (`"cross_slot_relation"`, wire code `18_u8`).
    CrossSlotRelation,
    /// Inner-call selection policy identifier (`"inner_selection_policy"`, wire code `19_u8`).
    InnerSelectionPolicy,
    /// Preset per-tarball byte ceiling identifier (`"tarball_limit_preset"`, wire code `20_u8`).
    TarballLimitPreset,
}

/// Closed CAS family member identifier naming the local atomic temp-then-rename filesystem CAS member.
///
/// # Examples
///
/// ```
/// // Covers: PR-04, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: CasIdentifier::Filesystem exposes spelling "filesystem", wire code 1_u8, and round-trips boundary admission.
/// // Arrange: CasIdentifier::Filesystem.
/// // Act: read name() and wire_code(), then re-admit via try_from_name and try_from_wire_code.
/// // Assert: spelling equals "filesystem", wire code equals 1_u8, and both admissions return Ok(Filesystem).
/// use cas_port::declaration::{CasDeclarationError, CasIdentifier};
///
/// // Arrange
/// let member = CasIdentifier::Filesystem;
///
/// // Act
/// let spelling = member.name();
/// let code = member.wire_code();
/// let from_name = CasIdentifier::try_from_name(spelling)?;
/// let from_code = CasIdentifier::try_from_wire_code(code)?;
///
/// // Assert
/// assert_eq!(spelling, "filesystem");
/// assert_eq!(code, 1_u8);
/// assert_eq!(from_name, CasIdentifier::Filesystem);
/// assert_eq!(from_code, CasIdentifier::Filesystem);
/// # Ok::<(), CasDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasIdentifier {
    /// Local atomic temp-then-rename filesystem CAS adapter (`"filesystem"`, wire code `1_u8`).
    Filesystem,
}

/// Closed CAS operation identifier classifying all eight cohesive CAS family operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasOperationKind {
    /// Verified atomic plaintext tarball commit (`"commit_artifact"`, wire code `1_u8`).
    CommitArtifact,
    /// Post-refusal-window saga finalizer (`"finalize_commit"`, wire code `2_u8`).
    FinalizeCommit,
    /// Reverse-topological saga compensation (`"compensate_commit"`, wire code `3_u8`).
    CompensateCommit,
    /// Local plaintext CAS hit serve (`"serve_hit"`, wire code `4_u8`).
    ServeHit,
    /// Live-project retention pin mutation (`"pin_project"`, wire code `5_u8`).
    PinProject,
    /// Live-project retention unpin mutation (`"unpin_project"`, wire code `6_u8`).
    UnpinProject,
    /// Plaintext quota enforcement and unpinned eviction (`"enforce_quota_eviction"`, wire code `7_u8`).
    EnforceQuotaEviction,
    /// Side-effect-free cache policy inspection (`"inspect_cache_policy"`, wire code `8_u8`).
    InspectCachePolicy,
}

/// Closed architectural finality mode modeling all three saga finality classifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasFinalityMode {
    /// Compensable irreversible effect (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Resumable idempotent effect (`"resumable"`, wire code `2_u8`).
    Resumable,
    /// Terminal non-compensable finality refused by CAS acceptance (`"terminal"`, wire code `3_u8`).
    Terminal,
}

/// Narrowed closed finality mode subset admitted on plaintext CAS member declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasAdmittedFinalityMode {
    /// Compensable irreversible effect (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Resumable idempotent effect (`"resumable"`, wire code `2_u8`).
    Resumable,
}

/// Closed consuming narrowing sum partitioning [`CasFinalityMode`] into CAS-admitted vs `Terminal` modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasFinalityModeNarrowing {
    /// Narrowed CAS-admitted finality mode (`Compensable` or `Resumable`).
    Admitted(CasAdmittedFinalityMode),
    /// Un-admitted terminal finality mode preserved unchanged for acceptance refusal.
    Terminal(CasFinalityMode),
}

/// Closed crash-repetition behavior descriptor for mutating CAS operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasCrashRepetitionBehavior {
    /// Deduplicated across crashes by content root and idempotency key (`"deduplicated_by_content_root_and_key"`, wire code `1_u8`).
    DeduplicatedByContentRootAndKey,
    /// May repeat after crash under bounded replay rules (`"may_repeat_after_crash"`, wire code `2_u8`).
    MayRepeatAfterCrash,
}

/// Closed live-project pinning disposition descriptor (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPinFormDescriptor {
    /// Unpinned plaintext entry eligible for quota eviction (`"unpinned"`, wire code `1_u8`).
    Unpinned,
    /// Plaintext entry pinned by a live project (`"live_project_pinned"`, wire code `2_u8`).
    LiveProjectPinned,
    /// Live-project unpin transition (`"live_project_unpin"`, wire code `3_u8`).
    LiveProjectUnpin,
}

/// Closed plaintext CAS quota mode (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasQuotaMode {
    /// Default unbounded plaintext retention (`"unbounded_retention"`, wire code `1_u8`).
    UnboundedRetention,
    /// Positive byte-ceiling bounded retention (`"bounded_bytes"`, wire code `2_u8`).
    BoundedBytes,
}

/// Closed unpinned eviction policy descriptor (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasEvictionFormDescriptor {
    /// Refuse writes when quota would be exceeded (`"refuse_on_quota_exceeded"`, wire code `1_u8`).
    RefuseOnQuotaExceeded,
    /// Evict unpinned LRU entries while warning on non-re-authorizable plaintext (`"evict_unpinned_least_recently_used_with_warning"`, wire code `2_u8`).
    EvictUnpinnedLeastRecentlyUsedWithWarning,
    /// Evict only unpinned entries that remain re-authorizable (`"evict_reauthorizable_unpinned_only"`, wire code `3_u8`).
    EvictReauthorizableUnpinnedOnly,
}

/// Closed warning kind emitted when unpinned non-re-authorizable plaintext is evicted (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasEvictionWarningKind {
    /// Evicted plaintext came from an authorized decryption that cannot be re-authorized (`"non_reauthorizable_plaintext_evicted"`, wire code `1_u8`).
    NonReauthorizablePlaintextEvicted,
}

/// Closed two-state symlink policy descriptor (`PR-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasSymlinkPolicyForm {
    /// Compliant zero-symlink plaintext CAS policy (`"zero_symlinks"`, wire code `1_u8`).
    ZeroSymlinks,
    /// Non-compliant symlink-permitting policy refused on admission (`"symlinks_permitted"`, wire code `2_u8`).
    SymlinksPermitted,
}

/// Closed two-state ciphertext lifecycle isolation descriptor (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasCiphertextIsolationForm {
    /// Compliant isolation from `seed-host-port` ciphertext obligations (`"independent_from_seed_host_obligations"`, wire code `1_u8`).
    IndependentFromSeedHostObligations,
    /// Non-compliant coupling to ciphertext storage refused on admission (`"shared_with_ciphertext_store"`, wire code `2_u8`).
    SharedWithCiphertextStore,
}

/// Closed two-state local hit access boundary descriptor (`PR-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasHitAccessBoundaryForm {
    /// Compliant local hit serving with zero remote, chain, entitlement, or decryption access (`"local_retained_zero_remote_zero_auth"`, wire code `1_u8`).
    LocalRetainedZeroRemoteZeroAuth,
    /// Non-compliant hit boundary requiring remote or authorization access refused on admission (`"requires_remote_or_authorization"`, wire code `2_u8`).
    RequiresRemoteOrAuthorization,
}

/// Closed commit provenance kind distinguishing public upstream ingest from authorized decryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasCommitProvenanceKind {
    /// Plaintext tarball committed from public upstream ingest (`"public_upstream_ingest"`, wire code `1_u8`).
    PublicUpstreamIngest,
    /// Plaintext tarball committed after authorized ciphertext decryption (`"authorized_ciphertext_decryption"`, wire code `2_u8`).
    AuthorizedCiphertextDecryption,
}

/// Closed named input slot identifier for CAS stage form bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasInputSlotName {
    /// Target `CT-MERKLE-512-4K-V1` root slot (`"target_root"`, wire code `1_u8`).
    TargetRoot,
    /// Tarball outboard proof slot (`"tarball_outboard"`, wire code `2_u8`).
    TarballOutboard,
    /// Tarball verified streaming slice slot (`"tarball_verified_slice"`, wire code `3_u8`).
    TarballVerifiedSlice,
    /// Commit provenance metadata slot (`"commit_provenance"`, wire code `4_u8`).
    CommitProvenance,
    /// Live-project pin slot (`"project_pin"`, wire code `5_u8`).
    ProjectPin,
    /// Optional non-secret single-use ticket slot (`"single_use_ticket"`, wire code `6_u8`).
    SingleUseTicket,
}

/// Closed named output slot identifier for CAS stage output form bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasOutputSlotName {
    /// Committed root output slot (`"committed_root"`, wire code `1_u8`).
    CommittedRoot,
    /// Locally served plaintext tarball slot (`"served_tarball"`, wire code `2_u8`).
    ServedTarball,
    /// Live-project pin state output slot (`"pin_state"`, wire code `3_u8`).
    PinState,
    /// Cache policy and eviction report output slot (`"cache_policy_report"`, wire code `4_u8`).
    CachePolicyReport,
}

/// Closed inherited slot property identifier linking output slots to input slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasInheritedProperty {
    /// Commitment scheme and canonical wire codec (`"commitment_scheme_and_codec"`, wire code `1_u8`).
    CommitmentSchemeAndCodec,
    /// Option C1 unkeyed public plaintext disclosure mode (`"plaintext_public_disclosure"`, wire code `2_u8`).
    PlaintextPublicDisclosure,
    /// Live-project pin disposition (`"pin_disposition"`, wire code `3_u8`).
    PinDisposition,
    /// Re-authorization eviction warning class (`"reauthorization_class"`, wire code `4_u8`).
    ReauthorizationClass,
}

/// Closed cross-slot consistency relation identifier required by a CAS member declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasCrossSlotRelation {
    /// Root, outboard, and verified slice share `CT-MERKLE-512-4K-V1` `PlaintextPublic` and identical codec (`"root_outboard_and_slice_share_ct_merkle_512_public_codec"`, wire code `1_u8`).
    RootOutboardAndSliceShareCtMerkle512PublicCodec,
    /// Authorized decryption provenance carries an accepted [`DeploymentIdFormDescriptor`] (`"authorized_decryption_carries_accepted_deployment_id_form"`, wire code `2_u8`).
    AuthorizedDecryptionCarriesAcceptedDeploymentIdForm,
    /// Live-project pin operation carries a non-zero [`CasProjectPinId`] (`"live_project_pin_carries_non_zero_project_id"`, wire code `3_u8`).
    LiveProjectPinCarriesNonZeroProjectId,
    /// Bounded quota ceiling admits the declared tarball ceiling (`"bounded_quota_admits_declared_tarball_ceiling"`, wire code `4_u8`).
    BoundedQuotaAdmitsDeclaredTarballCeiling,
    /// Optional single-use input slot is restricted to non-secret `PublicUnscoped` forms (`"single_use_slot_restricts_to_public_unscoped"`, wire code `5_u8`).
    SingleUseSlotRestrictsToPublicUnscoped,
}

/// Closed inner-call selection policy identifier for CAS leaf adapters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasInnerSelectionPolicy {
    /// Leaf process-boundary adapter with zero inner family calls (`"process_boundary_leaf_adapter"`, wire code `1_u8`).
    ProcessBoundaryLeafAdapter,
}

/// Closed preset per-tarball byte ceiling identifier for [`CasTarballByteLimit::from_preset`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasTarballLimitPreset {
    /// Standard package tarball ceiling of `64 MiB` (`"standard_package_64_mib"`, wire code `1_u8`).
    StandardPackage64MiB,
    /// Large SDK tarball ceiling of `256 MiB` (`"large_sdk_256_mib"`, wire code `2_u8`).
    LargeSdk256MiB,
    /// Maximum supported tarball ceiling of `1 GiB` (`"maximum_1_gib"`, wire code `3_u8`).
    Maximum1GiB,
}

/// Narrowed closed operation subset for live-project pin and unpin output slot forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPinOperationKind {
    /// Live-project pin operation (`"pin_project"`).
    PinProject,
    /// Live-project unpin operation (`"unpin_project"`).
    UnpinProject,
}

/// Narrowed closed operation subset for quota-eviction and cache-policy output slot forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPolicyOperationKind {
    /// Quota enforcement and unpinned eviction operation (`"enforce_quota_eviction"`).
    EnforceQuotaEviction,
    /// Side-effect-free cache policy inspection operation (`"inspect_cache_policy"`).
    InspectCachePolicy,
}

/// Narrowed closed operation subset for side-effect-free read-only CAS operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasReadOnlyOperationKind {
    /// Local CAS hit serve operation (`"serve_hit"`).
    ServeHit,
    /// Cache policy inspection operation (`"inspect_cache_policy"`).
    InspectCachePolicy,
}

/// Narrowed closed operation subset for primary mutating CAS operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPrimaryIrreversibleOperationKind {
    /// Verified atomic plaintext tarball commit (`"commit_artifact"`).
    CommitArtifact,
    /// Live-project retention pin mutation (`"pin_project"`).
    PinProject,
    /// Live-project retention unpin mutation (`"unpin_project"`).
    UnpinProject,
}

/// Closed refusal profile making post-effect refusal without post-admission refusal unrepresentable by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasCompensableRefusalProfile {
    /// Operation raises neither post-admission nor post-effect refusal (`"no_post_admission_refusal"`).
    NoPostAdmissionRefusal,
    /// Operation may refuse after admission only before mutating durable state (`"pre_effect_refusal_only"`).
    PreEffectRefusalOnly,
    /// Compensable operation may refuse after its own durable effect (`"may_refuse_after_own_effect"`).
    MayRefuseAfterOwnEffect,
}

/// Closed execution-scope profile selecting non-empty subsets of `{StageExecution, InnerFamilyCall}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPrimaryExecutionScopeProfile {
    /// Admits `StageExecution` only (`"stage_execution_only"`).
    StageExecutionOnly,
    /// Admits `InnerFamilyCall` only (`"inner_family_call_only"`).
    InnerFamilyCallOnly,
    /// Admits both `StageExecution` and `InnerFamilyCall` (`"stage_and_inner_family_call"`).
    StageAndInnerFamilyCall,
}

/// Single-variant unit guarantee encoding zero-symlink compliance (`PR-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasZeroSymlinkGuarantee {
    /// Plaintext CAS forbids symlinks unconditionally (`"zero_symlinks"`).
    ZeroSymlinks,
}

/// Single-variant unit guarantee encoding ciphertext obligation isolation (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasIndependentCiphertextGuarantee {
    /// Plaintext CAS quota and eviction remain independent from `seed-host-port` obligations (`"independent_from_seed_host_obligations"`).
    IndependentFromSeedHostObligations,
}

/// Single-variant unit guarantee encoding zero-remote/zero-authorization local hit serving (`PR-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasLocalHitBoundaryGuarantee {
    /// Local plaintext CAS hits require zero swarm, chain, entitlement, or decryption access (`"local_retained_zero_remote_zero_auth"`).
    LocalRetainedZeroRemoteZeroAuth,
}

/// Single-variant unit guarantee encoding public multi-use settlement output custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPublicOutputCustodyGuarantee {
    /// CAS settlement output slots use non-secret `PublicMultiUse` custody (`"public_multi_use"`).
    PublicMultiUse,
}

/// Closed parameterized Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form descriptor (`PR-04`, `PR-06`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-06, BRANCH-ROOT-FORM-PROJECTIONS, BRANCH-ROOT-FORM-ADMIT-PLAINTEXT-PUBLIC, BRANCH-ROOT-FORM-COMMIT-SLOTS-MATCH
/// // Contract: CasRootFormDescriptor admits PlaintextPublic MerkleRootForm and aligns commit outboard and verified-slice forms.
/// // Arrange: MerkleRootForm::PlaintextPublic under FieldFrame.
/// // Act: admit via try_from_merkle_root_form, project outboard/slice forms, and verify matches_commit_artifact_forms.
/// // Assert: scheme is CtMerkle512_4kV1, role is Plaintext, disclosure is Public, and commit artifact slots match.
/// use cas_port::declaration::{
///     CasCommitArtifactFormsCheckParams, CasDeclarationError, CasRootFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
///     PlaintextRootDisclosureMode,
/// };
///
/// // Arrange
/// let merkle_form = MerkleRootForm::PlaintextPublic {
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
///
/// // Act
/// let root_form = CasRootFormDescriptor::try_from_merkle_root_form(merkle_form)?;
/// let matched = root_form.matches_commit_artifact_forms(CasCommitArtifactFormsCheckParams {
///     outboard_form: root_form.into_merkle_outboard_form(),
///     verified_slice_form: root_form.into_merkle_verified_slice_form(),
/// });
///
/// // Assert
/// assert_eq!(root_form.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
/// assert_eq!(root_form.object_role(), MerkleObjectRole::Plaintext);
/// assert_eq!(root_form.disclosure_mode(), PlaintextRootDisclosureMode::Public);
/// assert!(matched);
/// # Ok::<(), CasDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasRootFormDescriptor {
    /// Universal unkeyed `64`-byte `CT-MERKLE-512-4K-V1` `PlaintextPublic` root under `codec_kind`.
    CtMerkle512PlaintextPublic {
        /// Canonical wire framing codec.
        codec_kind: MerkleCodecKind,
    },
}

/// Multi-slot commit artifact alignment check parameters for [`CasRootFormDescriptor::matches_commit_artifact_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasCommitArtifactFormsCheckParams {
    /// Candidate tarball outboard form descriptor.
    pub outboard_form: MerkleOutboardForm,
    /// Candidate tarball verified streaming slice form descriptor.
    pub verified_slice_form: MerkleVerifiedSliceForm,
}

/// Closed parameterized plaintext CAS quota form descriptor (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasQuotaFormDescriptor {
    /// Unbounded plaintext retention with no byte ceiling.
    UnboundedRetention,
    /// Positive byte-ceiling bounded plaintext retention.
    BoundedBytes {
        /// Validated positive byte ceiling.
        max_retained_bytes: CasQuotaBytes,
    },
}

/// Closed parameterized plaintext commit provenance descriptor (`PR-05`, `PR-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasCommitProvenanceForm {
    /// Public upstream ingest carrying zero chain deployment identity and requiring zero eviction warning.
    PublicUpstreamIngest,
    /// Authorized ciphertext decryption carrying its deployment identity form and re-authorization class.
    AuthorizedCiphertextDecryption {
        /// Accepted deployment identity boundary product form.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Whether retained ciphertext and active credential allow re-decryption after plaintext eviction.
        reauthorizable_after_eviction: bool,
    },
}

/// Constructor parameters for [`CasProjectPinId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasProjectPinIdConstructorParams {
    /// Non-zero `64`-byte live-project pin identifier.
    pub bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Typed infallible constructor parameters for [`CasProjectPinId::from_input_fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasProjectPinFromFingerprintParams {
    /// Validated non-zero `64`-byte [`InputFingerprint`].
    pub fingerprint: InputFingerprint,
}

/// Validated non-zero `64`-byte live-project retention pin identifier (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasProjectPinId {
    pub(super) bytes: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Constructor parameters for [`CasQuotaBytes::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasQuotaBytesConstructorParams {
    /// Positive bounded retention ceiling in bytes (`>= MIN_CAS_QUOTA_BYTES`).
    pub max_retained_bytes: u64,
}

/// Typed infallible constructor parameters for [`CasQuotaBytes::from_non_zero`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasNonZeroQuotaBytesParams {
    /// Nonzero bounded retention ceiling in bytes.
    pub max_retained_bytes: NonZeroU64,
}

/// Validated positive plaintext CAS quota ceiling in bytes (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasQuotaBytes {
    pub(super) bytes: NonZeroU64,
}

/// Constructor parameters for [`CasTarballByteLimit::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasTarballByteLimitConstructorParams {
    /// Declared per-tarball byte ceiling in `[MIN_CAS_TARBALL_BYTE_LENGTH, MAX_CAS_TARBALL_BYTE_LENGTH]`.
    pub max_tarball_bytes: u64,
}

/// Typed infallible constructor parameters for [`CasTarballByteLimit::from_preset`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasTarballLimitPresetParams {
    /// Closed per-tarball byte ceiling preset.
    pub preset: CasTarballLimitPreset,
}

/// Validated per-tarball byte ceiling bounded to `[MIN_CAS_TARBALL_BYTE_LENGTH, MAX_CAS_TARBALL_BYTE_LENGTH]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasTarballByteLimit {
    pub(super) bytes: u64,
}
