//! Named CAS input/output slot form bundles, explicit output-inheritance rules, and stage plan parameter types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::{
    MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
};

use super::interface::{
    CasCiphertextIsolationForm, CasCommitProvenanceForm, CasEvictionFormDescriptor,
    CasFinalityMode, CasHitAccessBoundaryForm, CasInheritedProperty, CasInputSlotName,
    CasOperationKind, CasOutputSlotName, CasPinFormDescriptor, CasPinOperationKind,
    CasPolicyOperationKind, CasQuotaFormDescriptor, CasQuotaMode, CasRootFormDescriptor,
    CasSymlinkPolicyForm,
};

/// Named CAS stage input slot form bundle validated against member declarations and fingerprinted for idempotency.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasInputSlotForms {
    /// Optional target Merkle root form descriptor.
    pub target_root_form: Option<MerkleRootForm>,
    /// Optional tarball Bao outboard form descriptor.
    pub tarball_outboard_form: Option<MerkleOutboardForm>,
    /// Optional tarball verified streaming slice form descriptor.
    pub tarball_verified_slice_form: Option<MerkleVerifiedSliceForm>,
    /// Optional plaintext commit provenance form descriptor.
    pub commit_provenance_form: Option<CasCommitProvenanceForm>,
    /// Optional live-project pin form descriptor.
    pub project_pin_form: Option<CasPinFormDescriptor>,
    /// Optional non-secret single-use ticket form descriptor.
    pub single_use_ticket_form: Option<SingleUseFormDescriptor>,
}

/// Output slot form descriptor emitted by [`CasOperationKind::ServeHit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasServedArtifactFormDescriptor {
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form.
    pub root_form: CasRootFormDescriptor,
    /// Local hit access boundary guarantee (`LocalRetainedZeroRemoteZeroAuth`).
    pub hit_access_boundary: CasHitAccessBoundaryForm,
    /// Zero-symlink storage guarantee (`ZeroSymlinks`).
    pub symlink_policy: CasSymlinkPolicyForm,
}

/// Output slot form descriptor emitted by [`CasOperationKind::PinProject`] and [`CasOperationKind::UnpinProject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasPinOutcomeFormDescriptor {
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form.
    pub root_form: CasRootFormDescriptor,
    /// Resulting live-project pin disposition (`LiveProjectPinned` or `LiveProjectUnpin`).
    pub pin_form: CasPinFormDescriptor,
}

/// Output slot form descriptor emitted by commit, quota-eviction, and policy-inspection operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasCachePolicyReportFormDescriptor {
    /// Active plaintext CAS quota mode.
    pub quota_mode: CasQuotaMode,
    /// Active unpinned eviction policy.
    pub eviction_form: CasEvictionFormDescriptor,
    /// Zero-symlink storage guarantee (`ZeroSymlinks`).
    pub symlink_policy: CasSymlinkPolicyForm,
    /// Ciphertext lifecycle isolation guarantee (`IndependentFromSeedHostObligations`).
    pub ciphertext_isolation: CasCiphertextIsolationForm,
    /// Whether the policy report can surface non-re-authorizable eviction warnings.
    pub exposes_eviction_warnings: bool,
}

/// Explicit output-to-input slot form inheritance rule declaring one inherited property.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasSlotInheritanceRule {
    /// Target output slot receiving the inherited property.
    pub output_slot: CasOutputSlotName,
    /// Source input slot supplying the inherited property.
    pub source_input_slot: CasInputSlotName,
    /// Closed inherited property carried from source slot to output slot.
    pub inherited_property: CasInheritedProperty,
}

/// Admitted output-slot construction parameters for [`CasOperationKind::CommitArtifact`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasCommitOutputFormsParams {
    /// Committed Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form.
    pub root_form: CasRootFormDescriptor,
    /// Active plaintext CAS quota mode.
    pub quota_mode: CasQuotaMode,
    /// Active unpinned eviction policy.
    pub eviction_form: CasEvictionFormDescriptor,
    /// Whether the emitted cache policy report can surface non-re-authorizable eviction warnings.
    pub exposes_eviction_warnings: bool,
}

/// Admitted output-slot construction parameters for [`CasOperationKind::FinalizeCommit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasFinalizeOutputFormsParams {
    /// Finalized Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form.
    pub root_form: CasRootFormDescriptor,
}

/// Admitted output-slot construction parameters for [`CasOperationKind::ServeHit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasServeHitOutputFormsParams {
    /// Served Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form.
    pub root_form: CasRootFormDescriptor,
}

/// Admitted output-slot construction parameters for [`CasPinOperationKind::PinProject`] and [`CasPinOperationKind::UnpinProject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasPinOutputFormsParams {
    /// Narrowed pin or unpin operation kind fixing `LiveProjectPinned` vs `LiveProjectUnpin`.
    pub operation: CasPinOperationKind,
    /// Pinned or unpinned Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form.
    pub root_form: CasRootFormDescriptor,
}

/// Admitted output-slot construction parameters for [`CasPolicyOperationKind::EnforceQuotaEviction`] and [`CasPolicyOperationKind::InspectCachePolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasPolicyOutputFormsParams {
    /// Narrowed quota-eviction or policy-inspection operation kind.
    pub operation: CasPolicyOperationKind,
    /// Active plaintext CAS quota mode.
    pub quota_mode: CasQuotaMode,
    /// Active unpinned eviction policy.
    pub eviction_form: CasEvictionFormDescriptor,
    /// Whether the emitted cache policy report can surface non-re-authorizable eviction warnings.
    pub exposes_eviction_warnings: bool,
}

/// Closed infallible construction sum for [`CasOutputSlotForms::from_admitted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasAdmittedOutputFormsParams {
    /// Validated [`CasOperationKind::CommitArtifact`] output forms.
    Commit(CasCommitOutputFormsParams),
    /// Validated [`CasOperationKind::FinalizeCommit`] output forms.
    Finalize(CasFinalizeOutputFormsParams),
    /// Validated [`CasOperationKind::CompensateCommit`] output forms (all slots absent, zero inheritance rules).
    Compensate,
    /// Validated [`CasOperationKind::ServeHit`] output forms.
    ServeHit(CasServeHitOutputFormsParams),
    /// Validated [`CasOperationKind::PinProject`] or [`CasOperationKind::UnpinProject`] output forms.
    PinOrUnpin(CasPinOutputFormsParams),
    /// Validated [`CasOperationKind::EnforceQuotaEviction`] or [`CasOperationKind::InspectCachePolicy`] output forms.
    EvictOrInspectPolicy(CasPolicyOutputFormsParams),
}

/// Boundary constructor parameters for [`CasOutputSlotForms::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasOutputSlotFormsConstructorParams {
    /// Target CAS operation kind whose slot presence, policy guarantees, and inheritance rules are validated.
    pub operation: CasOperationKind,
    /// Optional committed root slot form.
    pub committed_root_form: Option<CasRootFormDescriptor>,
    /// Optional served tarball slot form.
    pub served_tarball_form: Option<CasServedArtifactFormDescriptor>,
    /// Optional live-project pin state slot form.
    pub pin_state_form: Option<CasPinOutcomeFormDescriptor>,
    /// Optional cache policy report slot form.
    pub cache_policy_report_form: Option<CasCachePolicyReportFormDescriptor>,
    /// Declared set of output-to-input slot inheritance rules.
    pub inheritance_rules: BTreeSet<CasSlotInheritanceRule>,
}

/// Validated CAS output slot form bundle carrying exact per-operation slots and canonical inheritance rules.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasOutputSlotForms {
    pub(super) operation: CasOperationKind,
    pub(super) committed_root_form: Option<CasRootFormDescriptor>,
    pub(super) served_tarball_form: Option<CasServedArtifactFormDescriptor>,
    pub(super) pin_state_form: Option<CasPinOutcomeFormDescriptor>,
    pub(super) cache_policy_report_form: Option<CasCachePolicyReportFormDescriptor>,
    pub(super) inheritance_rules: BTreeSet<CasSlotInheritanceRule>,
}

/// Stage plan parameters governing CAS acceptance and domain-separated idempotency fingerprinting.
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-05, PR-06, BRANCH-FINGERPRINT-SUCCESS
/// // Contract: CasStagePlanParams::input_fingerprint derives a deterministic 64-byte KMAC256 InputFingerprint sensitive to plan parameters.
/// // Arrange: compliant CommitArtifact stage plan, public input slot forms, and a SecretWrapper key.
/// // Act: compute input_fingerprint twice on identical inputs and once with a distinct caller context.
/// // Assert: identical inputs yield identical InputFingerprint while distinct context yields a different digest.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasCommitProvenanceForm, CasDeclarationError,
///     CasEvictionFormDescriptor, CasFinalityMode, CasHitAccessBoundaryForm, CasInputSlotForms,
///     CasOperationKind, CasPinFormDescriptor, CasPlanFingerprintParams, CasQuotaFormDescriptor,
///     CasStagePlanParams, CasSymlinkPolicyForm,
/// };
/// use protocol_products::merkle_commitment::{
///     MerkleCodecKind, MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
/// };
///
/// // Arrange
/// let secret_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 16,
///     },
///     secret_bytes: vec![0x4B_u8; 16],
/// })
/// .map_err(CasDeclarationError::SecretWrapper)?;
/// let plan = CasStagePlanParams {
///     operation: CasOperationKind::CommitArtifact,
///     requested_finality: Some(CasFinalityMode::Compensable),
///     finalizer_wired: true,
///     compensation_wired: true,
///     admit_crash_repetition: false,
///     quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///     eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///     symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///     ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///     hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///     declared_tarball_byte_ceiling: Some(67_108_864),
/// };
/// let input_forms = CasInputSlotForms {
///     target_root_form: Some(MerkleRootForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     tarball_outboard_form: Some(MerkleOutboardForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     tarball_verified_slice_form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     commit_provenance_form: Some(CasCommitProvenanceForm::PublicUpstreamIngest),
///     project_pin_form: Some(CasPinFormDescriptor::Unpinned),
///     single_use_ticket_form: None,
/// };
///
/// // Act
/// let first = plan.input_fingerprint(CasPlanFingerprintParams {
///     secret_key: &secret_key,
///     digest_key: b"cas-stage-prf-key",
///     input_forms: &input_forms,
///     caller_context: b"stage-commit-a",
/// })?;
/// let second = plan.input_fingerprint(CasPlanFingerprintParams {
///     secret_key: &secret_key,
///     digest_key: b"cas-stage-prf-key",
///     input_forms: &input_forms,
///     caller_context: b"stage-commit-a",
/// })?;
/// let other = plan.input_fingerprint(CasPlanFingerprintParams {
///     secret_key: &secret_key,
///     digest_key: b"cas-stage-prf-key",
///     input_forms: &input_forms,
///     caller_context: b"stage-commit-b",
/// })?;
///
/// // Assert
/// assert_eq!(first, second);
/// assert_ne!(first, other);
/// # Ok::<(), CasDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasStagePlanParams {
    /// Target CAS operation kind.
    pub operation: CasOperationKind,
    /// Requested saga finality mode (if mutating).
    pub requested_finality: Option<CasFinalityMode>,
    /// Whether a post-refusal-window finalizer stage is wired.
    pub finalizer_wired: bool,
    /// Whether a reverse-topological compensation stage is wired.
    pub compensation_wired: bool,
    /// Whether the stage plan admits crash repetition under bounded replay.
    pub admit_crash_repetition: bool,
    /// Configured plaintext CAS quota form.
    pub quota_form: CasQuotaFormDescriptor,
    /// Configured unpinned eviction policy.
    pub eviction_form: CasEvictionFormDescriptor,
    /// Configured symlink policy (validated fail-closed during acceptance).
    pub symlink_policy: CasSymlinkPolicyForm,
    /// Configured ciphertext isolation policy (validated fail-closed during acceptance).
    pub ciphertext_isolation: CasCiphertextIsolationForm,
    /// Configured local hit access boundary (validated fail-closed during acceptance).
    pub hit_access_boundary: CasHitAccessBoundaryForm,
    /// Optional declared per-tarball byte ceiling checked against bounded quota and member limits.
    pub declared_tarball_byte_ceiling: Option<u64>,
}

/// Parameters consumed by [`CasStagePlanParams::input_fingerprint`] to derive a deterministic `64`-byte `KMAC256` [`boundary_wrappers::idempotency_primitives::InputFingerprint`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CasPlanFingerprintParams<'a> {
    /// Borrowed [`SecretWrapper`] whose private bytes are fingerprinted in place without copying or exposing raw bytes.
    pub secret_key: &'a SecretWrapper,
    /// Keying material for `KMAC256`, bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Borrowed stage input slot form bundle included in the canonical transcript.
    pub input_forms: &'a CasInputSlotForms,
    /// Caller context bytes bounded to `0..=MAX_CAS_FINGERPRINT_CONTEXT_BYTES`.
    pub caller_context: &'a [u8],
}
