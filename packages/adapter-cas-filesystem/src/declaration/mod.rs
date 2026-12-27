//! Static `CasMemberDeclaration` for `CasIdentifier::Filesystem` (`ZeroSymlinks`, `IndependentFromSeedHostObligations`, `LocalRetainedZeroRemoteZeroAuth`, `Compensable` and `Resumable` finality modes) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`cas_port::declaration`].
//!
//! This pre-fold adapter-declaration folder depends strictly inward on [`crate::settings`], shared-product boundary wrappers, protocol product descriptors, and [`cas_port::declaration`] with zero process-boundary dependencies.
//! It publishes the static and settings-bound `CasMemberDeclaration` for `CasIdentifier::Filesystem` ahead of the DAG fold, committing universal Option C1 `64`-byte (`512`-bit) `CT-MERKLE-512-4K-V1` `PlaintextPublic` roots across both canonical codecs (`PR-04`, `PR-06`), enforcing zero-symlink plaintext storage and zero secret ingress (`PR-04`), isolating plaintext quota and unpinned eviction from `seed-host-port` ciphertext obligations while tracking live-project pins and non-re-authorizable eviction warnings (`PR-05`), and serving retained local CAS hits with zero swarm access, zero chain access, zero entitlement acquisition, and zero decryption authorization (`PR-06`).
//!
//! Dependencies:
//! - [`crate::settings`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::merkle_commitment`]
//! - [`cas_port::declaration`]
//!
//! Requirements:
//! - `PR-04`
//! - `PR-05`
//! - `PR-06`
//!
//! Architectural surface and owned types:
//! - Static member-identity, policy, and custody constants:
//!   - `FILESYSTEM_CAS_IDENTIFIER` (`CasIdentifier::Filesystem` from [`cas_port::declaration`]): fixed family member identifier for the local atomic temp-then-rename filesystem CAS adapter.
//!   - `FILESYSTEM_CAS_OUTCOME_RECORD_VERSION` (`SettlementOutcomeRecordVersion::V1` from [`boundary_wrappers::idempotency_primitives`]): additive settlement outcome-record envelope version emitted for durable saga custody.
//!   - `FILESYSTEM_CAS_INNER_SELECTION_POLICY` (`CasInnerSelectionPolicy::ProcessBoundaryLeafAdapter` from [`cas_port::declaration`]): declares that this adapter is a process-boundary leaf member over injected OS/storage/hashing ports rather than selecting nested `cas-port` members.
//!   - `FILESYSTEM_CAS_ADMITS_PUBLIC_SINGLE_USE_INPUT` (`true`): declares admission of bounded non-secret `SingleUseFormDescriptor::PublicUnscoped` CAS tickets from [`boundary_wrappers::single_use_wrapper`] while refusing all `SingleUsePayloadKind::Secret` forms (`PR-04`).
//! - Owned parameter structs (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`):
//!   - `FilesystemCasDeclarationForSettingsParams<'a> { pub settings: &'a FilesystemCasSettings }` borrowing validated holder-scoped settings from [`crate::settings`] to derive a settings-bound `CasMemberDeclaration` for the DAG fold.
//!   - `FilesystemCasSingleUseTicketCheckParams { pub ticket_form: SingleUseFormDescriptor }` carrying a candidate `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`] for pre-admission secret-exclusion and byte-bound validation (`PR-04`).
//! - Cohesive declaration constructors and single-use ticket admission helper:
//!   - `filesystem_cas_operation_table() -> CasCohesiveOperationTable`: infallibly builds the cohesive eight-operation `CasCohesiveOperationTable` from [`cas_port::declaration`]:
//!     - `commit_artifact`, `pin_project`, and `unpin_project`: `CasValidPrimaryIrreversibleParams` with `execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall`, `crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey`, and `finality_profile: CasPrimaryFinalityProfile::CompensableAndResumable { refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly }` (atomic temp-then-rename commits and live-project pin updates validate roots, zero-symlink rules, and quota ceilings prior to durable rename, keeping post-admission refusals pre-effect while supporting both `Compensable` and `Resumable` finality across `StageExecution` and `InnerFamilyCall` scopes; `PR-04`, `PR-05`).
//!     - `finalize_commit`: `CasValidFinalizerOperationParams { crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey, can_raise_post_admission_refusal: true }` (`Resumable` finality in `{ExecutionIdempotencyScopeKind::SagaFinalizer}`; `PR-04`).
//!     - `compensate_commit`: `CasValidCompensationOperationParams { crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey, can_raise_post_admission_refusal: true }` (`Resumable` finality in `{ExecutionIdempotencyScopeKind::SagaCompensation}`; `PR-04`).
//!     - `serve_hit`: `CasValidReadOnlyOperationParams { can_raise_post_admission_refusal: true }` (side-effect-free local hit serving with zero remote, chain, or authorization calls; `PR-06`).
//!     - `enforce_quota_eviction`: `CasValidEvictionOperationParams { execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall, crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey, can_raise_post_admission_refusal: true }` (`Resumable` unpinned eviction preserving obligated ciphertext and flagging non-re-authorizable plaintext evictions; `PR-05`).
//!     - `inspect_cache_policy`: `CasValidReadOnlyOperationParams { can_raise_post_admission_refusal: true }` (side-effect-free policy status inspection; `PR-05`).
//!   - `filesystem_cas_member_declaration() -> CasMemberDeclaration`: infallibly constructs the static default `CasMemberDeclaration` via `CasMemberDeclaration::from_cohesive`:
//!     - `accepted_root_forms`: `CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind: MerkleCodecKind::FieldFrame }` and `CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind: MerkleCodecKind::EvmAbi }` over [`protocol_products::merkle_commitment`] (`PR-04`, `PR-06`).
//!     - `accepted_pin_forms`: all three `CasPinFormDescriptor::ALL` variants (`Unpinned`, `LiveProjectPinned`, `LiveProjectUnpin`; `PR-05`).
//!     - `accepted_quota_modes`: both `CasQuotaMode::ALL` variants (`UnboundedRetention`, `BoundedBytes`; `PR-05`).
//!     - `accepted_eviction_forms`: all three `CasEvictionFormDescriptor::ALL` variants (`RefuseOnQuotaExceeded`, `EvictUnpinnedLeastRecentlyUsedWithWarning`, `EvictReauthorizableUnpinnedOnly`; `PR-05`).
//!     - `provenance_profile`: `CasProvenanceAcceptanceProfile::UpstreamAndAuthorizedDecryption` with primary `DeploymentIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`] and empty additional deployment-id forms (`PR-04`, `PR-05`, `PR-06`).
//!     - Policy and custody guarantees: `CasZeroSymlinkGuarantee::ZeroSymlinks` (`PR-04`), `CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations` (`PR-05`), `CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth` (`PR-06`), and `CasPublicOutputCustodyGuarantee::PublicMultiUse` (matching `OutputSlotCustodyMode::PublicMultiUse` from [`boundary_wrappers::idempotency_primitives`]).
//!     - `max_tarball_byte_length`: `CasTarballByteLimit::from_preset(CasTarballLimitPresetParams { preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET })` from [`crate::settings`] and [`cas_port::declaration`] (`PR-04`).
//!     - `required_slot_relations`: all five `CasCrossSlotRelation::ALL` relations (`RootOutboardAndSliceShareCtMerkle512PublicCodec`, `AuthorizedDecryptionCarriesAcceptedDeploymentIdForm`, `LiveProjectPinCarriesNonZeroProjectId`, `BoundedQuotaAdmitsDeclaredTarballCeiling`, `SingleUseSlotRestrictsToPublicUnscoped`).
//!   - `filesystem_cas_member_declaration_for_settings(params: FilesystemCasDeclarationForSettingsParams<'_>) -> CasMemberDeclaration`: infallibly constructs the settings-bound `CasMemberDeclaration` via `CasMemberDeclaration::from_cohesive`, narrowing `accepted_quota_modes` strictly to `{params.settings.quota_form().mode()}` and `accepted_eviction_forms` strictly to `{params.settings.eviction_form()}` while binding `max_tarball_byte_length` to `params.settings.max_tarball_byte_limit()` so the DAG fold rejects any stage plan whose requested quota mode, eviction policy, or tarball ceiling conflicts with the admitted `FilesystemCasSettings` (`PR-04`, `PR-05`, `PR-06`).
//!   - `filesystem_cas_admits_single_use_ticket_form(params: FilesystemCasSingleUseTicketCheckParams) -> CasSingleUseSlotCheckReturn`: delegates to `CasInputSlotForms::validate_single_use_slot` from [`cas_port::declaration`] to refuse any `SingleUsePayloadKind::Secret` descriptor carrying a `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] or any out-of-bounds `PublicUnscoped` descriptor before plaintext CAS execution (`PR-04`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `<Type>Overrides` and `build_<type>` builders for every owned parameter struct (`FilesystemCasDeclarationForSettingsParamsOverrides` and `build_filesystem_cas_declaration_for_settings_params` taking handed `&'a FilesystemCasSettings` ahead of overrides; `FilesystemCasSingleUseTicketCheckParamsOverrides` and `build_filesystem_cas_single_use_ticket_check_params`).
//!
//! Branches (`filesystem_cas_operation_table`):
//! - `BRANCH-OPERATION-TABLE-COHESIVE`: Condition: invoked to construct the `CasIdentifier::Filesystem` cohesive operation table.
//!   Decision: builds all eight `CasOperationKind` entries with `CompensableAndResumable { refusal_profile: PreEffectRefusalOnly }` and `StageAndInnerFamilyCall` on `commit_artifact`, `pin_project`, and `unpin_project`, `Resumable` saga-scoped entries on `finalize_commit`, `compensate_commit`, and `enforce_quota_eviction`, `DeduplicatedByContentRootAndKey` across every irreversible operation, and read-only entries on `serve_hit` and `inspect_cache_policy` (`PR-04`, `PR-05`, `PR-06`).
//!   Dependency: none.
//!   Outcome: returns `CasCohesiveOperationTable` covering all eight CAS operations.
//!
//! Branches (`filesystem_cas_member_declaration`):
//! - `BRANCH-STATIC-MEMBER-DECLARATION`: Condition: invoked for static pre-fold declaration inspection of `CasIdentifier::Filesystem`.
//!   Decision: populates `CasCohesiveMemberDeclarationParams` with `FILESYSTEM_CAS_IDENTIFIER`, both `CasRootFormDescriptor::ALL` `CtMerkle512PlaintextPublic` codecs (`FieldFrame` and `EvmAbi` from [`protocol_products::merkle_commitment`]), all `CasPinFormDescriptor::ALL`, `CasQuotaMode::ALL`, and `CasEvictionFormDescriptor::ALL` variants, `UpstreamAndAuthorizedDecryption` over `DeploymentIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`], `ZeroSymlinks`, `IndependentFromSeedHostObligations`, `LocalRetainedZeroRemoteZeroAuth`, `PublicMultiUse`, `FILESYSTEM_CAS_ADMITS_PUBLIC_SINGLE_USE_INPUT`, `DEFAULT_CAS_TARBALL_LIMIT_PRESET` from [`crate::settings`], all five `CasCrossSlotRelation::ALL` relations, `FILESYSTEM_CAS_INNER_SELECTION_POLICY`, `FILESYSTEM_CAS_OUTCOME_RECORD_VERSION` from [`boundary_wrappers::idempotency_primitives`], and `filesystem_cas_operation_table()`, delegating to `CasMemberDeclaration::from_cohesive`.
//!   Dependency: `CasTarballByteLimit::from_preset` and `CasMemberDeclaration::from_cohesive` from [`cas_port::declaration`], and `filesystem_cas_operation_table`.
//!   Outcome: returns the static `CasMemberDeclaration` for `CasIdentifier::Filesystem`.
//!
//! Branches (`filesystem_cas_member_declaration_for_settings`):
//! - `BRANCH-SETTINGS-DECLARATION-UNBOUNDED-QUOTA`: Condition: `params.settings.quota_form()` is `CasQuotaFormDescriptor::UnboundedRetention`.
//!   Decision: reads `member_identifier`, `quota_form().mode()` (`CasQuotaMode::UnboundedRetention`), `eviction_form`, and `max_tarball_byte_limit` from `params.settings`, narrows `accepted_quota_modes` to `{CasQuotaMode::UnboundedRetention}` and `accepted_eviction_forms` to `{params.settings.eviction_form()}`, preserves all root, pin, provenance, policy-guarantee (`PR-04`, `PR-05`, `PR-06`), single-use, slot-relation, inner-selection, outcome-version, and cohesive operation settings, and delegates to `CasMemberDeclaration::from_cohesive`.
//!   Dependency: `FilesystemCasSettings::{member_identifier, quota_form, eviction_form, max_tarball_byte_limit}` from [`crate::settings`], `CasQuotaFormDescriptor::mode` and `CasMemberDeclaration::from_cohesive` from [`cas_port::declaration`], and `filesystem_cas_operation_table`.
//!   Outcome: returns `CasMemberDeclaration` bound to unbounded retention, the configured eviction policy, and the configured tarball ceiling.
//! - `BRANCH-SETTINGS-DECLARATION-BOUNDED-QUOTA`: Condition: `params.settings.quota_form()` is `CasQuotaFormDescriptor::BoundedBytes { .. }`.
//!   Decision: reads `member_identifier`, `quota_form().mode()` (`CasQuotaMode::BoundedBytes`), `eviction_form`, and `max_tarball_byte_limit` from `params.settings`, narrows `accepted_quota_modes` to `{CasQuotaMode::BoundedBytes}` and `accepted_eviction_forms` to `{params.settings.eviction_form()}`, preserves all root, pin, provenance, policy-guarantee (`PR-04`, `PR-05`, `PR-06`), single-use, slot-relation, inner-selection, outcome-version, and cohesive operation settings, and delegates to `CasMemberDeclaration::from_cohesive`.
//!   Dependency: `FilesystemCasSettings::{member_identifier, quota_form, eviction_form, max_tarball_byte_limit}` from [`crate::settings`], `CasQuotaFormDescriptor::mode` and `CasMemberDeclaration::from_cohesive` from [`cas_port::declaration`], and `filesystem_cas_operation_table`.
//!   Outcome: returns `CasMemberDeclaration` bound to bounded-byte retention, the configured eviction policy, and the configured tarball ceiling.
//!
//! Branches (`filesystem_cas_admits_single_use_ticket_form`):
//! - `BRANCH-TICKET-FORM-REFUSE-SECRET`: Condition: `params.ticket_form` is `SingleUseFormDescriptor::Unscoped { .. }`, `AssetScoped { .. }`, or `EntitlementScoped { .. }` (`SingleUsePayloadKind::Secret`, carrying a `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]).
//!   Decision: populates `CasInputSlotForms` with `single_use_ticket_form: Some(params.ticket_form)` and delegates to `CasInputSlotForms::validate_single_use_slot`, refusing secret-backed single-use forms so secret material never enters plaintext CAS (`PR-04`).
//!   Dependency: `CasInputSlotForms::validate_single_use_slot` from [`cas_port::declaration`].
//!   Outcome: returns `Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas { actual_form: params.ticket_form })`.
//! - `BRANCH-TICKET-FORM-REFUSE-OUT-OF-BOUNDS`: Condition: `params.ticket_form` is `SingleUseFormDescriptor::PublicUnscoped { declared_byte_length, .. }` with `declared_byte_length < MIN_SINGLE_USE_BYTE_LENGTH` or `declared_byte_length > MAX_SINGLE_USE_BYTE_LENGTH`.
//!   Decision: populates `CasInputSlotForms` with `single_use_ticket_form: Some(params.ticket_form)` and delegates to `CasInputSlotForms::validate_single_use_slot`, refusing out-of-bounds public single-use ticket descriptors.
//!   Dependency: `CasInputSlotForms::validate_single_use_slot` from [`cas_port::declaration`].
//!   Outcome: returns `Err(CasDeclarationError::SingleUseByteLengthOutOfBounds { declared_byte_length, min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH, max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH })`.
//! - `BRANCH-TICKET-FORM-ADMIT-PUBLIC`: Condition: `params.ticket_form` is `SingleUseFormDescriptor::PublicUnscoped { declared_byte_length, .. }` with `declared_byte_length` within `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
//!   Decision: populates `CasInputSlotForms` with `single_use_ticket_form: Some(params.ticket_form)` and delegates to `CasInputSlotForms::validate_single_use_slot`, admitting bounded non-secret single-use ticket form (`PR-04`).
//!   Dependency: `CasInputSlotForms::validate_single_use_slot` from [`cas_port::declaration`].
//!   Outcome: returns `Ok(Some(params.ticket_form))`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;

use cas_port::declaration::{
    CasCohesiveMemberDeclarationParams, CasCohesiveOperationTable, CasCompensableRefusalProfile,
    CasCrashRepetitionBehavior, CasCrossSlotRelation, CasEvictionFormDescriptor, CasIdentifier,
    CasIndependentCiphertextGuarantee, CasInputSlotForms, CasLocalHitBoundaryGuarantee,
    CasMemberDeclaration, CasPinFormDescriptor, CasPrimaryExecutionScopeProfile,
    CasPrimaryFinalityProfile, CasProvenanceAcceptanceProfile, CasPublicOutputCustodyGuarantee,
    CasQuotaMode, CasRootFormDescriptor, CasSingleUseSlotCheckReturn, CasTarballByteLimit,
    CasTarballLimitPresetParams, CasValidCompensationOperationParams,
    CasValidEvictionOperationParams, CasValidFinalizerOperationParams,
    CasValidPrimaryIrreversibleParams, CasValidReadOnlyOperationParams, CasZeroSymlinkGuarantee,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::settings::DEFAULT_CAS_TARBALL_LIMIT_PRESET;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

/// Infallibly builds the cohesive eight-operation [`CasCohesiveOperationTable`] for [`CasIdentifier::Filesystem`] (`PR-04`, `PR-05`, `PR-06`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-05, PR-06, BRANCH-OPERATION-TABLE-COHESIVE
/// // Contract: filesystem_cas_operation_table configures primary mutations as CompensableAndResumable with PreEffectRefusalOnly and deduplication across crashes.
/// // Arrange: no inputs required.
/// // Act: call filesystem_cas_operation_table().
/// // Assert: commit_artifact uses StageAndInnerFamilyCall, DeduplicatedByContentRootAndKey, and CompensableAndResumable { PreEffectRefusalOnly }, and serve_hit allows post-admission refusal.
/// use adapter_cas_filesystem::declaration::filesystem_cas_operation_table;
/// use cas_port::declaration::{
///     CasCompensableRefusalProfile, CasCrashRepetitionBehavior, CasPrimaryExecutionScopeProfile,
///     CasPrimaryFinalityProfile,
/// };
///
/// // Arrange & Act
/// let table = filesystem_cas_operation_table();
///
/// // Assert
/// assert_eq!(
///     table.commit_artifact.execution_scope_profile,
///     CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall
/// );
/// assert_eq!(
///     table.commit_artifact.crash_repetition,
///     CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey
/// );
/// assert_eq!(
///     table.commit_artifact.finality_profile,
///     CasPrimaryFinalityProfile::CompensableAndResumable {
///         refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
///     }
/// );
/// assert!(table.serve_hit.can_raise_post_admission_refusal);
/// ```
#[must_use]
pub const fn filesystem_cas_operation_table() -> CasCohesiveOperationTable {
    let primary_op = CasValidPrimaryIrreversibleParams {
        execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
        crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
        finality_profile: CasPrimaryFinalityProfile::CompensableAndResumable {
            refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
        },
    };
    CasCohesiveOperationTable {
        commit_artifact: primary_op,
        finalize_commit: CasValidFinalizerOperationParams {
            crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
            can_raise_post_admission_refusal: true,
        },
        compensate_commit: CasValidCompensationOperationParams {
            crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
            can_raise_post_admission_refusal: true,
        },
        serve_hit: CasValidReadOnlyOperationParams {
            can_raise_post_admission_refusal: true,
        },
        pin_project: primary_op,
        unpin_project: primary_op,
        enforce_quota_eviction: CasValidEvictionOperationParams {
            execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
            crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
            can_raise_post_admission_refusal: true,
        },
        inspect_cache_policy: CasValidReadOnlyOperationParams {
            can_raise_post_admission_refusal: true,
        },
    }
}

fn build_member_declaration(
    identifier: CasIdentifier,
    primary_quota_mode: CasQuotaMode,
    additional_quota_modes: BTreeSet<CasQuotaMode>,
    primary_eviction_form: CasEvictionFormDescriptor,
    additional_eviction_forms: BTreeSet<CasEvictionFormDescriptor>,
    max_tarball_byte_length: CasTarballByteLimit,
) -> CasMemberDeclaration {
    CasMemberDeclaration::from_cohesive(CasCohesiveMemberDeclarationParams {
        identifier,
        primary_root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        additional_root_forms: BTreeSet::from([
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ]),
        primary_pin_form: CasPinFormDescriptor::Unpinned,
        additional_pin_forms: BTreeSet::from([
            CasPinFormDescriptor::LiveProjectPinned,
            CasPinFormDescriptor::LiveProjectUnpin,
        ]),
        primary_quota_mode,
        additional_quota_modes,
        primary_eviction_form,
        additional_eviction_forms,
        provenance_profile: CasProvenanceAcceptanceProfile::UpstreamAndAuthorizedDecryption {
            primary_deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            additional_deployment_id_forms: BTreeSet::new(),
        },
        symlink_guarantee: CasZeroSymlinkGuarantee::ZeroSymlinks,
        ciphertext_isolation_guarantee:
            CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
        hit_access_boundary_guarantee:
            CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
        admits_public_single_use_input: FILESYSTEM_CAS_ADMITS_PUBLIC_SINGLE_USE_INPUT,
        max_tarball_byte_length,
        required_slot_relations: BTreeSet::from(CasCrossSlotRelation::ALL),
        inner_selection_policy: FILESYSTEM_CAS_INNER_SELECTION_POLICY,
        outcome_record_version: FILESYSTEM_CAS_OUTCOME_RECORD_VERSION,
        output_slot_custody_guarantee: CasPublicOutputCustodyGuarantee::PublicMultiUse,
        operations: filesystem_cas_operation_table(),
    })
}

/// Infallibly constructs the static default [`CasMemberDeclaration`] for [`CasIdentifier::Filesystem`] (`PR-04`, `PR-05`, `PR-06`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-05, PR-06, BRANCH-STATIC-MEMBER-DECLARATION
/// // Contract: filesystem_cas_member_declaration publishes the static CasIdentifier::Filesystem declaration with zero-symlink, ciphertext-isolation, and local-hit guarantees.
/// // Arrange: no inputs required.
/// // Act: call filesystem_cas_member_declaration().
/// // Assert: identifier is Filesystem, all three PR-04/PR-05/PR-06 policy guarantees hold, and both MerkleCodecKind variants are accepted.
/// use adapter_cas_filesystem::declaration::{
///     FILESYSTEM_CAS_IDENTIFIER, filesystem_cas_member_declaration,
/// };
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasHitAccessBoundaryForm, CasRootFormDescriptor,
///     CasSymlinkPolicyForm,
/// };
///
/// // Arrange & Act
/// let decl = filesystem_cas_member_declaration();
///
/// // Assert
/// assert_eq!(decl.identifier(), FILESYSTEM_CAS_IDENTIFIER);
/// assert_eq!(decl.accepted_root_forms().len(), CasRootFormDescriptor::ALL.len());
/// assert_eq!(decl.accepted_symlink_policy(), CasSymlinkPolicyForm::ZeroSymlinks);
/// assert_eq!(
///     decl.ciphertext_isolation(),
///     CasCiphertextIsolationForm::IndependentFromSeedHostObligations
/// );
/// assert_eq!(
///     decl.hit_access_boundary(),
///     CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
/// );
/// ```
#[must_use]
pub fn filesystem_cas_member_declaration() -> CasMemberDeclaration {
    build_member_declaration(
        FILESYSTEM_CAS_IDENTIFIER,
        CasQuotaMode::UnboundedRetention,
        BTreeSet::from([CasQuotaMode::BoundedBytes]),
        CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
        BTreeSet::from([
            CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
            CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly,
        ]),
        CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
            preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET,
        }),
    )
}

/// Infallibly constructs the settings-bound [`CasMemberDeclaration`] narrowing quota mode, eviction policy, and tarball ceiling to `params.settings` (`PR-04`, `PR-05`, `PR-06`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-05, PR-06, BRANCH-SETTINGS-DECLARATION-UNBOUNDED-QUOTA, BRANCH-SETTINGS-DECLARATION-BOUNDED-QUOTA
/// // Contract: filesystem_cas_member_declaration_for_settings narrows accepted_quota_modes, accepted_eviction_forms, and max_tarball_byte_length to the admitted FilesystemCasSettings.
/// // Arrange: one unbounded default FilesystemCasSettings and one bounded FilesystemCasSettings.
/// // Act: derive a settings-bound CasMemberDeclaration for each configuration.
/// // Assert: each declaration restricts accepted_quota_modes to the single configured mode and matches the configured eviction policy and tarball ceiling.
/// use std::collections::BTreeSet;
/// use std::num::NonZeroU64;
/// use adapter_cas_filesystem::declaration::{
///     FilesystemCasDeclarationForSettingsParams,
///     filesystem_cas_member_declaration_for_settings,
/// };
/// use adapter_cas_filesystem::settings::{
///     FilesystemCasCallDeadline, FilesystemCasConcurrencyLimit,
///     FilesystemCasDefaultsForRootParams, FilesystemCasPinCardinalityLimit,
///     FilesystemCasRootPath, FilesystemCasRootPathParams, FilesystemCasSettings,
///     FilesystemCasSettingsError, FilesystemCasSettingsParams, FilesystemCasStagingSubdir,
/// };
/// use cas_port::declaration::{
///     CasEvictionFormDescriptor, CasNonZeroQuotaBytesParams, CasQuotaBytes,
///     CasQuotaFormDescriptor, CasQuotaMode, CasTarballByteLimit, CasTarballLimitPreset,
///     CasTarballLimitPresetParams,
/// };
///
/// // Arrange
/// let root = FilesystemCasRootPath::try_new(FilesystemCasRootPathParams {
///     raw: "/var/lib/chaintorrent/cas".to_owned(),
/// })?;
/// let unbounded = FilesystemCasSettings::with_defaults_for_root(
///     FilesystemCasDefaultsForRootParams {
///         cas_root_path: root.clone(),
///     },
/// );
/// let limit = CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
///     preset: CasTarballLimitPreset::LargeSdk256MiB,
/// });
/// let bounded = FilesystemCasSettings::try_new(FilesystemCasSettingsParams {
///     cas_root_path: root,
///     staging_subdir: FilesystemCasStagingSubdir::default_staging(),
///     quota_form: CasQuotaFormDescriptor::BoundedBytes {
///         max_retained_bytes: CasQuotaBytes::from_non_zero(CasNonZeroQuotaBytesParams {
///             max_retained_bytes: NonZeroU64::MIN.saturating_add(limit.get()),
///         }),
///     },
///     eviction_form: CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
///     max_tarball_byte_limit: limit,
///     call_deadline: FilesystemCasCallDeadline::default_deadline(),
///     concurrency_limit: FilesystemCasConcurrencyLimit::default_limit(),
///     pin_cardinality_limit: FilesystemCasPinCardinalityLimit::default_limit(),
/// })?;
///
/// // Act
/// let unbounded_decl = filesystem_cas_member_declaration_for_settings(
///     FilesystemCasDeclarationForSettingsParams { settings: &unbounded },
/// );
/// let bounded_decl = filesystem_cas_member_declaration_for_settings(
///     FilesystemCasDeclarationForSettingsParams { settings: &bounded },
/// );
///
/// // Assert
/// assert_eq!(
///     unbounded_decl.accepted_quota_modes(),
///     &BTreeSet::from([CasQuotaMode::UnboundedRetention])
/// );
/// assert_eq!(
///     bounded_decl.accepted_quota_modes(),
///     &BTreeSet::from([CasQuotaMode::BoundedBytes])
/// );
/// assert_eq!(
///     bounded_decl.accepted_eviction_forms(),
///     &BTreeSet::from([CasEvictionFormDescriptor::RefuseOnQuotaExceeded])
/// );
/// assert_eq!(bounded_decl.max_tarball_byte_length(), limit);
/// # Ok::<(), FilesystemCasSettingsError>(())
/// ```
#[must_use]
pub fn filesystem_cas_member_declaration_for_settings(
    params: FilesystemCasDeclarationForSettingsParams<'_>,
) -> CasMemberDeclaration {
    build_member_declaration(
        params.settings.member_identifier(),
        params.settings.quota_form().mode(),
        BTreeSet::new(),
        params.settings.eviction_form(),
        BTreeSet::new(),
        params.settings.max_tarball_byte_limit(),
    )
}

/// Validates a candidate [`boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor`] ahead of plaintext CAS execution, refusing all secret forms and out-of-bounds public forms (`PR-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, BRANCH-TICKET-FORM-REFUSE-SECRET, BRANCH-TICKET-FORM-REFUSE-OUT-OF-BOUNDS, BRANCH-TICKET-FORM-ADMIT-PUBLIC
/// // Contract: filesystem_cas_admits_single_use_ticket_form admits bounded PublicUnscoped forms while refusing secret-backed and out-of-bounds forms.
/// // Arrange: one valid PublicUnscoped form, one secret-backed Unscoped form, and one zero-byte PublicUnscoped form.
/// // Act: validate each descriptor via filesystem_cas_admits_single_use_ticket_form.
/// // Assert: the valid form returns Ok(Some(valid)), the secret form returns SecretSingleUseFormForbiddenInCas, and the zero-byte form returns SingleUseByteLengthOutOfBounds.
/// use adapter_cas_filesystem::declaration::{
///     FilesystemCasSingleUseTicketCheckParams,
///     filesystem_cas_admits_single_use_ticket_form,
/// };
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::{
///     MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
///     SingleUseFormDescriptor,
/// };
/// use cas_port::declaration::CasDeclarationError;
///
/// // Arrange
/// let valid = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::DeploymentId,
///     declared_byte_length: 32,
/// };
/// let secret = SingleUseFormDescriptor::Unscoped {
///     secret_form: SecretFormDescriptor::ProtocolWitness {
///         declared_byte_length: 32,
///     },
/// };
/// let empty = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 0,
/// };
///
/// // Act
/// let ok = filesystem_cas_admits_single_use_ticket_form(
///     FilesystemCasSingleUseTicketCheckParams { ticket_form: valid },
/// );
/// let secret_err = filesystem_cas_admits_single_use_ticket_form(
///     FilesystemCasSingleUseTicketCheckParams { ticket_form: secret },
/// );
/// let bounds_err = filesystem_cas_admits_single_use_ticket_form(
///     FilesystemCasSingleUseTicketCheckParams { ticket_form: empty },
/// );
///
/// // Assert
/// assert_eq!(ok, Ok(Some(valid)));
/// assert_eq!(
///     secret_err,
///     Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas {
///         actual_form: secret,
///     })
/// );
/// assert_eq!(
///     bounds_err,
///     Err(CasDeclarationError::SingleUseByteLengthOutOfBounds {
///         declared_byte_length: 0,
///         min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
///         max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
///     })
/// );
/// ```
pub fn filesystem_cas_admits_single_use_ticket_form(
    params: FilesystemCasSingleUseTicketCheckParams,
) -> CasSingleUseSlotCheckReturn {
    let slot_forms = CasInputSlotForms {
        target_root_form: None,
        tarball_outboard_form: None,
        tarball_verified_slice_form: None,
        commit_provenance_form: None,
        project_pin_form: None,
        single_use_ticket_form: Some(params.ticket_form),
    };
    slot_forms.validate_single_use_slot()
}
