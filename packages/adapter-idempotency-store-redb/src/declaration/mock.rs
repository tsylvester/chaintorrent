//! Reusable `test-support` owned-object builders and production-typed function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclaration, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestPlaintextTargetKind, MAX_AT_REST_PLAINTEXT_BYTES,
};
use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockIdentifier, ClockRequestForm,
};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemFinalityMode, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, FilesystemPathFormDescriptor, PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStorePlanParams, build_idempotency_store_declaration,
};

use crate::settings::{MAX_CALL_DEADLINE_MILLIS, RedbIdempotencyStoreSettings};

use super::interface::{
    DeclareRedbIdempotencyStoreDeps, DeclareRedbIdempotencyStoreParams,
    DeclareRedbIdempotencyStorePayload, DeclareRedbIdempotencyStoreReturn,
    REDB_INNER_FILESYSTEM_MAX_IO_BYTES, REDB_STORE_MAX_RELATIVE_PATH_DEPTH,
    RedbCanonicalInnerAtRestCipherParams, RedbCanonicalInnerClockParams,
    RedbCrashRepetitionBehavior, RedbDeclarationScopeKind, RedbFinalityMode,
    RedbIdempotencyStoreDeclaration, RedbIdempotencyStoreDeclarationConstructorParams,
    RedbInnerAtRestCipherSelection, RedbInnerAtRestCipherSelectionConstructorParams,
    RedbInnerClockSelection, RedbInnerClockSelectionConstructorParams, RedbInnerFamilySelections,
    RedbInnerFamilySelectionsParams, RedbInnerFilesystemSelection,
    RedbInnerFilesystemSelectionConstructorParams, RedbScopedInnerFilesystemParams,
    RedbScopedInnerSelectionsParams, RedbStaticInnerFilesystemParams,
    RedbStaticInnerSelectionsParams, VerifyRedbInnerDeclarationsParams,
};

/// Optional field overrides for [`build_declare_redb_idempotency_store_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareRedbIdempotencyStoreDepsOverrides {}

/// Builds a valid fieldless [`DeclareRedbIdempotencyStoreDeps`] instance.
#[must_use]
pub const fn build_declare_redb_idempotency_store_deps(
    overrides: DeclareRedbIdempotencyStoreDepsOverrides,
) -> DeclareRedbIdempotencyStoreDeps {
    let DeclareRedbIdempotencyStoreDepsOverrides {} = overrides;
    DeclareRedbIdempotencyStoreDeps {}
}

/// Optional field overrides for [`build_declare_redb_idempotency_store_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareRedbIdempotencyStoreParamsOverrides {}

/// Builds a valid fieldless [`DeclareRedbIdempotencyStoreParams`] instance.
#[must_use]
pub const fn build_declare_redb_idempotency_store_params(
    overrides: DeclareRedbIdempotencyStoreParamsOverrides,
) -> DeclareRedbIdempotencyStoreParams {
    let DeclareRedbIdempotencyStoreParamsOverrides {} = overrides;
    DeclareRedbIdempotencyStoreParams {}
}

/// Optional field overrides for [`build_redb_canonical_inner_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedbCanonicalInnerClockParamsOverrides {}

/// Builds a valid fieldless [`RedbCanonicalInnerClockParams`] instance.
#[must_use]
pub const fn build_redb_canonical_inner_clock_params(
    overrides: RedbCanonicalInnerClockParamsOverrides,
) -> RedbCanonicalInnerClockParams {
    let RedbCanonicalInnerClockParamsOverrides {} = overrides;
    RedbCanonicalInnerClockParams {}
}

/// Optional field overrides for [`build_redb_inner_clock_selection_constructor_params`] and [`build_redb_inner_clock_selection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbInnerClockSelectionConstructorParamsOverrides {
    /// Optional replacement inner [`ClockIdentifier`].
    pub identifier: Option<ClockIdentifier>,
    /// Optional replacement required [`ClockAuthorityScope`].
    pub required_authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement required [`ClockRequestForm`] set.
    pub required_request_forms: Option<BTreeSet<ClockRequestForm>>,
}

/// Alias for [`RedbInnerClockSelectionConstructorParamsOverrides`].
pub type RedbInnerClockSelectionOverrides = RedbInnerClockSelectionConstructorParamsOverrides;

/// Builds valid [`RedbInnerClockSelectionConstructorParams`] defaulting to canonical read-only `OsClock` selection.
#[must_use]
pub fn build_redb_inner_clock_selection_constructor_params(
    overrides: RedbInnerClockSelectionConstructorParamsOverrides,
) -> RedbInnerClockSelectionConstructorParams {
    RedbInnerClockSelectionConstructorParams {
        identifier: overrides.identifier.unwrap_or(ClockIdentifier::OsClock),
        required_authority_scope: overrides
            .required_authority_scope
            .unwrap_or(ClockAuthorityScope::WallAndMonotonicReadOnly),
        required_request_forms: overrides.required_request_forms.unwrap_or_else(|| {
            BTreeSet::from([
                ClockRequestForm::WallClockSample,
                ClockRequestForm::MonotonicSample,
            ])
        }),
    }
}

/// Builds a validated [`RedbInnerClockSelection`] via [`RedbInnerClockSelection::try_new`].
#[must_use]
pub fn build_redb_inner_clock_selection(
    overrides: RedbInnerClockSelectionOverrides,
) -> RedbInnerClockSelection {
    RedbInnerClockSelection::try_new(build_redb_inner_clock_selection_constructor_params(
        overrides,
    ))
    .expect("built RedbInnerClockSelectionConstructorParams satisfy all clock selection invariants")
}

/// Optional field overrides for [`build_redb_static_inner_filesystem_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedbStaticInnerFilesystemParamsOverrides {}

/// Builds a valid fieldless [`RedbStaticInnerFilesystemParams`] instance.
#[must_use]
pub const fn build_redb_static_inner_filesystem_params(
    overrides: RedbStaticInnerFilesystemParamsOverrides,
) -> RedbStaticInnerFilesystemParams {
    let RedbStaticInnerFilesystemParamsOverrides {} = overrides;
    RedbStaticInnerFilesystemParams {}
}

/// Optional field overrides for [`build_redb_scoped_inner_filesystem_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedbScopedInnerFilesystemParamsOverrides {}

/// Builds a valid [`RedbScopedInnerFilesystemParams`] carrying handed `settings`.
#[must_use]
pub const fn build_redb_scoped_inner_filesystem_params<'a>(
    settings: &'a RedbIdempotencyStoreSettings,
    overrides: RedbScopedInnerFilesystemParamsOverrides,
) -> RedbScopedInnerFilesystemParams<'a> {
    let RedbScopedInnerFilesystemParamsOverrides {} = overrides;
    RedbScopedInnerFilesystemParams { settings }
}

/// Optional field overrides for [`build_redb_inner_filesystem_selection_constructor_params`] and [`build_redb_inner_filesystem_selection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbInnerFilesystemSelectionConstructorParamsOverrides {
    /// Optional replacement inner [`FilesystemIdentifier`].
    pub identifier: Option<FilesystemIdentifier>,
    /// Optional replacement required [`FilesystemHolderScope`].
    pub required_holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement required [`FilesystemOperationKind`] set.
    pub required_operations: Option<BTreeSet<FilesystemOperationKind>>,
    /// Optional replacement required [`FilesystemPathFormDescriptor`] set.
    pub required_path_forms: Option<BTreeSet<FilesystemPathFormDescriptor>>,
    /// Optional replacement required [`PrincipalPermissionFormDescriptor`] set.
    pub required_permission_forms: Option<BTreeSet<PrincipalPermissionFormDescriptor>>,
    /// Optional replacement required [`FilesystemFinalityMode`] set.
    pub required_finality_modes: Option<BTreeSet<FilesystemFinalityMode>>,
    /// Optional replacement required inner I/O byte ceiling.
    pub max_required_io_bytes: Option<u64>,
    /// Optional replacement operational call deadline ceiling in milliseconds.
    pub call_deadline_ceiling_millis: Option<u64>,
}

/// Alias for [`RedbInnerFilesystemSelectionConstructorParamsOverrides`].
pub type RedbInnerFilesystemSelectionOverrides =
    RedbInnerFilesystemSelectionConstructorParamsOverrides;

/// Builds valid [`RedbInnerFilesystemSelectionConstructorParams`] defaulting to static-ceiling `JobAndIdempotencyStore` confinement.
#[must_use]
pub fn build_redb_inner_filesystem_selection_constructor_params(
    overrides: RedbInnerFilesystemSelectionConstructorParamsOverrides,
) -> RedbInnerFilesystemSelectionConstructorParams {
    RedbInnerFilesystemSelectionConstructorParams {
        identifier: overrides.identifier.unwrap_or(FilesystemIdentifier::Os),
        required_holder_scope: overrides
            .required_holder_scope
            .unwrap_or(FilesystemHolderScope::JobAndIdempotencyStore),
        required_operations: overrides.required_operations.unwrap_or_else(|| {
            BTreeSet::from([
                FilesystemOperationKind::EnsureScopedDirectory,
                FilesystemOperationKind::ReadCommittedEntry,
                FilesystemOperationKind::AtomicTempThenRenameWrite,
                FilesystemOperationKind::RemoveScopedEntry,
            ])
        }),
        required_path_forms: overrides.required_path_forms.unwrap_or_else(|| {
            BTreeSet::from([
                FilesystemPathFormDescriptor::RootDirectory {
                    holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                    includes_same_volume_staging_dir: true,
                },
                FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                    max_relative_depth: REDB_STORE_MAX_RELATIVE_PATH_DEPTH,
                },
                FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                    holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                    scope_kind: IdempotencyScopeKind::StageExecution,
                },
                FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                    holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                    scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                },
                FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                    holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                    scope_kind: IdempotencyScopeKind::SagaCompensation,
                },
                FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                    holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                    scope_kind: IdempotencyScopeKind::SagaFinalizer,
                },
            ])
        }),
        required_permission_forms: overrides.required_permission_forms.unwrap_or_else(|| {
            BTreeSet::from([
                PrincipalPermissionFormDescriptor::DirectoryExclusive,
                PrincipalPermissionFormDescriptor::FileReadWrite,
            ])
        }),
        required_finality_modes: overrides
            .required_finality_modes
            .unwrap_or_else(|| BTreeSet::from([FilesystemFinalityMode::Resumable])),
        max_required_io_bytes: overrides
            .max_required_io_bytes
            .unwrap_or(REDB_INNER_FILESYSTEM_MAX_IO_BYTES),
        call_deadline_ceiling_millis: overrides
            .call_deadline_ceiling_millis
            .unwrap_or(MAX_CALL_DEADLINE_MILLIS),
    }
}

/// Builds a validated [`RedbInnerFilesystemSelection`] via [`RedbInnerFilesystemSelection::try_new`].
#[must_use]
pub fn build_redb_inner_filesystem_selection(
    overrides: RedbInnerFilesystemSelectionOverrides,
) -> RedbInnerFilesystemSelection {
    RedbInnerFilesystemSelection::try_new(
        build_redb_inner_filesystem_selection_constructor_params(overrides),
    )
    .expect("built RedbInnerFilesystemSelectionConstructorParams satisfy all filesystem selection invariants")
}

/// Optional field overrides for [`build_redb_canonical_inner_at_rest_cipher_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedbCanonicalInnerAtRestCipherParamsOverrides {}

/// Builds a valid fieldless [`RedbCanonicalInnerAtRestCipherParams`] instance.
#[must_use]
pub const fn build_redb_canonical_inner_at_rest_cipher_params(
    overrides: RedbCanonicalInnerAtRestCipherParamsOverrides,
) -> RedbCanonicalInnerAtRestCipherParams {
    let RedbCanonicalInnerAtRestCipherParamsOverrides {} = overrides;
    RedbCanonicalInnerAtRestCipherParams {}
}

/// Optional field overrides for [`build_redb_inner_at_rest_cipher_selection_constructor_params`] and [`build_redb_inner_at_rest_cipher_selection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbInnerAtRestCipherSelectionConstructorParamsOverrides {
    /// Optional replacement inner [`AtRestCipherIdentifier`].
    pub identifier: Option<AtRestCipherIdentifier>,
    /// Optional replacement required [`AtRestCipherSuiteIdentifier`].
    pub required_suite: Option<AtRestCipherSuiteIdentifier>,
    /// Optional replacement required [`AtRestCipherOperation`] set.
    pub required_operations: Option<BTreeSet<AtRestCipherOperation>>,
    /// Optional replacement required [`AtRestCustodyPurpose`] set.
    pub required_purposes: Option<BTreeSet<AtRestCustodyPurpose>>,
    /// Optional replacement required [`AtRestContextFormDescriptor`] set.
    pub required_context_forms: Option<BTreeSet<AtRestContextFormDescriptor>>,
    /// Optional replacement required [`AtRestPlaintextTargetKind`] set.
    pub required_plaintext_target_kinds: Option<BTreeSet<AtRestPlaintextTargetKind>>,
    /// Optional replacement required plaintext byte ceiling.
    pub max_required_plaintext_bytes: Option<usize>,
}

/// Alias for [`RedbInnerAtRestCipherSelectionConstructorParamsOverrides`].
pub type RedbInnerAtRestCipherSelectionOverrides =
    RedbInnerAtRestCipherSelectionConstructorParamsOverrides;

/// Builds valid [`RedbInnerAtRestCipherSelectionConstructorParams`] defaulting to canonical `Aes256Gcm` lease/outcome custody confinement.
#[must_use]
pub fn build_redb_inner_at_rest_cipher_selection_constructor_params(
    overrides: RedbInnerAtRestCipherSelectionConstructorParamsOverrides,
) -> RedbInnerAtRestCipherSelectionConstructorParams {
    RedbInnerAtRestCipherSelectionConstructorParams {
        identifier: overrides
            .identifier
            .unwrap_or(AtRestCipherIdentifier::Aes256Gcm),
        required_suite: overrides
            .required_suite
            .unwrap_or(AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag),
        required_operations: overrides
            .required_operations
            .unwrap_or_else(|| BTreeSet::from(AtRestCipherOperation::ALL)),
        required_purposes: overrides.required_purposes.unwrap_or_else(|| {
            BTreeSet::from([
                AtRestCustodyPurpose::InFlightLease,
                AtRestCustodyPurpose::SettledOutcomeSlot,
            ])
        }),
        required_context_forms: overrides.required_context_forms.unwrap_or_else(|| {
            BTreeSet::from([
                AtRestContextFormDescriptor::InFlightLeaseEvm,
                AtRestContextFormDescriptor::InFlightLeasePq,
                AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
                AtRestContextFormDescriptor::SettledOutcomeMultiUsePq,
                AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm,
                AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
            ])
        }),
        required_plaintext_target_kinds: overrides.required_plaintext_target_kinds.unwrap_or_else(
            || {
                BTreeSet::from([
                    AtRestPlaintextTargetKind::SecretBuffer,
                    AtRestPlaintextTargetKind::SingleUseBuffer,
                    AtRestPlaintextTargetKind::EnvelopeSecretKey,
                    AtRestPlaintextTargetKind::IssuanceSecret,
                ])
            },
        ),
        max_required_plaintext_bytes: overrides
            .max_required_plaintext_bytes
            .unwrap_or(MAX_AT_REST_PLAINTEXT_BYTES),
    }
}

/// Builds a validated [`RedbInnerAtRestCipherSelection`] via [`RedbInnerAtRestCipherSelection::try_new`].
#[must_use]
pub fn build_redb_inner_at_rest_cipher_selection(
    overrides: RedbInnerAtRestCipherSelectionOverrides,
) -> RedbInnerAtRestCipherSelection {
    RedbInnerAtRestCipherSelection::try_new(
        build_redb_inner_at_rest_cipher_selection_constructor_params(overrides),
    )
    .expect("built RedbInnerAtRestCipherSelectionConstructorParams satisfy all cipher selection invariants")
}

/// Optional field overrides for [`build_redb_static_inner_selections_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedbStaticInnerSelectionsParamsOverrides {}

/// Builds a valid fieldless [`RedbStaticInnerSelectionsParams`] instance.
#[must_use]
pub const fn build_redb_static_inner_selections_params(
    overrides: RedbStaticInnerSelectionsParamsOverrides,
) -> RedbStaticInnerSelectionsParams {
    let RedbStaticInnerSelectionsParamsOverrides {} = overrides;
    RedbStaticInnerSelectionsParams {}
}

/// Optional field overrides for [`build_redb_scoped_inner_selections_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedbScopedInnerSelectionsParamsOverrides {}

/// Builds a valid [`RedbScopedInnerSelectionsParams`] carrying handed `settings`.
#[must_use]
pub const fn build_redb_scoped_inner_selections_params<'a>(
    settings: &'a RedbIdempotencyStoreSettings,
    overrides: RedbScopedInnerSelectionsParamsOverrides,
) -> RedbScopedInnerSelectionsParams<'a> {
    let RedbScopedInnerSelectionsParamsOverrides {} = overrides;
    RedbScopedInnerSelectionsParams { settings }
}

/// Optional field overrides for [`build_redb_inner_family_selections_params`] and [`build_redb_inner_family_selections`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbInnerFamilySelectionsParamsOverrides {
    /// Optional replacement inner `clock-port` selection.
    pub clock: Option<RedbInnerClockSelection>,
    /// Optional replacement inner `filesystem-port` selection.
    pub filesystem: Option<RedbInnerFilesystemSelection>,
    /// Optional replacement inner `at-rest-cipher-port` selection.
    pub at_rest_cipher: Option<RedbInnerAtRestCipherSelection>,
}

/// Alias for [`RedbInnerFamilySelectionsParamsOverrides`].
pub type RedbInnerFamilySelectionsOverrides = RedbInnerFamilySelectionsParamsOverrides;

/// Builds valid [`RedbInnerFamilySelectionsParams`] defaulting to static-ceiling inner selections.
#[must_use]
pub fn build_redb_inner_family_selections_params(
    overrides: RedbInnerFamilySelectionsParamsOverrides,
) -> RedbInnerFamilySelectionsParams {
    RedbInnerFamilySelectionsParams {
        clock: overrides
            .clock
            .unwrap_or_else(|| build_redb_inner_clock_selection(Default::default())),
        filesystem: overrides
            .filesystem
            .unwrap_or_else(|| build_redb_inner_filesystem_selection(Default::default())),
        at_rest_cipher: overrides
            .at_rest_cipher
            .unwrap_or_else(|| build_redb_inner_at_rest_cipher_selection(Default::default())),
    }
}

/// Builds a validated [`RedbInnerFamilySelections`] aggregate via [`RedbInnerFamilySelections::from_selections`].
#[must_use]
pub fn build_redb_inner_family_selections(
    overrides: RedbInnerFamilySelectionsOverrides,
) -> RedbInnerFamilySelections {
    RedbInnerFamilySelections::from_selections(build_redb_inner_family_selections_params(overrides))
}

/// Optional field overrides for [`build_verify_redb_inner_declarations_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyRedbInnerDeclarationsParamsOverrides {}

/// Builds a valid [`VerifyRedbInnerDeclarationsParams`] carrying handed upstream member declarations.
#[must_use]
pub const fn build_verify_redb_inner_declarations_params<'a>(
    clock: &'a ClockDeclaration,
    filesystem: &'a FilesystemDeclaration,
    at_rest_cipher: &'a AtRestCipherDeclaration,
    overrides: VerifyRedbInnerDeclarationsParamsOverrides,
) -> VerifyRedbInnerDeclarationsParams<'a> {
    let VerifyRedbInnerDeclarationsParamsOverrides {} = overrides;
    VerifyRedbInnerDeclarationsParams {
        clock,
        filesystem,
        at_rest_cipher,
    }
}

/// Optional field overrides for [`build_redb_idempotency_store_declaration_constructor_params`] and [`build_redb_idempotency_store_declaration`].
///
/// For `holder_plan_params`, outer `None` keeps the default (`None` for `StaticFullCapability`), while `Some(value)` explicitly replaces it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbIdempotencyStoreDeclarationConstructorParamsOverrides {
    /// Optional replacement [`RedbDeclarationScopeKind`].
    pub scope_kind: Option<RedbDeclarationScopeKind>,
    /// Optional replacement upstream [`IdempotencyStoreDeclaration`].
    pub member_declaration: Option<IdempotencyStoreDeclaration>,
    /// Optional replacement `Option<IdempotencyStorePlanParams>`.
    pub holder_plan_params: Option<Option<IdempotencyStorePlanParams>>,
    /// Optional replacement operational call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement [`RedbInnerFamilySelections`].
    pub inner_selections: Option<RedbInnerFamilySelections>,
    /// Optional replacement irreversible side-effect flag.
    pub performs_irreversible_side_effect: Option<bool>,
    /// Optional replacement [`RedbFinalityMode`].
    pub finality_mode: Option<RedbFinalityMode>,
    /// Optional replacement [`RedbCrashRepetitionBehavior`].
    pub crash_repetition_behavior: Option<RedbCrashRepetitionBehavior>,
    /// Optional replacement post-effect refusal flag.
    pub can_refuse_after_irreversible_effect: Option<bool>,
}

/// Alias for [`RedbIdempotencyStoreDeclarationConstructorParamsOverrides`].
pub type RedbIdempotencyStoreDeclarationOverrides =
    RedbIdempotencyStoreDeclarationConstructorParamsOverrides;

/// Builds valid [`RedbIdempotencyStoreDeclarationConstructorParams`] defaulting to unnarrowed static full capability.
#[must_use]
pub fn build_redb_idempotency_store_declaration_constructor_params(
    overrides: RedbIdempotencyStoreDeclarationConstructorParamsOverrides,
) -> RedbIdempotencyStoreDeclarationConstructorParams {
    RedbIdempotencyStoreDeclarationConstructorParams {
        scope_kind: overrides
            .scope_kind
            .unwrap_or(RedbDeclarationScopeKind::StaticFullCapability),
        member_declaration: overrides
            .member_declaration
            .unwrap_or_else(|| build_idempotency_store_declaration(Default::default())),
        holder_plan_params: overrides.holder_plan_params.unwrap_or(None),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(MAX_CALL_DEADLINE_MILLIS),
        inner_selections: overrides
            .inner_selections
            .unwrap_or_else(|| build_redb_inner_family_selections(Default::default())),
        performs_irreversible_side_effect: overrides
            .performs_irreversible_side_effect
            .unwrap_or(true),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(RedbFinalityMode::Resumable),
        crash_repetition_behavior: overrides
            .crash_repetition_behavior
            .unwrap_or(RedbCrashRepetitionBehavior::FencingTokenLeaseAndKeyReplay),
        can_refuse_after_irreversible_effect: overrides
            .can_refuse_after_irreversible_effect
            .unwrap_or(false),
    }
}

/// Builds a validated [`RedbIdempotencyStoreDeclaration`] via [`RedbIdempotencyStoreDeclaration::try_new`].
#[must_use]
pub fn build_redb_idempotency_store_declaration(
    overrides: RedbIdempotencyStoreDeclarationOverrides,
) -> RedbIdempotencyStoreDeclaration {
    RedbIdempotencyStoreDeclaration::try_new(
        build_redb_idempotency_store_declaration_constructor_params(overrides),
    )
    .expect(
        "built RedbIdempotencyStoreDeclarationConstructorParams satisfy all declaration invariants",
    )
}

/// Production-typed function mock implementing [`super::DeclareRedbIdempotencyStoreFn`] and returning built default [`RedbIdempotencyStoreDeclaration`].
pub fn mock_declare_redb_idempotency_store(
    _deps: &DeclareRedbIdempotencyStoreDeps,
    _params: DeclareRedbIdempotencyStoreParams,
    _payload: DeclareRedbIdempotencyStorePayload,
) -> DeclareRedbIdempotencyStoreReturn {
    Ok(build_redb_idempotency_store_declaration(Default::default()))
}
