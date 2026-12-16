//! Reusable `test-support` builders (`*Overrides` and `build_*`) for [`super`] owned value, parameter, descriptor, stage-plan, and declaration types.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRoot, MerkleRootForm,
    build_merkle_root,
};

use super::interface::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    ContentShardingLayout, FilesystemCrashRepetitionPolicy, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemPathFormDescriptor, MerkleShardRelativePath, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor, StagingTempKeyParams,
};

pub(super) const DEFAULT_HOLDER_SCOPE: FilesystemHolderScope =
    FilesystemHolderScope::ConfigurationStore;
pub(super) const DEFAULT_RELATIVE_PATH_DEPTH: u8 = 4;
pub(super) const DEFAULT_ATOMIC_WRITE_MAX_BYTES: u64 = 65_536;
pub(super) const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000;

pub(super) const fn default_merkle_root_form_for_scope(
    holder_scope: FilesystemHolderScope,
) -> Option<MerkleRootForm> {
    match holder_scope {
        FilesystemHolderScope::PlaintextCasStore => Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        FilesystemHolderScope::CiphertextStore => Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        FilesystemHolderScope::ConfigurationStore
        | FilesystemHolderScope::JobAndIdempotencyStore
        | FilesystemHolderScope::IpcEndpointDirectory
        | FilesystemHolderScope::LogsAndMetricsStore
        | FilesystemHolderScope::TemporaryDirectory
        | FilesystemHolderScope::CustodyKeyringStore
        | FilesystemHolderScope::ServiceLifecycleStore
        | FilesystemHolderScope::PackageManagerConfigScope => None,
    }
}

pub(super) const fn default_path_form_for_scope(
    holder_scope: FilesystemHolderScope,
) -> FilesystemPathFormDescriptor {
    match holder_scope {
        FilesystemHolderScope::PlaintextCasStore => {
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            }
        }
        FilesystemHolderScope::CiphertextStore => {
            FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope,
                object_role: MerkleObjectRole::Ciphertext,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::SinglePrefixTier,
            }
        }
        FilesystemHolderScope::ConfigurationStore
        | FilesystemHolderScope::JobAndIdempotencyStore
        | FilesystemHolderScope::IpcEndpointDirectory
        | FilesystemHolderScope::LogsAndMetricsStore
        | FilesystemHolderScope::TemporaryDirectory
        | FilesystemHolderScope::CustodyKeyringStore
        | FilesystemHolderScope::ServiceLifecycleStore
        | FilesystemHolderScope::PackageManagerConfigScope => {
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope,
                max_relative_depth: DEFAULT_RELATIVE_PATH_DEPTH,
            }
        }
    }
}

pub(super) const fn aligned_output_custody(
    payload_persistence: PayloadPersistenceClass,
    optional_single_use_input: Option<SingleUseFormDescriptor>,
) -> OutputSlotCustodyMode {
    let is_single_use = optional_single_use_input.is_some();
    let is_encrypted = matches!(
        payload_persistence,
        PayloadPersistenceClass::CustodyProtectedSecret { .. }
    ) || matches!(
        optional_single_use_input,
        Some(form) if matches!(form.payload_kind(), SingleUsePayloadKind::Secret)
    );
    match (is_single_use, is_encrypted) {
        (false, false) => OutputSlotCustodyMode::PublicMultiUse,
        (false, true) => OutputSlotCustodyMode::EncryptedMultiUse,
        (true, false) => OutputSlotCustodyMode::PublicSingleUseClaimOnce,
        (true, true) => OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
    }
}

/// Optional field overrides for [`build_merkle_shard_relative_path`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MerkleShardRelativePathOverrides {
    /// Optional replacement [`ContentShardingLayout`].
    pub layout: Option<ContentShardingLayout>,
    /// Optional replacement validated [`MerkleRoot`].
    pub root: Option<MerkleRoot>,
}

/// Builds a valid [`MerkleShardRelativePath`] via [`ContentShardingLayout::derive_merkle_shard_path`].
#[must_use]
pub fn build_merkle_shard_relative_path(
    overrides: MerkleShardRelativePathOverrides,
) -> MerkleShardRelativePath {
    let layout = overrides
        .layout
        .unwrap_or(ContentShardingLayout::TwoPrefixLevels);
    let root = overrides
        .root
        .unwrap_or_else(|| build_merkle_root(Default::default()));
    layout.derive_merkle_shard_path(&root)
}

/// Optional field overrides for [`build_staging_temp_key_params`] (handed `idempotency_key` taken as leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StagingTempKeyParamsOverrides {
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
}

/// Builds a valid [`StagingTempKeyParams`] borrowing the handed [`StageIdempotencyKey`].
#[must_use]
pub fn build_staging_temp_key_params<'a>(
    idempotency_key: &'a StageIdempotencyKey,
    overrides: StagingTempKeyParamsOverrides,
) -> StagingTempKeyParams<'a> {
    StagingTempKeyParams {
        idempotency_key,
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
    }
}

/// Optional field overrides for [`build_staging_temp_key_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StagingTempKeyDescriptorOverrides {
    /// Optional replacement non-`SagaRun` [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
}

/// Builds a valid [`StagingTempKeyDescriptor`] via [`StagingTempKeyDescriptor::from_lease_grant`].
#[must_use]
pub fn build_staging_temp_key_descriptor(
    overrides: StagingTempKeyDescriptorOverrides,
) -> StagingTempKeyDescriptor {
    let key = overrides
        .idempotency_key
        .unwrap_or_else(|| build_stage_idempotency_key(Default::default()));
    let params = build_staging_temp_key_params(
        &key,
        StagingTempKeyParamsOverrides {
            fencing_token: overrides.fencing_token,
        },
    );
    StagingTempKeyDescriptor::from_lease_grant(params)
        .expect("built StagingTempKeyParams carry a non-SagaRun StageIdempotencyKey")
}

/// Optional field overrides for [`build_atomic_write_form_descriptor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtomicWriteFormDescriptorParamsOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub target_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement [`AtomicTargetReplacementPolicy`].
    pub replacement_policy: Option<AtomicTargetReplacementPolicy>,
    /// Optional replacement [`PayloadPersistenceClass`].
    pub payload_persistence: Option<PayloadPersistenceClass>,
    /// Optional replacement `optional_single_use_input`.
    pub optional_single_use_input: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `required_merkle_root_form`.
    pub required_merkle_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub settled_output_custody: Option<OutputSlotCustodyMode>,
    /// Optional replacement `max_payload_bytes`.
    pub max_payload_bytes: Option<u64>,
}

/// Builds a valid [`AtomicWriteFormDescriptorParams`] with scope-aligned defaults and field overrides.
#[must_use]
pub fn build_atomic_write_form_descriptor_params(
    overrides: AtomicWriteFormDescriptorParamsOverrides,
) -> AtomicWriteFormDescriptorParams {
    let holder_scope = overrides.holder_scope.unwrap_or(DEFAULT_HOLDER_SCOPE);
    let default_permission = match holder_scope {
        FilesystemHolderScope::PlaintextCasStore | FilesystemHolderScope::CiphertextStore => {
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
        }
        FilesystemHolderScope::ConfigurationStore
        | FilesystemHolderScope::JobAndIdempotencyStore
        | FilesystemHolderScope::IpcEndpointDirectory
        | FilesystemHolderScope::LogsAndMetricsStore
        | FilesystemHolderScope::TemporaryDirectory
        | FilesystemHolderScope::CustodyKeyringStore
        | FilesystemHolderScope::ServiceLifecycleStore
        | FilesystemHolderScope::PackageManagerConfigScope => {
            PrincipalPermissionFormDescriptor::FileReadWrite
        }
    };
    let target_permission = overrides.target_permission.unwrap_or(default_permission);
    let replacement_policy = overrides
        .replacement_policy
        .unwrap_or(AtomicTargetReplacementPolicy::ProvisionalBackupSwap);
    let payload_persistence = overrides
        .payload_persistence
        .unwrap_or(PayloadPersistenceClass::PublicOrAtRestCiphertext);
    let optional_single_use_input = overrides.optional_single_use_input.unwrap_or(None);
    let required_merkle_root_form = overrides
        .required_merkle_root_form
        .unwrap_or_else(|| default_merkle_root_form_for_scope(holder_scope));
    let settled_output_custody = overrides
        .settled_output_custody
        .unwrap_or_else(|| aligned_output_custody(payload_persistence, optional_single_use_input));
    let default_max_bytes = optional_single_use_input
        .and_then(|su| u64::try_from(su.declared_byte_length()).ok())
        .map_or(DEFAULT_ATOMIC_WRITE_MAX_BYTES, |su_len| {
            su_len.max(DEFAULT_ATOMIC_WRITE_MAX_BYTES)
        });
    let max_payload_bytes = overrides.max_payload_bytes.unwrap_or(default_max_bytes);
    AtomicWriteFormDescriptorParams {
        holder_scope,
        target_permission,
        replacement_policy,
        payload_persistence,
        optional_single_use_input,
        required_merkle_root_form,
        settled_output_custody,
        max_payload_bytes,
    }
}

/// Optional field overrides for [`build_atomic_write_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtomicWriteFormDescriptorOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub target_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement [`AtomicTargetReplacementPolicy`].
    pub replacement_policy: Option<AtomicTargetReplacementPolicy>,
    /// Optional replacement [`PayloadPersistenceClass`].
    pub payload_persistence: Option<PayloadPersistenceClass>,
    /// Optional replacement `optional_single_use_input`.
    pub optional_single_use_input: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `required_merkle_root_form`.
    pub required_merkle_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub settled_output_custody: Option<OutputSlotCustodyMode>,
    /// Optional replacement `max_payload_bytes`.
    pub max_payload_bytes: Option<u64>,
}

/// Builds a valid [`AtomicWriteFormDescriptor`] via [`AtomicWriteFormDescriptor::try_new`].
#[must_use]
pub fn build_atomic_write_form_descriptor(
    overrides: AtomicWriteFormDescriptorOverrides,
) -> AtomicWriteFormDescriptor {
    AtomicWriteFormDescriptor::try_new(build_atomic_write_form_descriptor_params(
        AtomicWriteFormDescriptorParamsOverrides {
            holder_scope: overrides.holder_scope,
            target_permission: overrides.target_permission,
            replacement_policy: overrides.replacement_policy,
            payload_persistence: overrides.payload_persistence,
            optional_single_use_input: overrides.optional_single_use_input,
            required_merkle_root_form: overrides.required_merkle_root_form,
            settled_output_custody: overrides.settled_output_custody,
            max_payload_bytes: overrides.max_payload_bytes,
        },
    ))
    .expect("built AtomicWriteFormDescriptorParams satisfy atomic-write form invariants")
}

/// Optional field overrides for [`build_compensable_wiring_descriptor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompensableWiringDescriptorParamsOverrides {
    /// Optional replacement `finalizer_scope`.
    pub finalizer_scope: Option<IdempotencyScopeKind>,
    /// Optional replacement `finalizer_action`.
    pub finalizer_action: Option<CompensableActionKind>,
    /// Optional replacement `compensation_scope`.
    pub compensation_scope: Option<IdempotencyScopeKind>,
    /// Optional replacement `compensation_action`.
    pub compensation_action: Option<CompensableActionKind>,
}

/// Builds a valid [`CompensableWiringDescriptorParams`] defaulting to `(SagaFinalizer, RetireProvisionalBackup)` and `(SagaCompensation, RestoreSnapshotOrRemoveTarget)`.
#[must_use]
pub fn build_compensable_wiring_descriptor_params(
    overrides: CompensableWiringDescriptorParamsOverrides,
) -> CompensableWiringDescriptorParams {
    CompensableWiringDescriptorParams {
        finalizer_scope: overrides
            .finalizer_scope
            .unwrap_or(IdempotencyScopeKind::SagaFinalizer),
        finalizer_action: overrides
            .finalizer_action
            .unwrap_or(CompensableActionKind::RetireProvisionalBackup),
        compensation_scope: overrides
            .compensation_scope
            .unwrap_or(IdempotencyScopeKind::SagaCompensation),
        compensation_action: overrides
            .compensation_action
            .unwrap_or(CompensableActionKind::RestoreSnapshotOrRemoveTarget),
    }
}

/// Optional field overrides for [`build_compensable_wiring_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompensableWiringDescriptorOverrides {
    /// Optional replacement `finalizer_scope`.
    pub finalizer_scope: Option<IdempotencyScopeKind>,
    /// Optional replacement `finalizer_action`.
    pub finalizer_action: Option<CompensableActionKind>,
    /// Optional replacement `compensation_scope`.
    pub compensation_scope: Option<IdempotencyScopeKind>,
    /// Optional replacement `compensation_action`.
    pub compensation_action: Option<CompensableActionKind>,
}

/// Builds a valid [`CompensableWiringDescriptor`] via [`CompensableWiringDescriptor::try_new`].
#[must_use]
pub fn build_compensable_wiring_descriptor(
    overrides: CompensableWiringDescriptorOverrides,
) -> CompensableWiringDescriptor {
    CompensableWiringDescriptor::try_new(build_compensable_wiring_descriptor_params(
        CompensableWiringDescriptorParamsOverrides {
            finalizer_scope: overrides.finalizer_scope,
            finalizer_action: overrides.finalizer_action,
            compensation_scope: overrides.compensation_scope,
            compensation_action: overrides.compensation_action,
        },
    ))
    .expect(
        "built CompensableWiringDescriptorParams satisfy saga finalizer/compensation invariants",
    )
}

/// Optional field overrides for [`build_filesystem_finality_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemFinalityDeclarationParamsOverrides {
    /// Optional replacement [`FilesystemFinalityMode`].
    pub finality_mode: Option<FilesystemFinalityMode>,
    /// Optional replacement `compensable_wiring`.
    pub compensable_wiring: Option<Option<CompensableWiringDescriptor>>,
    /// Optional replacement [`FilesystemCrashRepetitionPolicy`].
    pub crash_repetition_policy: Option<FilesystemCrashRepetitionPolicy>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement `can_refuse_after_admission`.
    pub can_refuse_after_admission: Option<bool>,
    /// Optional replacement `refusal_can_follow_effect`.
    pub refusal_can_follow_effect: Option<bool>,
}

/// Builds a valid [`FilesystemFinalityDeclarationParams`] with mode-aligned wiring defaults.
#[must_use]
pub fn build_filesystem_finality_declaration_params(
    overrides: FilesystemFinalityDeclarationParamsOverrides,
) -> FilesystemFinalityDeclarationParams {
    let finality_mode = overrides
        .finality_mode
        .unwrap_or(FilesystemFinalityMode::Compensable);
    let compensable_wiring = overrides
        .compensable_wiring
        .unwrap_or_else(|| match finality_mode {
            FilesystemFinalityMode::Compensable => {
                Some(build_compensable_wiring_descriptor(Default::default()))
            }
            FilesystemFinalityMode::Resumable => None,
        });
    let refusal_can_follow_effect = overrides.refusal_can_follow_effect.unwrap_or(false);
    let can_refuse_after_admission = overrides.can_refuse_after_admission.unwrap_or(true);
    FilesystemFinalityDeclarationParams {
        finality_mode,
        compensable_wiring,
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        can_refuse_after_admission,
        refusal_can_follow_effect,
    }
}

/// Optional field overrides for [`build_filesystem_finality_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemFinalityDeclarationOverrides {
    /// Optional replacement [`FilesystemFinalityMode`].
    pub finality_mode: Option<FilesystemFinalityMode>,
    /// Optional replacement `compensable_wiring`.
    pub compensable_wiring: Option<Option<CompensableWiringDescriptor>>,
    /// Optional replacement [`FilesystemCrashRepetitionPolicy`].
    pub crash_repetition_policy: Option<FilesystemCrashRepetitionPolicy>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement `can_refuse_after_admission`.
    pub can_refuse_after_admission: Option<bool>,
    /// Optional replacement `refusal_can_follow_effect`.
    pub refusal_can_follow_effect: Option<bool>,
}

/// Builds a valid [`FilesystemFinalityDeclaration`] via [`FilesystemFinalityDeclaration::try_new`].
#[must_use]
pub fn build_filesystem_finality_declaration(
    overrides: FilesystemFinalityDeclarationOverrides,
) -> FilesystemFinalityDeclaration {
    FilesystemFinalityDeclaration::try_new(build_filesystem_finality_declaration_params(
        FilesystemFinalityDeclarationParamsOverrides {
            finality_mode: overrides.finality_mode,
            compensable_wiring: overrides.compensable_wiring,
            crash_repetition_policy: overrides.crash_repetition_policy,
            outcome_record_version: overrides.outcome_record_version,
            can_refuse_after_admission: overrides.can_refuse_after_admission,
            refusal_can_follow_effect: overrides.refusal_can_follow_effect,
        },
    ))
    .expect("built FilesystemFinalityDeclarationParams satisfy finality declaration invariants")
}
