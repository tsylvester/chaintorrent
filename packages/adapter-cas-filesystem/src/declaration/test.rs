//! Unit tests for static and settings-bound `CasMemberDeclaration` construction and single-use ticket admission in [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use cas_port::declaration::{
    CasAdmittedFinalityMode, CasCiphertextIsolationForm, CasCommitProvenanceKind,
    CasCompensableRefusalProfile, CasCrashRepetitionBehavior, CasCrossSlotRelation,
    CasDeclarationError, CasEvictionFormDescriptor, CasHitAccessBoundaryForm, CasIdentifier,
    CasInnerSelectionPolicy, CasNonZeroQuotaBytesParams, CasOperationKind, CasPinFormDescriptor,
    CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile, CasQuotaBytes,
    CasQuotaFormDescriptor, CasQuotaMode, CasRootFormDescriptor, CasSymlinkPolicyForm,
    CasTarballByteLimit, CasTarballLimitPreset, CasTarballLimitPresetParams,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::settings::{
    DEFAULT_CAS_TARBALL_LIMIT_PRESET, FilesystemCasSettingsOverrides, build_filesystem_cas_settings,
};

use super::{
    FILESYSTEM_CAS_ADMITS_PUBLIC_SINGLE_USE_INPUT, FILESYSTEM_CAS_IDENTIFIER,
    FILESYSTEM_CAS_INNER_SELECTION_POLICY, FILESYSTEM_CAS_OUTCOME_RECORD_VERSION,
    FilesystemCasDeclarationForSettingsParamsOverrides,
    FilesystemCasSingleUseTicketCheckParamsOverrides,
    build_filesystem_cas_declaration_for_settings_params,
    build_filesystem_cas_single_use_ticket_check_params,
    filesystem_cas_admits_single_use_ticket_form, filesystem_cas_member_declaration,
    filesystem_cas_member_declaration_for_settings, filesystem_cas_operation_table,
};

/// Covers: PR-04, PR-05, PR-06, BRANCH-OPERATION-TABLE-COHESIVE
/// Contract: `filesystem_cas_operation_table` constructs all eight cohesive operation entries with `CompensableAndResumable` (`PreEffectRefusalOnly`) and `StageAndInnerFamilyCall` on primary mutations, `Resumable` saga-scoped entries on finalizer/compensation/eviction, `DeduplicatedByContentRootAndKey` on all mutating entries, and read-only post-admission refusal capability on `serve_hit` and `inspect_cache_policy`.
/// Arrange: expected primary, finalizer, compensation, eviction, and read-only operation profiles.
/// Act: invoke `filesystem_cas_operation_table()`.
/// Assert: every field of the returned `CasCohesiveOperationTable` equals its declared profile.
#[test]
fn operation_table_constructs_cohesive_eight_operation_profiles() {
    // Arrange
    let expected_primary_finality = CasPrimaryFinalityProfile::CompensableAndResumable {
        refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
    };

    // Act
    let table = filesystem_cas_operation_table();

    // Assert
    for primary in [
        table.commit_artifact,
        table.pin_project,
        table.unpin_project,
    ] {
        assert_eq!(
            primary.execution_scope_profile,
            CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall
        );
        assert_eq!(
            primary.crash_repetition,
            CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey
        );
        assert_eq!(primary.finality_profile, expected_primary_finality);
    }
    assert_eq!(
        table.finalize_commit.crash_repetition,
        CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey
    );
    assert!(table.finalize_commit.can_raise_post_admission_refusal);
    assert_eq!(
        table.compensate_commit.crash_repetition,
        CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey
    );
    assert!(table.compensate_commit.can_raise_post_admission_refusal);
    assert!(table.serve_hit.can_raise_post_admission_refusal);
    assert_eq!(
        table.enforce_quota_eviction.execution_scope_profile,
        CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall
    );
    assert_eq!(
        table.enforce_quota_eviction.crash_repetition,
        CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey
    );
    assert!(
        table
            .enforce_quota_eviction
            .can_raise_post_admission_refusal
    );
    assert!(table.inspect_cache_policy.can_raise_post_admission_refusal);
}

/// Covers: PR-04, PR-05, PR-06, BRANCH-STATIC-MEMBER-DECLARATION
/// Contract: `filesystem_cas_member_declaration` returns the static `CasMemberDeclaration` for `CasIdentifier::Filesystem` accepting both `CT-MERKLE-512-4K-V1` `PlaintextPublic` codecs, all pin/quota/eviction forms, `UpstreamAndAuthorizedDecryption` over `CanonicalBytes64`, compliant `PR-04`/`PR-05`/`PR-06` policy guarantees, `PublicMultiUse` output custody, default tarball ceiling, all five cross-slot relations, and all eight cohesive operations.
/// Arrange: expected static constants, accepted form sets, and default tarball byte limit.
/// Act: invoke `filesystem_cas_member_declaration()`.
/// Assert: every accessor and operation declaration matches the static `CasIdentifier::Filesystem` contract.
#[test]
fn static_member_declaration_exposes_full_filesystem_cas_surface() {
    // Arrange
    let expected_roots = BTreeSet::from([
        CasRootFormDescriptor::CtMerkle512PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        CasRootFormDescriptor::CtMerkle512PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ]);
    let expected_pins = BTreeSet::from(CasPinFormDescriptor::ALL);
    let expected_quotas = BTreeSet::from(CasQuotaMode::ALL);
    let expected_evictions = BTreeSet::from(CasEvictionFormDescriptor::ALL);
    let expected_provenances = BTreeSet::from([
        CasCommitProvenanceKind::PublicUpstreamIngest,
        CasCommitProvenanceKind::AuthorizedCiphertextDecryption,
    ]);
    let expected_deployments = BTreeSet::from([DeploymentIdFormDescriptor::CanonicalBytes64]);
    let expected_relations = BTreeSet::from(CasCrossSlotRelation::ALL);
    let expected_limit = CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
        preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET,
    });

    // Act
    let decl = filesystem_cas_member_declaration();

    // Assert
    assert_eq!(FILESYSTEM_CAS_IDENTIFIER, CasIdentifier::Filesystem);
    assert_eq!(
        FILESYSTEM_CAS_OUTCOME_RECORD_VERSION,
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        FILESYSTEM_CAS_INNER_SELECTION_POLICY,
        CasInnerSelectionPolicy::ProcessBoundaryLeafAdapter
    );
    const {
        assert!(FILESYSTEM_CAS_ADMITS_PUBLIC_SINGLE_USE_INPUT);
    }
    assert!(decl.admits_public_single_use_input());
    assert_eq!(decl.identifier(), FILESYSTEM_CAS_IDENTIFIER);
    assert_eq!(decl.accepted_root_forms(), &expected_roots);
    assert_eq!(decl.accepted_pin_forms(), &expected_pins);
    assert_eq!(decl.accepted_quota_modes(), &expected_quotas);
    assert_eq!(decl.accepted_eviction_forms(), &expected_evictions);
    assert_eq!(
        decl.accepted_commit_provenance_kinds(),
        &expected_provenances
    );
    assert_eq!(decl.accepted_deployment_id_forms(), &expected_deployments);
    assert_eq!(
        decl.accepted_symlink_policy(),
        CasSymlinkPolicyForm::ZeroSymlinks
    );
    assert_eq!(
        decl.ciphertext_isolation(),
        CasCiphertextIsolationForm::IndependentFromSeedHostObligations
    );
    assert_eq!(
        decl.hit_access_boundary(),
        CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
    );
    assert_eq!(
        decl.admits_public_single_use_input(),
        FILESYSTEM_CAS_ADMITS_PUBLIC_SINGLE_USE_INPUT
    );
    assert_eq!(decl.max_tarball_byte_length(), expected_limit);
    assert_eq!(decl.required_slot_relations(), &expected_relations);
    assert_eq!(
        decl.inner_selection_policy(),
        FILESYSTEM_CAS_INNER_SELECTION_POLICY
    );
    assert_eq!(
        decl.outcome_record_version(),
        FILESYSTEM_CAS_OUTCOME_RECORD_VERSION
    );
    assert_eq!(
        decl.output_slot_custody_mode(),
        OutputSlotCustodyMode::PublicMultiUse
    );
    assert_eq!(
        decl.supported_operations().len(),
        CasOperationKind::ALL.len()
    );

    let commit_op = decl.operation_declaration(CasOperationKind::CommitArtifact);
    assert!(commit_op.performs_irreversible_effect());
    assert_eq!(
        commit_op.admitted_finality_modes(),
        &BTreeSet::from([
            CasAdmittedFinalityMode::Compensable,
            CasAdmittedFinalityMode::Resumable,
        ])
    );
    assert_eq!(
        commit_op.admitted_execution_scopes(),
        &BTreeSet::from([
            ExecutionIdempotencyScopeKind::StageExecution,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ])
    );
    assert!(commit_op.can_raise_post_admission_refusal());
    assert!(!commit_op.can_refuse_after_own_effect());

    let finalizer_op = decl.operation_declaration(CasOperationKind::FinalizeCommit);
    assert_eq!(
        finalizer_op.admitted_execution_scopes(),
        &BTreeSet::from([ExecutionIdempotencyScopeKind::SagaFinalizer])
    );
    let comp_op = decl.operation_declaration(CasOperationKind::CompensateCommit);
    assert_eq!(
        comp_op.admitted_execution_scopes(),
        &BTreeSet::from([ExecutionIdempotencyScopeKind::SagaCompensation])
    );
    let serve_op = decl.operation_declaration(CasOperationKind::ServeHit);
    assert!(!serve_op.performs_irreversible_effect());
    assert!(serve_op.can_raise_post_admission_refusal());
}

/// Covers: PR-04, PR-05, PR-06, BRANCH-SETTINGS-DECLARATION-UNBOUNDED-QUOTA
/// Contract: `filesystem_cas_member_declaration_for_settings` narrows `accepted_quota_modes` to `{UnboundedRetention}`, narrows `accepted_eviction_forms` to the configured eviction form, and binds `max_tarball_byte_length` to the settings limit while preserving all static guarantees and operations.
/// Arrange: `FilesystemCasSettings` built with `UnboundedRetention`, `RefuseOnQuotaExceeded`, and `LargeSdk256MiB`.
/// Act: invoke `filesystem_cas_member_declaration_for_settings` via its test-support builder.
/// Assert: quota modes equal `{UnboundedRetention}`, eviction forms equal `{RefuseOnQuotaExceeded}`, tarball limit equals `LargeSdk256MiB`, and policy/root/pin/operation fields match the static declaration.
#[test]
fn settings_bound_declaration_narrows_unbounded_quota_eviction_and_limit() {
    // Arrange
    let custom_limit = CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
        preset: CasTarballLimitPreset::LargeSdk256MiB,
    });
    let settings = build_filesystem_cas_settings(FilesystemCasSettingsOverrides {
        quota_form: Some(CasQuotaFormDescriptor::UnboundedRetention),
        eviction_form: Some(CasEvictionFormDescriptor::RefuseOnQuotaExceeded),
        max_tarball_byte_limit: Some(custom_limit),
        ..Default::default()
    });
    let params = build_filesystem_cas_declaration_for_settings_params(
        &settings,
        FilesystemCasDeclarationForSettingsParamsOverrides::default(),
    );
    let static_decl = filesystem_cas_member_declaration();

    // Act
    let bound_decl = filesystem_cas_member_declaration_for_settings(params);

    // Assert
    assert_eq!(bound_decl.identifier(), settings.member_identifier());
    assert_eq!(
        bound_decl.accepted_quota_modes(),
        &BTreeSet::from([CasQuotaMode::UnboundedRetention])
    );
    assert_eq!(
        bound_decl.accepted_eviction_forms(),
        &BTreeSet::from([CasEvictionFormDescriptor::RefuseOnQuotaExceeded])
    );
    assert_eq!(bound_decl.max_tarball_byte_length(), custom_limit);
    assert_eq!(
        bound_decl.accepted_root_forms(),
        static_decl.accepted_root_forms()
    );
    assert_eq!(
        bound_decl.accepted_pin_forms(),
        static_decl.accepted_pin_forms()
    );
    assert_eq!(
        bound_decl.accepted_symlink_policy(),
        CasSymlinkPolicyForm::ZeroSymlinks
    );
    assert_eq!(
        bound_decl.ciphertext_isolation(),
        CasCiphertextIsolationForm::IndependentFromSeedHostObligations
    );
    assert_eq!(
        bound_decl.hit_access_boundary(),
        CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
    );
    assert_eq!(
        bound_decl.supported_operations(),
        static_decl.supported_operations()
    );
}

/// Covers: PR-04, PR-05, PR-06, BRANCH-SETTINGS-DECLARATION-BOUNDED-QUOTA
/// Contract: `filesystem_cas_member_declaration_for_settings` narrows `accepted_quota_modes` to `{BoundedBytes}`, narrows `accepted_eviction_forms` to the configured eviction policy, and binds `max_tarball_byte_length` when settings specify `BoundedBytes`.
/// Arrange: `FilesystemCasSettings` built with `BoundedBytes`, `EvictReauthorizableUnpinnedOnly`, and `Maximum1GiB`.
/// Act: invoke `filesystem_cas_member_declaration_for_settings` via its test-support builder.
/// Assert: quota modes equal `{BoundedBytes}`, eviction forms equal `{EvictReauthorizableUnpinnedOnly}`, tarball limit equals `Maximum1GiB`, and policy/provenance/relation fields match the static declaration.
#[test]
fn settings_bound_declaration_narrows_bounded_quota_eviction_and_limit() {
    // Arrange
    let max_limit = CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
        preset: CasTarballLimitPreset::Maximum1GiB,
    });
    let quota_bytes = CasQuotaBytes::from_non_zero(CasNonZeroQuotaBytesParams {
        max_retained_bytes: NonZeroU64::MIN.saturating_add(max_limit.get()),
    });
    let settings = build_filesystem_cas_settings(FilesystemCasSettingsOverrides {
        quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: quota_bytes,
        }),
        eviction_form: Some(CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly),
        max_tarball_byte_limit: Some(max_limit),
        ..Default::default()
    });
    let params = build_filesystem_cas_declaration_for_settings_params(
        &settings,
        FilesystemCasDeclarationForSettingsParamsOverrides::default(),
    );
    let static_decl = filesystem_cas_member_declaration();

    // Act
    let bound_decl = filesystem_cas_member_declaration_for_settings(params);

    // Assert
    assert_eq!(bound_decl.identifier(), settings.member_identifier());
    assert_eq!(
        bound_decl.accepted_quota_modes(),
        &BTreeSet::from([CasQuotaMode::BoundedBytes])
    );
    assert_eq!(
        bound_decl.accepted_eviction_forms(),
        &BTreeSet::from([CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly])
    );
    assert_eq!(bound_decl.max_tarball_byte_length(), max_limit);
    assert_eq!(
        bound_decl.accepted_commit_provenance_kinds(),
        static_decl.accepted_commit_provenance_kinds()
    );
    assert_eq!(
        bound_decl.accepted_deployment_id_forms(),
        static_decl.accepted_deployment_id_forms()
    );
    assert_eq!(
        bound_decl.required_slot_relations(),
        static_decl.required_slot_relations()
    );
    assert_eq!(
        bound_decl.supported_operations(),
        static_decl.supported_operations()
    );
}

/// Covers: PR-04, BRANCH-TICKET-FORM-REFUSE-SECRET
/// Contract: `filesystem_cas_admits_single_use_ticket_form` refuses all three secret-backed `SingleUseFormDescriptor` variants (`Unscoped`, `AssetScoped`, `EntitlementScoped`) with `SecretSingleUseFormForbiddenInCas`.
/// Arrange: table of all three secret-backed `SingleUseFormDescriptor` variants wrapping `SecretFormDescriptor` values.
/// Act: pass each descriptor through `filesystem_cas_admits_single_use_ticket_form`.
/// Assert: every secret descriptor returns `Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas { actual_form })`.
#[test]
fn single_use_ticket_check_refuses_all_secret_backed_forms() {
    // Arrange
    let secret_forms = [
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 32,
            },
        },
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        SingleUseFormDescriptor::EntitlementScoped {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
        },
    ];

    for form in secret_forms {
        let params = build_filesystem_cas_single_use_ticket_check_params(
            FilesystemCasSingleUseTicketCheckParamsOverrides {
                ticket_form: Some(form),
            },
        );

        // Act
        let result = filesystem_cas_admits_single_use_ticket_form(params);

        // Assert
        assert_eq!(
            result,
            Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas { actual_form: form })
        );
    }
}

/// Covers: PR-04, BRANCH-TICKET-FORM-REFUSE-OUT-OF-BOUNDS
/// Contract: `filesystem_cas_admits_single_use_ticket_form` refuses `PublicUnscoped` descriptors whose `declared_byte_length` is below `MIN_SINGLE_USE_BYTE_LENGTH` or above `MAX_SINGLE_USE_BYTE_LENGTH`.
/// Arrange: `PublicUnscoped` descriptors with byte lengths `0` and `MAX_SINGLE_USE_BYTE_LENGTH + 1`.
/// Act: pass each descriptor through `filesystem_cas_admits_single_use_ticket_form`.
/// Assert: each case returns `Err(CasDeclarationError::SingleUseByteLengthOutOfBounds { declared_byte_length, min_byte_length, max_byte_length })`.
#[test]
fn single_use_ticket_check_refuses_out_of_bounds_public_forms() {
    // Arrange
    let invalid_lengths = [
        MIN_SINGLE_USE_BYTE_LENGTH.saturating_sub(1),
        MAX_SINGLE_USE_BYTE_LENGTH.saturating_add(1),
    ];

    for declared_byte_length in invalid_lengths {
        let form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length,
        };
        let params = build_filesystem_cas_single_use_ticket_check_params(
            FilesystemCasSingleUseTicketCheckParamsOverrides {
                ticket_form: Some(form),
            },
        );

        // Act
        let result = filesystem_cas_admits_single_use_ticket_form(params);

        // Assert
        assert_eq!(
            result,
            Err(CasDeclarationError::SingleUseByteLengthOutOfBounds {
                declared_byte_length,
                min_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
                max_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
            })
        );
    }
}

/// Covers: PR-04, BRANCH-TICKET-FORM-ADMIT-PUBLIC
/// Contract: `filesystem_cas_admits_single_use_ticket_form` admits `PublicUnscoped` descriptors across `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]` including the default builder fixture.
/// Arrange: default builder fixture plus min-length and max-length `PublicUnscoped` descriptors.
/// Act: pass each descriptor through `filesystem_cas_admits_single_use_ticket_form`.
/// Assert: every case returns `Ok(Some(expected_form))`.
#[test]
fn single_use_ticket_check_admits_bounded_public_unscoped_forms() {
    // Arrange
    let default_params = build_filesystem_cas_single_use_ticket_check_params(
        FilesystemCasSingleUseTicketCheckParamsOverrides::default(),
    );
    let boundary_forms = [
        default_params.ticket_form,
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
        },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
        },
    ];

    for form in boundary_forms {
        let params = build_filesystem_cas_single_use_ticket_check_params(
            FilesystemCasSingleUseTicketCheckParamsOverrides {
                ticket_form: Some(form),
            },
        );

        // Act
        let result = filesystem_cas_admits_single_use_ticket_form(params);

        // Assert
        assert_eq!(result, Ok(Some(form)));
    }
}
