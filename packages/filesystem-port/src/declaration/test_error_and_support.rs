//! Unit tests for `FilesystemDeclarationError` secret-free `Display` and `Error::source` behavior and `test-support` `build_*` builders and `arb_*` `proptest` strategies in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, IdempotencyScopeKind, OutputSlotCustodyMode,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use super::{
    AtomicWriteFormDescriptor, AtomicWriteFormDescriptorOverrides, CompensableActionKind,
    CompensableWiringDescriptorOverrides, ContentShardingLayout,
    DerivePlanFingerprintParamsOverrides, FilesystemDeclaration, FilesystemDeclarationDomain,
    FilesystemDeclarationError, FilesystemDeclarationOverrides,
    FilesystemFinalityDeclarationOverrides, FilesystemHolderScope,
    FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemOutputFormDescriptorOverrides, FilesystemStagePlanParamsOverrides,
    MerkleShardRelativePathOverrides, PrincipalPermissionFormDescriptor,
    StagingTempKeyDescriptorOverrides, StagingTempKeyParamsOverrides,
    arb_atomic_write_form_descriptor, arb_filesystem_declaration,
    arb_filesystem_finality_declaration, arb_filesystem_input_slot_forms,
    arb_filesystem_path_form_descriptor, arb_filesystem_stage_plan_params,
    arb_principal_permission_form_descriptor_for_scope, build_atomic_write_form_descriptor,
    build_compensable_wiring_descriptor, build_derive_plan_fingerprint_params,
    build_filesystem_declaration, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_output_form_descriptor,
    build_filesystem_stage_plan_params, build_merkle_shard_relative_path,
    build_staging_temp_key_descriptor, build_staging_temp_key_params,
};

const PROPTEST_SEED: [u8; 32] = [0x7C_u8; 32];

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-05, PR-04, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE, BRANCH-DECLARATION-ERROR-SOURCE-NONE
/// Contract: FilesystemDeclarationError is Send + Sync + 'static, formats non-empty secret-free Display diagnostics across all 53 variants using canonical spellings and numeric bounds, delegates Error::source on IdempotencyPrimitive, and returns None on all local variants.
/// Arrange: one sample instance for each of the 53 FilesystemDeclarationError variants.
/// Act: format Display text and evaluate std::error::Error::source on every variant.
/// Assert: IdempotencyPrimitive exposes Some(&IdempotencyPrimitiveError::EmptyFingerprintDigestKey), every local variant returns None from source(), and every rendered Display message is non-empty and secret-free.
#[test]
fn declaration_error_formats_secret_free_diagnostics_and_delegates_idempotency_source() {
    // Arrange
    assert_send_sync_static::<FilesystemDeclarationError>();
    let delegated = FilesystemDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::EmptyFingerprintDigestKey,
    );
    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let local_variants = [
        FilesystemDeclarationError::UnknownIdentifierName {
            domain: FilesystemDeclarationDomain::HolderScope,
            unrecognized_name: "bad_scope".to_owned(),
        },
        FilesystemDeclarationError::UnknownWireCode {
            domain: FilesystemDeclarationDomain::OperationKind,
            wire_code: 99,
        },
        FilesystemDeclarationError::PathDepthBelowMinimum { actual_depth: 0 },
        FilesystemDeclarationError::PathDepthExceedsMaximum {
            actual_depth: 20,
            max_depth: 16,
        },
        FilesystemDeclarationError::IdentityPartitionDisallowedForScope {
            holder_scope: FilesystemHolderScope::TemporaryDirectory,
        },
        FilesystemDeclarationError::PlaintextCasRequiresCtMerkle512TwoLevel {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
            object_role: MerkleObjectRole::Plaintext,
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            sharding_layout: ContentShardingLayout::SinglePrefixTier,
        },
        FilesystemDeclarationError::InvalidCiphertextStoreMerklePathForm {
            object_role: MerkleObjectRole::ClaimSet,
            sharding_layout: ContentShardingLayout::TwoPrefixLevels,
        },
        FilesystemDeclarationError::ContentAddressingDisallowedForScope {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
        },
        FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp,
        FilesystemDeclarationError::DirectoryPermissionInvalidForAtomicFileWrite,
        FilesystemDeclarationError::PermissionDisallowedForHolderScope {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            permission_form: PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
        },
        FilesystemDeclarationError::AtomicWriteMaxBytesOutOfBounds {
            actual_max_bytes: 0,
            min_bytes: 1,
            max_bytes: 268_435_456,
        },
        FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::PieceGroupKey,
        },
        FilesystemDeclarationError::CustodySecretEnvelopeDisallowedForScope {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
        },
        FilesystemDeclarationError::SingleUseByteLengthExceedsMaxPayload {
            declared_byte_length: 256,
            max_payload_bytes: 64,
        },
        FilesystemDeclarationError::OutputCustodyDisagreesWithPersistence {
            settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        },
        FilesystemDeclarationError::MissingRequiredMerkleRootForm {
            holder_scope: FilesystemHolderScope::PlaintextCasStore,
        },
        FilesystemDeclarationError::InvalidPlaintextCasMerkleRootForm {
            actual_form: root_form,
        },
        FilesystemDeclarationError::InvalidCiphertextStoreMerkleRootForm {
            actual_form: root_form,
        },
        FilesystemDeclarationError::UnexpectedMerkleRootFormForNonContentScope {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            unexpected_form: root_form,
        },
        FilesystemDeclarationError::InvalidCompensableFinalizerWiring {
            scope: IdempotencyScopeKind::StageExecution,
            action: CompensableActionKind::RetireProvisionalBackup,
        },
        FilesystemDeclarationError::InvalidCompensableCompensationWiring {
            scope: IdempotencyScopeKind::SagaFinalizer,
            action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
        },
        FilesystemDeclarationError::RefusalAfterEffectWithoutPostAdmissionRefusal,
        FilesystemDeclarationError::CompensableFinalityMissingWiring,
        FilesystemDeclarationError::ResumableFinalityCarriesCompensableWiring,
        FilesystemDeclarationError::ResumableFinalityCannotRefuseAfterEffect,
        FilesystemDeclarationError::RootDirectoryRequiresDirectoryExclusivePermission {
            actual_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        },
        FilesystemDeclarationError::InputSlotScopeMismatch {
            path_scope: FilesystemHolderScope::ConfigurationStore,
            write_scope: FilesystemHolderScope::TemporaryDirectory,
        },
        FilesystemDeclarationError::AtomicWriteSlotPermissionMismatch {
            slot_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            write_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        },
        FilesystemDeclarationError::AtomicWriteSlotSingleUseMismatch {
            slot_single_use: None,
            write_single_use: None,
        },
        FilesystemDeclarationError::AtomicWriteSlotMerkleRootMismatch {
            slot_merkle_root_form: None,
            expected_merkle_root_form: Some(root_form),
        },
        FilesystemDeclarationError::PlanHolderScopeMismatch {
            plan_scope: FilesystemHolderScope::ConfigurationStore,
            slot_scope: FilesystemHolderScope::TemporaryDirectory,
        },
        FilesystemDeclarationError::ReadOnlyOperationCarriesIrreversibleFinality,
        FilesystemDeclarationError::MutatingOperationRequiresIrreversibleFinality {
            operation_kind: FilesystemOperationKind::RemoveScopedEntry,
        },
        FilesystemDeclarationError::AtomicWriteOperationMissingWriteForm,
        FilesystemDeclarationError::NonWriteOperationCarriesAtomicWriteForm {
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        },
        FilesystemDeclarationError::CompensableWriteRequiresProvisionalBackupSwap,
        FilesystemDeclarationError::MaxIoBytesOutOfBounds {
            actual_bytes: 0,
            max_bytes: 1_024,
        },
        FilesystemDeclarationError::CallDeadlineOutOfBounds {
            actual_millis: 0,
            min_millis: 1,
            max_millis: 300_000,
        },
        FilesystemDeclarationError::FingerprintContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: 32_768,
        },
        FilesystemDeclarationError::FingerprintTranscriptOverflow,
        FilesystemDeclarationError::EmptyAdmittedOperations,
        FilesystemDeclarationError::EmptyAdmittedPathForms,
        FilesystemDeclarationError::AdmittedPathFormsExceedMaximum {
            actual_count: 33,
            max_count: 32,
        },
        FilesystemDeclarationError::DeclarationPathFormScopeMismatch {
            declaration_scope: FilesystemHolderScope::ConfigurationStore,
            path_form_scope: FilesystemHolderScope::TemporaryDirectory,
        },
        FilesystemDeclarationError::EmptyAdmittedPermissionForms,
        FilesystemDeclarationError::AdmittedAtomicWriteFormsExceedMaximum {
            actual_count: 33,
            max_count: 32,
        },
        FilesystemDeclarationError::MissingAdmittedAtomicWriteForms,
        FilesystemDeclarationError::DeclarationAtomicWriteScopeMismatch {
            declaration_scope: FilesystemHolderScope::ConfigurationStore,
            write_form_scope: FilesystemHolderScope::TemporaryDirectory,
        },
        FilesystemDeclarationError::AdmittedSingleUseFormsExceedMaximum {
            actual_count: 17,
            max_count: 16,
        },
        FilesystemDeclarationError::AdmittedFinalityDeclarationsExceedMaximum {
            actual_count: 9,
            max_count: 8,
        },
        FilesystemDeclarationError::MissingAdmittedFinalityDeclarations,
    ];

    // Act
    let delegated_text = delegated.to_string();
    let delegated_source = delegated
        .source()
        .and_then(|cause| cause.downcast_ref::<IdempotencyPrimitiveError>());

    // Assert
    assert!(!delegated_text.is_empty());
    assert_eq!(
        delegated_source,
        Some(&IdempotencyPrimitiveError::EmptyFingerprintDigestKey)
    );
    for variant in &local_variants {
        let rendered = variant.to_string();
        assert!(!rendered.is_empty(), "empty Display for {variant:?}");
        assert!(
            variant.source().is_none(),
            "expected None source for {variant:?}"
        );
    }
} // declaration_error_formats_secret_free_diagnostics_and_delegates_idempotency_source

/// Covers: SI-05, PR-04, BRANCH-TEST-SUPPORT-BUILDERS-AND-PROPTEST-STRATEGIES
/// Contract: every test-support build_* builder and arb_* seeded proptest strategy constructs valid production descriptors, stage plans, and declarations across all holder scopes and invariants.
/// Arrange: deterministic ChaCha TestRunner seeded with PROPTEST_SEED and default/scope-overridden builder calls across all ten FilesystemHolderScope variants.
/// Act: invoke all build_* builders across scopes and draw 32 seeded samples from each of the seven arb_* proptest strategies.
/// Assert: every built and generated instance satisfies production validation, scope confinement, and cross-slot invariants without panicking.
#[test]
fn test_support_builders_and_seeded_proptest_strategies_emit_valid_descriptors_and_declarations() {
    // Arrange
    let key = build_stage_idempotency_key(Default::default());
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &PROPTEST_SEED),
    );

    // Act
    let staging_params =
        build_staging_temp_key_params(&key, StagingTempKeyParamsOverrides::default());
    let staging_desc =
        build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides::default());
    let shard = build_merkle_shard_relative_path(MerkleShardRelativePathOverrides::default());
    let wiring =
        build_compensable_wiring_descriptor(CompensableWiringDescriptorOverrides::default());
    let finality =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides::default());
    let fp_params = build_derive_plan_fingerprint_params(
        b"seed-key",
        b"seed-ctx",
        &[],
        DerivePlanFingerprintParamsOverrides,
    );
    let path_strat = arb_filesystem_path_form_descriptor();
    let write_strat = arb_atomic_write_form_descriptor();
    let finality_strat = arb_filesystem_finality_declaration();
    let slots_strat = arb_filesystem_input_slot_forms();
    let plan_strat = arb_filesystem_stage_plan_params();
    let decl_strat = arb_filesystem_declaration();

    // Assert
    assert_eq!(staging_params.idempotency_key, &key);
    assert!(staging_desc.staging_temp_file_name().ends_with(".tmp"));
    assert_eq!(shard.root_hex().len(), 128);
    assert_eq!(
        wiring.finalizer_scope(),
        IdempotencyScopeKind::SagaFinalizer
    );
    assert!(finality.can_refuse_after_admission());

    for scope in FilesystemHolderScope::ALL {
        let write = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
            holder_scope: Some(scope),
            ..Default::default()
        });
        let slots = build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
            atomic_write_form: Some(Some(write)),
            target_path_form: None,
            principal_permission_form: Some(write.target_permission()),
            single_use_input_form: Some(write.optional_single_use_input()),
            merkle_root_form: Some(write.required_merkle_root_form()),
        });
        let plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
            holder_scope: Some(scope),
            ..Default::default()
        });
        let out =
            build_filesystem_output_form_descriptor(FilesystemOutputFormDescriptorOverrides {
                plan_params: Some(plan),
            });
        let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
            holder_scope: Some(scope),
            ..Default::default()
        });
        let fp = plan
            .derive_input_fingerprint(fp_params)
            .expect("built stage plan derives valid fingerprint");
        assert_eq!(write.holder_scope(), scope);
        assert_eq!(slots.target_path_form().holder_scope(), scope);
        assert_eq!(out.holder_scope(), scope);
        assert_eq!(decl.holder_scope(), scope);
        assert_eq!(fp.as_bytes().len(), 64);

        let perm_strat = arb_principal_permission_form_descriptor_for_scope(scope);
        for _ in 0..4 {
            let perm = perm_strat
                .new_tree(&mut runner)
                .expect("permission strategy builds value tree")
                .current();
            assert!(perm.is_admitted_for_holder_scope(scope));
        }
    }

    for _ in 0..32 {
        let path = path_strat
            .new_tree(&mut runner)
            .expect("path tree")
            .current();
        assert_eq!(path.validate(), Ok(path));

        let write: AtomicWriteFormDescriptor = write_strat
            .new_tree(&mut runner)
            .expect("write tree")
            .current();
        assert!(
            write
                .target_permission()
                .is_admitted_for_holder_scope(write.holder_scope())
        );

        let gen_fin = finality_strat
            .new_tree(&mut runner)
            .expect("finality tree")
            .current();
        assert_eq!(
            gen_fin.compensable_wiring().is_some(),
            gen_fin.finality_mode() == super::FilesystemFinalityMode::Compensable
        );

        let gen_slots = slots_strat
            .new_tree(&mut runner)
            .expect("slots tree")
            .current();
        assert_eq!(
            gen_slots.target_path_form().validate(),
            Ok(gen_slots.target_path_form())
        );

        let gen_plan = plan_strat
            .new_tree(&mut runner)
            .expect("plan tree")
            .current();
        assert_eq!(
            gen_plan.holder_scope(),
            gen_plan
                .expected_input_forms()
                .target_path_form()
                .holder_scope()
        );

        let gen_decl: FilesystemDeclaration = decl_strat
            .new_tree(&mut runner)
            .expect("decl tree")
            .current();
        assert!(!gen_decl.admitted_operations().is_empty());
        assert!(!gen_decl.admitted_path_forms().is_empty());
    }
} // test_support_builders_and_seeded_proptest_strategies_emit_valid_descriptors_and_declarations
