//! Unit tests for fixed inner expectations, `declare_npm_package_host_member`, and `NpmPackageHostDeclarationBundle` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasHitAccessBoundaryForm, CasOperationKind, CasRootFormDescriptor,
    CasSymlinkPolicyForm,
};
use hashing_port::declaration::{HashingByteInputRole, HashingSecurityTier};
use package_host_port::declaration::{
    AliasEvidencePolicy, DistTagsTrustClass, MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
    MIN_PRE_PARSE_REQUEST_CEILING_BYTES, MetadataStorePolicy, PackageHostAuthorityScope,
    PackageHostCrashRepetition, PackageHostCrossSlotRelation, PackageHostDeclarationError,
    PackageHostEffectPosture, PackageHostIdentifier, PackageHostInheritedProperty,
    PackageHostInnerSelection, PackageHostInputSlot, PackageHostOutputInheritance,
    PackageHostOutputSlot, PackageNamespaceIdentifier, UpstreamRegistryAvailability,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use storage_port::declaration::{
    StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};

use crate::settings::{
    NpmPackageHostSettingsConstructorParamsOverrides, build_npm_package_host_settings,
};

use super::{
    DeclareNpmPackageHostMemberDepsOverrides, DeclareNpmPackageHostMemberFn,
    DeclareNpmPackageHostMemberParamsOverrides, NPM_PACKAGE_HOST_AUTHORITY_SCOPE,
    NPM_PACKAGE_HOST_CRASH_REPETITION, NPM_PACKAGE_HOST_DIST_TAGS_TRUST,
    NPM_PACKAGE_HOST_EFFECT_POSTURE, NPM_PACKAGE_HOST_INNER_SELECTIONS,
    NPM_PACKAGE_HOST_MEMBER_IDENTIFIER, NPM_PACKAGE_HOST_METADATA_STORE_POLICY,
    NPM_PACKAGE_HOST_NAMESPACE, NpmPackageHostDeclarationBundleOverrides,
    NpmPackageHostDeclarationError, NpmPackageHostInnerExpectations,
    build_declare_npm_package_host_member_deps, build_declare_npm_package_host_member_params,
    build_npm_member_declaration_with_min_ceiling, build_npm_package_host_declaration_bundle,
    declare_npm_package_host_member,
};

fn expected_twelve_output_inheritances() -> BTreeSet<PackageHostOutputInheritance> {
    BTreeSet::from([
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::LoopbackOutboundResponse,
            property: PackageHostInheritedProperty::Namespace,
            source_input_slot: PackageHostInputSlot::LoopbackInboundRequest,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::LoopbackOutboundResponse,
            property: PackageHostInheritedProperty::AuthorityScope,
            source_input_slot: PackageHostInputSlot::LoopbackInboundRequest,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AliasResolutionRecord,
            property: PackageHostInheritedProperty::Namespace,
            source_input_slot: PackageHostInputSlot::AliasLookupQuery,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AliasResolutionRecord,
            property: PackageHostInheritedProperty::EvidencePolicy,
            source_input_slot: PackageHostInputSlot::AliasLookupQuery,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AliasResolutionRecord,
            property: PackageHostInheritedProperty::CommitmentScheme,
            source_input_slot: PackageHostInputSlot::AliasLookupQuery,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AliasResolutionRecord,
            property: PackageHostInheritedProperty::DeploymentIdForm,
            source_input_slot: PackageHostInputSlot::AliasLookupQuery,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::Namespace,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::MetadataStorePolicy,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::DistTagsTrustClass,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::UpstreamAvailability,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::CommitmentScheme,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
        PackageHostOutputInheritance {
            output_slot: PackageHostOutputSlot::AssembledPortablePackument,
            property: PackageHostInheritedProperty::DeploymentIdForm,
            source_input_slot: PackageHostInputSlot::PackumentSynthesisInput,
        },
    ])
}

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-INNER-EXPECTATIONS-FIXED-AND-ACCESSORS
/// Contract: fixed protocol constants and `NpmPackageHostInnerExpectations::fixed()` expose the exact closed descriptors for hashing, storage, and CAS with zero fallback.
/// Arrange: fixed table-schema expectation `Resolutions { schema_version: V1 }`.
/// Act: construct `NpmPackageHostInnerExpectations::fixed()` and inspect all constants and eleven accessors.
/// Assert: every constant and accessor matches the declared npm package-host posture and Option C1 inner expectations.
#[test]
fn fixed_constants_and_inner_expectations_expose_declared_descriptors() {
    // Arrange
    let expected_table = StorageTableSchemaForm::Resolutions {
        schema_version: StorageSchemaVersion::V1,
    };

    // Act
    let expectations = NpmPackageHostInnerExpectations::fixed();

    // Assert
    assert_eq!(
        NPM_PACKAGE_HOST_MEMBER_IDENTIFIER,
        PackageHostIdentifier::Npm
    );
    assert_eq!(NPM_PACKAGE_HOST_NAMESPACE, PackageNamespaceIdentifier::Npm);
    assert_eq!(
        NPM_PACKAGE_HOST_AUTHORITY_SCOPE,
        PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe
    );
    assert_eq!(
        NPM_PACKAGE_HOST_METADATA_STORE_POLICY,
        MetadataStorePolicy::ZeroLocalMetadataStore
    );
    assert_eq!(
        NPM_PACKAGE_HOST_DIST_TAGS_TRUST,
        DistTagsTrustClass::BestEffortMutableSourceState
    );
    assert_eq!(
        NPM_PACKAGE_HOST_EFFECT_POSTURE,
        PackageHostEffectPosture::ReadOnlyNonIrreversible
    );
    assert_eq!(
        NPM_PACKAGE_HOST_CRASH_REPETITION,
        PackageHostCrashRepetition::SafeReadOnlyRepeatable
    );
    assert_eq!(
        NPM_PACKAGE_HOST_INNER_SELECTIONS,
        [
            PackageHostInnerSelection::Hashing,
            PackageHostInnerSelection::Storage,
            PackageHostInnerSelection::Cas,
        ]
    );
    assert_eq!(
        expectations.required_hashing_commitment_scheme(),
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert_eq!(
        expectations.required_hashing_disclosure_mode(),
        PlaintextRootDisclosureMode::Public
    );
    assert_eq!(
        expectations.required_hashing_byte_input_role(),
        HashingByteInputRole::AsServedPlaintext
    );
    assert_eq!(
        expectations.required_hashing_security_tier(),
        HashingSecurityTier::PostQuantumCategory5
    );
    assert_eq!(expectations.required_storage_table_schema(), expected_table);
    assert_eq!(
        expectations.required_storage_transaction_form(),
        StorageTransactionForm::ReadSnapshot {
            table_schema: expected_table,
        }
    );
    assert_eq!(
        expectations.required_cas_root_form(),
        CasRootFormDescriptor::CtMerkle512PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }
    );
    assert_eq!(
        expectations.required_cas_operation(),
        CasOperationKind::ServeHit
    );
    assert_eq!(
        expectations.required_cas_symlink_policy(),
        CasSymlinkPolicyForm::ZeroSymlinks
    );
    assert_eq!(
        expectations.required_cas_ciphertext_isolation(),
        CasCiphertextIsolationForm::IndependentFromSeedHostObligations
    );
    assert_eq!(
        expectations.required_cas_hit_access_boundary(),
        CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
    );
} // fixed_constants_and_inner_expectations_expose_declared_descriptors

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-DECLARE-MEMBER-BROAD-EVIDENCE-POLICY
/// Contract: `declare_npm_package_host_member` with `SignedStatementOrDecryptedIntegrity` admits both alias evidence policies and seals all fixed read-only, zero-single-use, inheritance, cross-slot, and inner-selection invariants.
/// Arrange: validated settings with `SignedStatementOrDecryptedIntegrity` and custom pre-parse ceiling `8_192`, plus four-slot deps and params.
/// Act: invoke `declare_npm_package_host_member` through its `DeclareNpmPackageHostMemberFn` signature.
/// Assert: returns `Ok` bundle whose declaration covers `[256, 8_192]`, both policies, `None` for all single-use slots, all twelve inheritances, all six cross-slot relations, `{Hashing, Storage, Cas}`, and non-irreversible posture.
#[test]
fn declare_member_with_broad_evidence_policy_admits_both_policies() {
    // Arrange
    let declare_fn: DeclareNpmPackageHostMemberFn = declare_npm_package_host_member;
    let deps = build_declare_npm_package_host_member_deps(
        DeclareNpmPackageHostMemberDepsOverrides::default(),
    );
    let params = build_declare_npm_package_host_member_params(
        DeclareNpmPackageHostMemberParamsOverrides::default(),
    );
    let settings =
        build_npm_package_host_settings(NpmPackageHostSettingsConstructorParamsOverrides {
            pre_parse_request_ceiling_bytes: Some(8_192_u32),
            alias_evidence_policy: Some(AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity),
            ..NpmPackageHostSettingsConstructorParamsOverrides::default()
        });
    let expected_single_use: BTreeMap<_, _> = PackageHostInputSlot::ALL
        .into_iter()
        .map(|slot| (slot, None))
        .collect();

    // Act
    let result = declare_fn(&deps, params, settings.clone());

    // Assert
    assert!(result.is_ok());
    if let Ok(bundle) = result {
        let decl = bundle.member_declaration();
        assert_eq!(bundle.admitted_settings(), &settings);
        assert_eq!(
            bundle.inner_expectations(),
            &NpmPackageHostInnerExpectations::fixed()
        );
        assert_eq!(decl.identifier(), PackageHostIdentifier::Npm);
        assert_eq!(decl.namespace(), PackageNamespaceIdentifier::Npm);
        assert_eq!(
            decl.authority_scope(),
            PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe
        );
        assert_eq!(
            decl.min_pre_parse_ceiling().max_bytes(),
            MIN_PRE_PARSE_REQUEST_CEILING_BYTES
        );
        assert_eq!(decl.max_pre_parse_ceiling().max_bytes(), 8_192_u32);
        assert_eq!(
            decl.admitted_evidence_policies(),
            &BTreeSet::from([
                AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                AliasEvidencePolicy::SignedStatementOnly,
            ])
        );
        assert_eq!(
            decl.admitted_upstream_availabilities(),
            &BTreeSet::from([
                UpstreamRegistryAvailability::Available,
                UpstreamRegistryAvailability::Outage,
            ])
        );
        assert_eq!(
            decl.accepted_commitment_schemes(),
            &BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])
        );
        assert_eq!(
            decl.accepted_deployment_id_forms(),
            &BTreeSet::from([DeploymentIdFormDescriptor::CanonicalBytes64])
        );
        assert_eq!(
            decl.metadata_store_policy(),
            MetadataStorePolicy::ZeroLocalMetadataStore
        );
        assert_eq!(
            decl.dist_tags_trust(),
            DistTagsTrustClass::BestEffortMutableSourceState
        );
        assert_eq!(decl.declared_single_use_slot_forms(), &expected_single_use);
        assert_eq!(
            decl.output_inheritances(),
            &expected_twelve_output_inheritances()
        );
        assert_eq!(
            decl.cross_slot_relations(),
            &BTreeSet::from(PackageHostCrossSlotRelation::ALL)
        );
        assert_eq!(
            decl.fixed_inner_selections(),
            &BTreeSet::from(NPM_PACKAGE_HOST_INNER_SELECTIONS)
        );
        assert_eq!(
            decl.effect_posture(),
            PackageHostEffectPosture::ReadOnlyNonIrreversible
        );
        assert_eq!(
            decl.crash_repetition(),
            PackageHostCrashRepetition::SafeReadOnlyRepeatable
        );
        assert!(decl.can_raise_post_admission_refusal());
        assert!(!decl.performs_irreversible_effect());
        assert!(!decl.refusal_can_follow_irreversible_effect());
    }
} // declare_member_with_broad_evidence_policy_admits_both_policies

/// Covers: XA-01, PR-02, BRANCH-DECLARE-MEMBER-STRICT-SIGNED-ONLY-POLICY
/// Contract: `declare_npm_package_host_member` with `SignedStatementOnly` restricts `admitted_evidence_policies` strictly to `{SignedStatementOnly}`.
/// Arrange: validated settings configured with `AliasEvidencePolicy::SignedStatementOnly`.
/// Act: call `declare_npm_package_host_member`.
/// Assert: `member_declaration().admitted_evidence_policies()` equals `{AliasEvidencePolicy::SignedStatementOnly}`.
#[test]
fn declare_member_with_strict_policy_admits_signed_only_exclusively() {
    // Arrange
    let deps = build_declare_npm_package_host_member_deps(
        DeclareNpmPackageHostMemberDepsOverrides::default(),
    );
    let params = build_declare_npm_package_host_member_params(
        DeclareNpmPackageHostMemberParamsOverrides::default(),
    );
    let settings =
        build_npm_package_host_settings(NpmPackageHostSettingsConstructorParamsOverrides {
            alias_evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
            ..NpmPackageHostSettingsConstructorParamsOverrides::default()
        });

    // Act
    let result = declare_npm_package_host_member(&deps, params, settings);

    // Assert
    assert!(result.is_ok());
    if let Ok(bundle) = result {
        assert_eq!(
            bundle.member_declaration().admitted_evidence_policies(),
            &BTreeSet::from([AliasEvidencePolicy::SignedStatementOnly])
        );
    }
} // declare_member_with_strict_policy_admits_signed_only_exclusively

/// Covers: XA-01, BRANCH-DECLARE-MEMBER-PORT-DECLARATION-PROPAGATION
/// Contract: upstream `PreParseRequestCeiling::try_new` and `PackageHostMemberDeclaration::try_new` errors propagate unchanged inside `NpmPackageHostDeclarationError::PackageHostDeclaration`.
/// Arrange: valid settings at `pre_parse_request_ceiling_bytes = 512` paired with an out-of-bounds minimum ceiling (`0`) and an inverted minimum ceiling (`1_024`).
/// Act: invoke `build_npm_member_declaration_with_min_ceiling` for both error triggers.
/// Assert: each call returns `Err(NpmPackageHostDeclarationError::PackageHostDeclaration(..))` preserving the exact upstream error variant.
#[test]
fn declare_member_propagates_port_declaration_errors_unchanged() {
    // Arrange
    let settings =
        build_npm_package_host_settings(NpmPackageHostSettingsConstructorParamsOverrides {
            pre_parse_request_ceiling_bytes: Some(512_u32),
            ..NpmPackageHostSettingsConstructorParamsOverrides::default()
        });

    // Act
    let out_of_bounds_result = build_npm_member_declaration_with_min_ceiling(settings.clone(), 0);
    let inverted_range_result = build_npm_member_declaration_with_min_ceiling(settings, 1_024);

    // Assert
    assert_eq!(
        out_of_bounds_result,
        Err(NpmPackageHostDeclarationError::PackageHostDeclaration(
            PackageHostDeclarationError::PreParseCeilingOutOfBounds {
                attempted_bytes: 0,
                min_bytes: MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
                max_bytes: MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
            }
        ))
    );
    assert_eq!(
        inverted_range_result,
        Err(NpmPackageHostDeclarationError::PackageHostDeclaration(
            PackageHostDeclarationError::InvertedDeclarationCeilingRange {
                min_bytes: 1_024,
                max_bytes: 512,
            }
        ))
    );
} // declare_member_propagates_port_declaration_errors_unchanged

/// Covers: XA-02, PR-01, BRANCH-BUNDLE-ACCESSORS-AND-ADMIT-EXECUTION-KEY, BRANCH-BUNDLE-REFUSE-COMPENSATION-OR-FINALIZER-KEY
/// Contract: `NpmPackageHostDeclarationBundle` exposes sealed references and admits `StageExecution` / `InnerFamilyCall` keys while refusing `SagaCompensation` / `SagaFinalizer` keys.
/// Arrange: declaration bundle built via `build_npm_package_host_declaration_bundle` and four `ExecutionStageIdempotencyKey` instances covering all execution scope kinds.
/// Act: borrow bundle accessors and call `admits_execution_key` for each key.
/// Assert: accessors match sealed fields, `StageExecution` and `InnerFamilyCall` return `true`, and `SagaCompensation` and `SagaFinalizer` return `false`.
#[test]
fn bundle_accessors_and_execution_key_admission_match_read_only_posture() {
    // Arrange
    let bundle = build_npm_package_host_declaration_bundle(
        NpmPackageHostDeclarationBundleOverrides::default(),
    );
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let inner_call_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let compensation_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let finalizer_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );

    // Act
    let stage_admitted = bundle.admits_execution_key(&stage_key);
    let inner_call_admitted = bundle.admits_execution_key(&inner_call_key);
    let compensation_admitted = bundle.admits_execution_key(&compensation_key);
    let finalizer_admitted = bundle.admits_execution_key(&finalizer_key);

    // Assert
    assert_eq!(
        bundle.member_declaration().identifier(),
        PackageHostIdentifier::Npm
    );
    assert_eq!(
        bundle.inner_expectations(),
        &NpmPackageHostInnerExpectations::fixed()
    );
    assert_eq!(
        bundle.admitted_settings().member_identifier(),
        PackageHostIdentifier::Npm
    );
    assert!(stage_admitted);
    assert!(inner_call_admitted);
    assert!(!compensation_admitted);
    assert!(!finalizer_admitted);
} // bundle_accessors_and_execution_key_admission_match_read_only_posture
