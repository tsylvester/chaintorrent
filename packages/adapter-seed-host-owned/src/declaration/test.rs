//! Unit tests for static member declaration, commitment-scheme hashing mapping, inner-family selections, error surface, and closed-set ordering in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as _;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use filesystem_port::declaration::{
    ContentShardingLayout, FilesystemHolderScope, FilesystemIdentifier,
};
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::declaration::{IdempotencyRecordTableKind, IdempotencyStoreIdentifier};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
use seed_host_port::declaration::{
    SeedHostAuthorityScopeOverrides, SeedHostCapacityQuotaOverrides,
    SeedHostCrashRepetitionBehavior, SeedHostCustodyAuditStatus,
    SeedHostDeclarationConstructorParamsOverrides, SeedHostDeclarationError,
    SeedHostFinalityDeclarationConstructorParamsOverrides, SeedHostHoldingKind, SeedHostIdentifier,
    SeedHostInnerFamilyKind, SeedHostOperationKind, SeedHostQuotaMode,
    build_seed_host_authority_scope, build_seed_host_capacity_quota,
    build_seed_host_declaration_constructor_params,
    build_seed_host_finality_declaration_constructor_params,
};
use storage_port::declaration::{
    STORAGE_PRESENCE_NONCE_BYTES, StorageBudgetDomain, StorageIdentifier, StorageRootIdentifier,
    StorageSchemaVersion, StorageTableId,
};
use transport_port::declaration::{
    TransportIdentifier, TransportObjectKind, TransportOperationKind,
    TransportPieceVerificationAuthority,
};

use crate::settings::{OwnedSeedHostSettingsOverrides, build_owned_seed_host_settings};

use super::{
    DeclareOwnedSeedHostDepsOverrides, DeclareOwnedSeedHostFn, DeclareOwnedSeedHostParamsOverrides,
    DeclareOwnedSeedHostPayloadOverrides, OWNED_SEED_HOST_ADMITTED_FINALITY_MODES,
    OWNED_SEED_HOST_DECLARED_INNER_FAMILIES, OWNED_SEED_HOST_IDEMPOTENCY_SCOPES,
    OWNED_SEED_HOST_PRESENCE_NONCE_BYTES, OwnedSeedHostDeclarationBundleOverrides,
    OwnedSeedHostDeclarationError, OwnedSeedHostInnerSelectionsOverrides,
    assemble_owned_seed_host_declaration, build_declare_owned_seed_host_deps,
    build_declare_owned_seed_host_params, build_declare_owned_seed_host_payload,
    build_owned_seed_host_declaration_bundle, build_owned_seed_host_inner_selections,
    declare_owned_seed_host, hashing_identifier_for_commitment_scheme,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-03@v2, BRANCH-HASHING-SCHEME-CT-MERKLE, BRANCH-HASHING-SCHEME-BLAKE3-BAO
/// Contract: hashing_identifier_for_commitment_scheme maps CtMerkle512_4kV1 to CtMerkle and Blake3Bao1k to Blake3Bao via an exhaustive match.
/// Arrange: both closed CommitmentSchemeId variants.
/// Act: evaluate hashing_identifier_for_commitment_scheme on each variant.
/// Assert: CtMerkle512_4kV1 maps to HashingIdentifier::CtMerkle and Blake3Bao1k maps to HashingIdentifier::Blake3Bao.
#[test]
fn hashing_identifier_for_commitment_scheme_maps_every_closed_scheme() {
    // Arrange
    let ct_scheme = CommitmentSchemeId::CtMerkle512_4kV1;
    let bao_scheme = CommitmentSchemeId::Blake3Bao1k;

    // Act
    let ct_member = hashing_identifier_for_commitment_scheme(ct_scheme);
    let bao_member = hashing_identifier_for_commitment_scheme(bao_scheme);

    // Assert
    assert_eq!(ct_member, HashingIdentifier::CtMerkle);
    assert_eq!(bao_member, HashingIdentifier::Blake3Bao);
} // hashing_identifier_for_commitment_scheme_maps_every_closed_scheme

/// Covers: SW-03@v2, SW-05@v2, SW-07, PR-05, BRANCH-DECLARE-OWNED-SEED-HOST-SUCCESS
/// Contract: declare_owned_seed_host produces the static Owned SeedHostDeclaration, isolated ciphertext-store inner selections, LocalOutboard audit status, archive visibility from InspectArchive admission, and non-evictable Obligated invariant.
/// Arrange: valid DeclareOwnedSeedHostDeps, DeclareOwnedSeedHostParams, and DeclareOwnedSeedHostPayload backed by full-scope OwnedSeedHostSettings.
/// Act: invoke declare_owned_seed_host through its DeclareOwnedSeedHostFn function-pointer signature.
/// Assert: returned Ok bundle matches every static declaration field, inner-family selection, ciphertext-store isolation bound, and metadata flag.
#[test]
fn declare_owned_seed_host_constructs_static_declaration_and_inner_selections() {
    // Arrange
    let deps = build_declare_owned_seed_host_deps(DeclareOwnedSeedHostDepsOverrides::default());
    let params =
        build_declare_owned_seed_host_params(DeclareOwnedSeedHostParamsOverrides::default());
    let payload =
        build_declare_owned_seed_host_payload(DeclareOwnedSeedHostPayloadOverrides::default());
    let expected_scope = payload.settings.authority_scope().clone();
    let entrypoint: DeclareOwnedSeedHostFn = declare_owned_seed_host;

    // Act
    let result = entrypoint(&deps, params, payload);

    // Assert
    assert_eq!(
        OWNED_SEED_HOST_PRESENCE_NONCE_BYTES,
        STORAGE_PRESENCE_NONCE_BYTES
    );
    let bundle = match result {
        Ok(bundle) => bundle,
        Err(err) => panic!("expected Ok declaration bundle, got Err({err})"),
    };
    let declaration = bundle.declaration();
    assert_eq!(declaration.member_id(), SeedHostIdentifier::Owned);
    assert!(!declaration.member_id().is_delegated());
    assert_eq!(declaration.authority_scope(), &expected_scope);
    assert_eq!(
        declaration.accepted_merkle_codecs(),
        &MerkleCodecKind::ALL.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        declaration.accepted_swarm_codecs(),
        &SwarmCodecKind::ALL.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        declaration.accepted_locator_kinds(),
        &SwarmLocatorKind::ALL.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        declaration.accepted_piece_geometry_forms(),
        &PieceGeometryForm::ALL.into_iter().collect::<BTreeSet<_>>()
    );
    let expected_ticket_forms = BTreeSet::from([
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: OWNED_SEED_HOST_PRESENCE_NONCE_BYTES,
        },
    ]);
    assert_eq!(
        declaration.admitted_single_use_ticket_forms(),
        &expected_ticket_forms
    );
    assert!(!declaration.requires_delegated_custody_challenge());
    assert_eq!(
        declaration.declared_inner_families(),
        &OWNED_SEED_HOST_DECLARED_INNER_FAMILIES
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert!(
        !declaration
            .declared_inner_families()
            .contains(&SeedHostInnerFamilyKind::Entropy)
    );
    assert_eq!(
        declaration.finality().admitted_custody_finality_modes(),
        &OWNED_SEED_HOST_ADMITTED_FINALITY_MODES
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        declaration.finality().crash_repetition(),
        SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity
    );
    assert!(declaration.finality().can_refuse_after_admission());
    assert!(!declaration.finality().can_refuse_after_own_effect());

    let inner = bundle.inner_selections();
    assert_eq!(inner.filesystem_member(), FilesystemIdentifier::Os);
    assert_eq!(
        inner.filesystem_holder_scope(),
        FilesystemHolderScope::CiphertextStore
    );
    assert_eq!(
        inner.filesystem_sharding_layout(),
        ContentShardingLayout::SinglePrefixTier
    );
    assert_eq!(inner.storage_member(), StorageIdentifier::Redb);
    assert_eq!(inner.storage_root(), StorageRootIdentifier::OwnedCiphertext);
    assert_eq!(
        inner.storage_budget_domain(),
        StorageBudgetDomain::CiphertextStore
    );
    assert_eq!(inner.storage_table(), StorageTableId::CiphertextIndex);
    assert_eq!(inner.storage_schema_version(), StorageSchemaVersion::V1);
    assert_eq!(inner.transport_member(), TransportIdentifier::Rqbit);
    assert_eq!(
        inner.transport_object_kinds(),
        &TransportObjectKind::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        inner.transport_operations(),
        &TransportOperationKind::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        inner.transport_verification_authority(),
        TransportPieceVerificationAuthority::StreamingMerkleRootOnly
    );
    assert_eq!(
        inner.hashing_scheme_bindings(),
        &BTreeMap::from([
            (
                CommitmentSchemeId::CtMerkle512_4kV1,
                HashingIdentifier::CtMerkle,
            ),
            (
                CommitmentSchemeId::Blake3Bao1k,
                HashingIdentifier::Blake3Bao,
            ),
        ])
    );
    assert_eq!(
        inner.idempotency_store_member(),
        IdempotencyStoreIdentifier::Redb
    );
    assert_eq!(
        inner.idempotency_record_table(),
        IdempotencyRecordTableKind::StageLeasesAndOutcomes
    );
    assert_eq!(
        inner.idempotency_stage_scopes(),
        &OWNED_SEED_HOST_IDEMPOTENCY_SCOPES
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert!(
        !inner
            .idempotency_stage_scopes()
            .contains(&IdempotencyScopeKind::SagaRun)
    );
    assert_eq!(
        inner.settlement_outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );

    assert_eq!(
        bundle.local_audit_status(),
        SeedHostCustodyAuditStatus::LocalOutboard
    );
    assert!(bundle.archive_visibility_supported());
    assert!(bundle.obligated_holdings_non_evictable());
    assert!(!SeedHostHoldingKind::Obligated.admits_eviction());
} // declare_owned_seed_host_constructs_static_declaration_and_inner_selections

/// Covers: SW-03@v2, SW-07, PR-05, BRANCH-DECLARE-OWNED-SEED-HOST-SUCCESS, BRANCH-BUNDLE-HASHING-MEMBER-ADMITTED, BRANCH-BUNDLE-HASHING-MEMBER-UNADMITTED
/// Contract: declare_owned_seed_host narrows hashing_scheme_bindings and archive_visibility_supported strictly to the holder's authority_scope, so hashing_member_for_scheme returns Some for admitted schemes and None for unadmitted schemes.
/// Arrange: OwnedSeedHostSettings narrowed to PinCustody only (omitting InspectArchive) and CtMerkle512_4kV1 only (omitting Blake3Bao1k).
/// Act: invoke declare_owned_seed_host and query hashing_member_for_scheme for both CommitmentSchemeId variants.
/// Assert: archive_visibility_supported is false, CtMerkle512_4kV1 resolves to Some(HashingIdentifier::CtMerkle), and Blake3Bao1k resolves to None.
#[test]
fn declare_owned_seed_host_narrows_hashing_bindings_and_archive_visibility_to_authority_scope() {
    // Arrange
    let narrowed_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_operations: Some(BTreeSet::from([SeedHostOperationKind::PinCustody])),
        admitted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        max_capacity_quota: Some(build_seed_host_capacity_quota(
            SeedHostCapacityQuotaOverrides {
                mode: Some(SeedHostQuotaMode::Unbounded),
                max_bytes: Some(None),
            },
        )),
        ..SeedHostAuthorityScopeOverrides::default()
    });
    let settings = build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides {
        holder_authority_scope: Some(narrowed_scope),
        ..OwnedSeedHostSettingsOverrides::default()
    });
    let deps = build_declare_owned_seed_host_deps(DeclareOwnedSeedHostDepsOverrides::default());
    let params =
        build_declare_owned_seed_host_params(DeclareOwnedSeedHostParamsOverrides::default());
    let payload = build_declare_owned_seed_host_payload(DeclareOwnedSeedHostPayloadOverrides {
        settings: Some(settings),
    });

    // Act
    let bundle = match declare_owned_seed_host(&deps, params, payload) {
        Ok(bundle) => bundle,
        Err(err) => panic!("expected Ok narrowed declaration bundle, got Err({err})"),
    };
    let admitted = bundle.hashing_member_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1);
    let unadmitted = bundle.hashing_member_for_scheme(CommitmentSchemeId::Blake3Bao1k);

    // Assert
    assert!(!bundle.archive_visibility_supported());
    assert_eq!(admitted, Some(HashingIdentifier::CtMerkle));
    assert_eq!(unadmitted, None);
    assert_eq!(bundle.inner_selections().hashing_scheme_bindings().len(), 1);
} // declare_owned_seed_host_narrows_hashing_bindings_and_archive_visibility_to_authority_scope

/// Covers: SW-07, BRANCH-DECLARE-OWNED-SEED-HOST-REFUSED
/// Contract: when SeedHostFinalityDeclaration::try_new or SeedHostDeclaration::try_new refuses, the upstream SeedHostDeclarationError is propagated unchanged inside OwnedSeedHostDeclarationError::SeedHostDeclaration.
/// Arrange: invalid SeedHostFinalityDeclarationConstructorParams (empty finality modes) and invalid SeedHostDeclarationConstructorParams (empty accepted Merkle codecs).
/// Act: invoke assemble_owned_seed_host_declaration for both invalid parameter sets.
/// Assert: both return exact whole-error Err(OwnedSeedHostDeclarationError::SeedHostDeclaration(expected_inner)).
#[test]
fn assemble_owned_seed_host_declaration_propagates_upstream_refusals_unchanged() {
    // Arrange
    let invalid_finality_params = build_seed_host_finality_declaration_constructor_params(
        SeedHostFinalityDeclarationConstructorParamsOverrides {
            admitted_custody_finality_modes: Some(BTreeSet::new()),
            ..SeedHostFinalityDeclarationConstructorParamsOverrides::default()
        },
    );
    let valid_finality_params = build_seed_host_finality_declaration_constructor_params(
        SeedHostFinalityDeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let finality_refusal =
        assemble_owned_seed_host_declaration(invalid_finality_params, |finality| {
            build_seed_host_declaration_constructor_params(
                SeedHostDeclarationConstructorParamsOverrides {
                    finality: Some(finality),
                    ..SeedHostDeclarationConstructorParamsOverrides::default()
                },
            )
        });
    let declaration_refusal =
        assemble_owned_seed_host_declaration(valid_finality_params, |finality| {
            build_seed_host_declaration_constructor_params(
                SeedHostDeclarationConstructorParamsOverrides {
                    accepted_merkle_codecs: Some(BTreeSet::new()),
                    finality: Some(finality),
                    ..SeedHostDeclarationConstructorParamsOverrides::default()
                },
            )
        });

    // Assert
    assert_eq!(
        finality_refusal,
        Err(OwnedSeedHostDeclarationError::SeedHostDeclaration(
            SeedHostDeclarationError::EmptyAdmittedFinalityModes
        ))
    );
    assert_eq!(
        declaration_refusal,
        Err(OwnedSeedHostDeclarationError::SeedHostDeclaration(
            SeedHostDeclarationError::EmptyAcceptedMerkleCodecs
        ))
    );
} // assemble_owned_seed_host_declaration_propagates_upstream_refusals_unchanged

/// Covers: SW-07, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: OwnedSeedHostDeclarationError is Send + Sync + 'static, renders a secret-free diagnostic prefix delegating to inner Display, and exposes the inner SeedHostDeclarationError via std::error::Error::source.
/// Arrange: OwnedSeedHostDeclarationError::SeedHostDeclaration wrapping SeedHostDeclarationError::EmptyAcceptedMerkleCodecs.
/// Act: assert Send + Sync + 'static, format via Display, and downcast std::error::Error::source.
/// Assert: Display contains the diagnostic prefix and inner Display text, and Error::source downcasts to the exact inner SeedHostDeclarationError.
#[test]
fn declaration_error_display_and_source_preserve_inner_error() {
    // Arrange
    assert_send_sync_static::<OwnedSeedHostDeclarationError>();
    let inner = SeedHostDeclarationError::EmptyAcceptedMerkleCodecs;
    let error = OwnedSeedHostDeclarationError::SeedHostDeclaration(inner.clone());

    // Act
    let rendered = error.to_string();
    let source = error.source();

    // Assert
    assert!(rendered.contains("owned seed-host declaration refused"));
    assert!(rendered.contains(&inner.to_string()));
    assert_eq!(
        source.and_then(|err| err.downcast_ref::<SeedHostDeclarationError>()),
        Some(&inner)
    );
} // declaration_error_display_and_source_preserve_inner_error

/// Covers: SW-03@v2, SW-05@v2, SW-07, BRANCH-CLOSED-SET-ORDER
/// Contract: static closed-set slices are strictly ascending in Ord and wire_code/tag order, and OwnedSeedHostInnerSelections and OwnedSeedHostDeclarationBundle order deterministically in Ord and BTreeSet.
/// Arrange: the three static closed-set slices plus distinct built OwnedSeedHostInnerSelections and OwnedSeedHostDeclarationBundle instances.
/// Act: inspect adjacent slice pairs and insert pairs of selections and bundles into BTreeSet.
/// Assert: every adjacent slice pair is strictly ascending under Ord and wire_code/tag, and BTreeSet stores both selections and bundles deterministically in ascending order.
#[test]
fn static_closed_sets_and_declaration_bundles_are_strictly_and_deterministically_ordered() {
    // Arrange
    let inner_single_scheme =
        build_owned_seed_host_inner_selections(OwnedSeedHostInnerSelectionsOverrides {
            hashing_scheme_bindings: Some(BTreeMap::from([(
                CommitmentSchemeId::CtMerkle512_4kV1,
                HashingIdentifier::CtMerkle,
            )])),
            ..OwnedSeedHostInnerSelectionsOverrides::default()
        });
    let inner_both_schemes =
        build_owned_seed_host_inner_selections(OwnedSeedHostInnerSelectionsOverrides::default());
    let bundle_without_archive =
        build_owned_seed_host_declaration_bundle(OwnedSeedHostDeclarationBundleOverrides {
            archive_visibility_supported: Some(false),
            ..OwnedSeedHostDeclarationBundleOverrides::default()
        });
    let bundle_with_archive =
        build_owned_seed_host_declaration_bundle(OwnedSeedHostDeclarationBundleOverrides {
            archive_visibility_supported: Some(true),
            ..OwnedSeedHostDeclarationBundleOverrides::default()
        });

    // Act
    let inner_set = BTreeSet::from([inner_both_schemes.clone(), inner_single_scheme.clone()]);
    let bundle_set = BTreeSet::from([bundle_with_archive.clone(), bundle_without_archive.clone()]);

    // Assert
    for pair in OWNED_SEED_HOST_DECLARED_INNER_FAMILIES.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in OWNED_SEED_HOST_ADMITTED_FINALITY_MODES.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in OWNED_SEED_HOST_IDEMPOTENCY_SCOPES.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].tag() < pair[1].tag());
    }
    assert!(inner_single_scheme < inner_both_schemes);
    assert_eq!(inner_set.len(), 2);
    assert_eq!(inner_set.first(), Some(&inner_single_scheme));
    assert!(bundle_without_archive < bundle_with_archive);
    assert_eq!(bundle_set.len(), 2);
    assert_eq!(bundle_set.first(), Some(&bundle_without_archive));
} // static_closed_sets_and_declaration_bundles_are_strictly_and_deterministically_ordered
