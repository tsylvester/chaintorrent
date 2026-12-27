//! Unit tests for `RqbitTransportDeclaration::try_new` and `declare_rqbit_transport` in [`super`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
use transport_port::declaration::{
    AdmittedTransportDeclarationParams, AdmittedTransportHolderScopeParams,
    TransportCapabilityField, TransportDeclaration, TransportHolderOperationScope,
    TransportHolderScope, TransportIdentifier, TransportObjectKind, TransportPeerDialPolicy,
};

use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_TOTAL_PEER_CONNECTIONS, MIN_CALL_DEADLINE_MILLIS,
    MIN_PEER_CONNECTIONS_PER_OBJECT, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_TOTAL_PEER_CONNECTIONS,
    RqbitTransportSettingsOverrides, build_rqbit_transport_settings,
};

use super::{
    DeclareRqbitTransportDeps, DeclareRqbitTransportDepsOverrides, DeclareRqbitTransportFn,
    DeclareRqbitTransportParams, DeclareRqbitTransportParamsOverrides,
    DeclareRqbitTransportPayload, RQBIT_ACCEPTED_COMMITMENT_SCHEMES_COUNT,
    RQBIT_ACCEPTED_GEOMETRY_FORMS_COUNT, RQBIT_ACCEPTED_LOCATOR_KINDS_COUNT,
    RQBIT_ACCEPTED_MERKLE_CODECS_COUNT, RQBIT_ACCEPTED_OBJECT_KINDS_COUNT,
    RQBIT_ACCEPTED_PEER_DIAL_POLICIES_COUNT, RQBIT_ACCEPTED_SWARM_CODECS_COUNT,
    RQBIT_REQUIRED_SLOT_RELATIONS_COUNT, RQBIT_SUPPORTED_OPERATIONS_COUNT,
    RQBIT_TRANSPORT_CRASH_REPETITION_POLICY, RQBIT_TRANSPORT_FINALITY_PROFILE,
    RQBIT_TRANSPORT_IDENTIFIER, RQBIT_TRANSPORT_POST_ADMISSION_REFUSAL,
    RQBIT_TRANSPORT_VERIFICATION_AUTHORITY, RqbitDeclarationBoundField, RqbitInnerHashingSelection,
    RqbitTransportDeclaration, RqbitTransportDeclarationConstructorParamsOverrides,
    RqbitTransportDeclarationError, RqbitTransportDeclarationOverrides,
    RqbitTransportDeclarationScopeKind, RqbitTransportInnerFamilyKind,
    build_declare_rqbit_transport_deps, build_declare_rqbit_transport_params,
    build_rqbit_transport_declaration, build_rqbit_transport_declaration_constructor_params,
    declare_rqbit_transport, mock_declare_rqbit_transport,
};

fn full_member_declaration() -> TransportDeclaration {
    declare_rqbit_transport(
        &DeclareRqbitTransportDeps {},
        DeclareRqbitTransportParams {},
        DeclareRqbitTransportPayload::StaticFullCapability,
    )
    .member_declaration()
    .clone()
}

fn translation_only_scope(object_kind: TransportObjectKind) -> TransportHolderScope {
    TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
        operation_scope: TransportHolderOperationScope::TranslationOnly,
        first_object_kind: object_kind,
        additional_object_kinds: BTreeSet::new(),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
    })
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-HOLDER-SCOPED, BRANCH-DECL-TRY-NEW-VALID, BRANCH-DECL-CLOSED-SET-ORDER
/// Contract: declare_rqbit_transport produces exact StaticFullCapability and HolderScoped declarations, try_new accepts valid params, and composite declaration records order deterministically.
/// Arrange: fieldless deps/params, StaticFullCapability payload, HolderScoped payload with TranslationOnly settings, and valid RqbitTransportDeclarationConstructorParams.
/// Act: invoke declare_rqbit_transport, mock_declare_rqbit_transport via DeclareRqbitTransportFn, and RqbitTransportDeclaration::try_new.
/// Assert: member_declaration counts/profiles, holder_scope, declared_inner_families, operational bounds, try_new round-trip, and Ord ordering all match.
#[test]
fn declare_rqbit_transport_and_try_new_valid_paths() {
    // Arrange
    let deps = build_declare_rqbit_transport_deps(DeclareRqbitTransportDepsOverrides::default());
    let params =
        build_declare_rqbit_transport_params(DeclareRqbitTransportParamsOverrides::default());
    let fn_ptr: DeclareRqbitTransportFn = declare_rqbit_transport;
    let mock_fn_ptr: DeclareRqbitTransportFn = mock_declare_rqbit_transport;
    let holder_settings = build_rqbit_transport_settings(RqbitTransportSettingsOverrides {
        holder_scope: Some(translation_only_scope(TransportObjectKind::HeaderSidecar)),
        max_peer_connections_per_object: Some(8),
        max_total_peer_connections: Some(16),
        call_deadline_millis: Some(5_000),
        retry_backoff_ceiling_millis: Some(1_000),
        max_retry_attempts: Some(2),
        ..RqbitTransportSettingsOverrides::default()
    });
    let ctor_params = build_rqbit_transport_declaration_constructor_params(
        RqbitTransportDeclarationConstructorParamsOverrides::default(),
    );

    // Act
    let static_decl = fn_ptr(
        &deps,
        params,
        DeclareRqbitTransportPayload::StaticFullCapability,
    );
    let holder_decl = mock_fn_ptr(
        &deps,
        params,
        DeclareRqbitTransportPayload::HolderScoped(holder_settings.clone()),
    );
    let via_try_new = RqbitTransportDeclaration::try_new(ctor_params);
    let built_decl =
        build_rqbit_transport_declaration(RqbitTransportDeclarationOverrides::default());

    // Assert
    assert_eq!(via_try_new, Ok(static_decl.clone()));
    assert_eq!(built_decl, static_decl);
    assert_eq!(
        static_decl.scope_kind(),
        RqbitTransportDeclarationScopeKind::StaticFullCapability
    );
    assert_eq!(static_decl.member_id(), RQBIT_TRANSPORT_IDENTIFIER);
    assert_eq!(static_decl.member_id(), TransportIdentifier::Rqbit);
    assert_eq!(
        static_decl.declared_inner_families(),
        BTreeSet::from([RqbitTransportInnerFamilyKind::Hashing])
    );
    assert_eq!(
        static_decl.inner_hashing_selection(),
        &RqbitInnerHashingSelection::fixed_v1()
    );

    let md = static_decl.member_declaration();
    assert_eq!(
        md.supported_operations().len(),
        RQBIT_SUPPORTED_OPERATIONS_COUNT
    );
    assert_eq!(
        md.accepted_object_kinds().len(),
        RQBIT_ACCEPTED_OBJECT_KINDS_COUNT
    );
    assert_eq!(
        md.accepted_commitment_schemes().len(),
        RQBIT_ACCEPTED_COMMITMENT_SCHEMES_COUNT
    );
    assert_eq!(
        md.accepted_locator_kinds().len(),
        RQBIT_ACCEPTED_LOCATOR_KINDS_COUNT
    );
    assert!(
        md.accepted_locator_kinds()
            .contains(&SwarmLocatorKind::BitTorrentV1)
    );
    assert_eq!(
        md.accepted_merkle_codecs().len(),
        RQBIT_ACCEPTED_MERKLE_CODECS_COUNT
    );
    assert_eq!(
        md.accepted_swarm_codecs().len(),
        RQBIT_ACCEPTED_SWARM_CODECS_COUNT
    );
    assert_eq!(
        md.accepted_geometry_forms().len(),
        RQBIT_ACCEPTED_GEOMETRY_FORMS_COUNT
    );
    assert_eq!(
        md.accepted_peer_dial_policies().len(),
        RQBIT_ACCEPTED_PEER_DIAL_POLICIES_COUNT
    );
    assert_eq!(
        md.required_slot_relations().len(),
        RQBIT_REQUIRED_SLOT_RELATIONS_COUNT
    );
    assert_eq!(
        md.verification_authority(),
        RQBIT_TRANSPORT_VERIFICATION_AUTHORITY
    );
    assert_eq!(md.finality_profile(), RQBIT_TRANSPORT_FINALITY_PROFILE);
    assert_eq!(
        md.crash_repetition_policy(),
        RQBIT_TRANSPORT_CRASH_REPETITION_POLICY
    );
    assert_eq!(
        md.post_admission_refusal_capability(),
        RQBIT_TRANSPORT_POST_ADMISSION_REFUSAL
    );
    assert_eq!(
        static_decl.max_peer_connections_per_object(),
        MAX_PEER_CONNECTIONS_PER_OBJECT
    );
    assert_eq!(
        static_decl.max_total_peer_connections(),
        MAX_TOTAL_PEER_CONNECTIONS
    );
    assert_eq!(static_decl.call_deadline_millis(), MAX_CALL_DEADLINE_MILLIS);
    assert_eq!(
        static_decl.retry_backoff_ceiling_millis(),
        MAX_RETRY_BACKOFF_CEILING_MILLIS
    );
    assert_eq!(static_decl.max_retry_attempts(), MAX_RETRY_ATTEMPTS);

    assert_eq!(
        holder_decl.scope_kind(),
        RqbitTransportDeclarationScopeKind::HolderScoped
    );
    assert_eq!(
        holder_decl.member_declaration(),
        static_decl.member_declaration()
    );
    assert_eq!(holder_decl.holder_scope(), holder_settings.holder_scope());
    assert_eq!(holder_decl.max_peer_connections_per_object(), 8);
    assert_eq!(holder_decl.max_total_peer_connections(), 16);
    assert_eq!(holder_decl.call_deadline_millis(), 5_000);
    assert_eq!(holder_decl.retry_backoff_ceiling_millis(), 1_000);
    assert_eq!(holder_decl.max_retry_attempts(), 2);
    assert!(static_decl < holder_decl);
    assert!(
        DeclareRqbitTransportPayload::StaticFullCapability
            < DeclareRqbitTransportPayload::HolderScoped(holder_settings)
    );
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECL-TRY-NEW-LOCATOR-OR-CAPABILITY-REFUSED
/// Contract: RqbitTransportDeclaration::try_new refuses MerkleStreamNative on member_declaration or holder_scope and refuses any incomplete static capability set on member_declaration.
/// Arrange: constructor params with MerkleStreamNative in member_declaration, MerkleStreamNative in holder_scope, and each of the six capability fields narrowed by one variant.
/// Act: call RqbitTransportDeclaration::try_new on each invalid fixture.
/// Assert: returns exact UnsupportedLocatorKind or IncompleteCapabilitySet errors.
#[test]
fn try_new_refuses_unsupported_locator_and_incomplete_capabilities() {
    // Arrange
    let base_admitted = AdmittedTransportDeclarationParams {
        identifier: TransportIdentifier::Rqbit,
        first_object_kind: TransportObjectKind::DeploymentCiphertext,
        additional_object_kinds: BTreeSet::from([
            TransportObjectKind::HeaderSidecar,
            TransportObjectKind::RootScopedCiphertext,
        ]),
        first_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        additional_commitment_schemes: BTreeSet::from([CommitmentSchemeId::Blake3Bao1k]),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
        first_merkle_codec: MerkleCodecKind::FieldFrame,
        additional_merkle_codecs: BTreeSet::from([MerkleCodecKind::EvmAbi]),
        first_swarm_codec: SwarmCodecKind::FieldFrame,
        additional_swarm_codecs: BTreeSet::from([SwarmCodecKind::EvmAbi]),
        first_geometry_form: PieceGeometryForm::ALL[0],
        additional_geometry_forms: PieceGeometryForm::ALL.into_iter().collect(),
        first_peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
        additional_peer_dial_policies: BTreeSet::from([
            TransportPeerDialPolicy::GlobalUnicastAdmitted,
        ]),
        verification_authority: RQBIT_TRANSPORT_VERIFICATION_AUTHORITY,
        finality_profile: RQBIT_TRANSPORT_FINALITY_PROFILE,
        crash_repetition_policy: RQBIT_TRANSPORT_CRASH_REPETITION_POLICY,
        post_admission_refusal_capability: RQBIT_TRANSPORT_POST_ADMISSION_REFUSAL,
    };

    let mut native_member = base_admitted.clone();
    native_member
        .additional_locator_kinds
        .insert(SwarmLocatorKind::MerkleStreamNative);
    let native_holder = TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
        operation_scope: TransportHolderOperationScope::TranslationOnly,
        first_object_kind: TransportObjectKind::DeploymentCiphertext,
        additional_object_kinds: BTreeSet::new(),
        first_locator_kind: SwarmLocatorKind::MerkleStreamNative,
        additional_locator_kinds: BTreeSet::new(),
    });

    let mut incomplete_objects = base_admitted.clone();
    incomplete_objects.additional_object_kinds.clear();
    let mut incomplete_schemes = base_admitted.clone();
    incomplete_schemes.additional_commitment_schemes.clear();
    let mut incomplete_merkle = base_admitted.clone();
    incomplete_merkle.additional_merkle_codecs.clear();
    let mut incomplete_swarm = base_admitted.clone();
    incomplete_swarm.additional_swarm_codecs.clear();
    let mut incomplete_geom = base_admitted.clone();
    incomplete_geom.additional_geometry_forms.clear();
    let mut incomplete_dial = base_admitted;
    incomplete_dial.additional_peer_dial_policies.clear();

    // Act
    let r_native_member =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                member_declaration: Some(TransportDeclaration::from_admitted(native_member)),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));
    let r_native_holder =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                scope_kind: Some(RqbitTransportDeclarationScopeKind::HolderScoped),
                holder_scope: Some(native_holder),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));
    let r_objects =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                member_declaration: Some(TransportDeclaration::from_admitted(incomplete_objects)),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));
    let r_schemes =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                member_declaration: Some(TransportDeclaration::from_admitted(incomplete_schemes)),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));
    let r_merkle =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                member_declaration: Some(TransportDeclaration::from_admitted(incomplete_merkle)),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));
    let r_swarm =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                member_declaration: Some(TransportDeclaration::from_admitted(incomplete_swarm)),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));
    let r_geom =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                member_declaration: Some(TransportDeclaration::from_admitted(incomplete_geom)),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));
    let r_dial =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                member_declaration: Some(TransportDeclaration::from_admitted(incomplete_dial)),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));

    // Assert
    assert_eq!(
        r_native_member,
        Err(RqbitTransportDeclarationError::UnsupportedLocatorKind {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
        })
    );
    assert_eq!(
        r_native_holder,
        Err(RqbitTransportDeclarationError::UnsupportedLocatorKind {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
        })
    );
    assert_eq!(
        r_objects,
        Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
            capability_field: TransportCapabilityField::AcceptedObjectKinds,
        })
    );
    assert_eq!(
        r_schemes,
        Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
            capability_field: TransportCapabilityField::AcceptedCommitmentSchemes,
        })
    );
    assert_eq!(
        r_merkle,
        Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
            capability_field: TransportCapabilityField::AcceptedMerkleCodecs,
        })
    );
    assert_eq!(
        r_swarm,
        Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
            capability_field: TransportCapabilityField::AcceptedSwarmCodecs,
        })
    );
    assert_eq!(
        r_geom,
        Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
            capability_field: TransportCapabilityField::AcceptedGeometryForms,
        })
    );
    assert_eq!(
        r_dial,
        Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
            capability_field: TransportCapabilityField::AcceptedPeerDialPolicies,
        })
    );
}

/// Covers: SW-06@v2, BRANCH-DECL-TRY-NEW-BOUNDS-OR-SCOPE-REFUSED
/// Contract: RqbitTransportDeclaration::try_new refuses every out-of-range operational bound, cross-field ordering inversion, and StaticFullCapability scope/bound mismatch.
/// Arrange: HolderScoped params violating each bound and ordering invariant, plus StaticFullCapability params with a narrowed holder_scope or narrowed bound.
/// Act: invoke RqbitTransportDeclaration::try_new on each invalid fixture.
/// Assert: returns exact BoundViolation or ScopeSettingsMismatch errors.
#[test]
fn try_new_refuses_bound_violations_and_static_scope_mismatch() {
    // Arrange
    let holder_base = RqbitTransportDeclarationConstructorParamsOverrides {
        scope_kind: Some(RqbitTransportDeclarationScopeKind::HolderScoped),
        member_declaration: Some(full_member_declaration()),
        ..RqbitTransportDeclarationConstructorParamsOverrides::default()
    };

    // Act
    let r_per_obj_low =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                max_peer_connections_per_object: Some(0),
                ..holder_base.clone()
            },
        ));
    let r_per_obj_high =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                max_peer_connections_per_object: Some(MAX_PEER_CONNECTIONS_PER_OBJECT + 1),
                ..holder_base.clone()
            },
        ));
    let r_total_low =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                max_total_peer_connections: Some(0),
                ..holder_base.clone()
            },
        ));
    let r_total_high =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                max_total_peer_connections: Some(MAX_TOTAL_PEER_CONNECTIONS + 1),
                ..holder_base.clone()
            },
        ));
    let r_peer_order =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                max_peer_connections_per_object: Some(64),
                max_total_peer_connections: Some(32),
                ..holder_base.clone()
            },
        ));
    let r_deadline_low =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS - 1),
                ..holder_base.clone()
            },
        ));
    let r_deadline_high =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS + 1),
                ..holder_base.clone()
            },
        ));
    let r_backoff_low =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                retry_backoff_ceiling_millis: Some(MIN_RETRY_BACKOFF_CEILING_MILLIS - 1),
                ..holder_base.clone()
            },
        ));
    let r_backoff_high =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                retry_backoff_ceiling_millis: Some(MAX_RETRY_BACKOFF_CEILING_MILLIS + 1),
                ..holder_base.clone()
            },
        ));
    let r_backoff_order =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                call_deadline_millis: Some(2_000),
                retry_backoff_ceiling_millis: Some(3_000),
                ..holder_base.clone()
            },
        ));
    let r_retries_high =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                max_retry_attempts: Some(MAX_RETRY_ATTEMPTS + 1),
                ..holder_base
            },
        ));
    let r_static_scope_narrowed =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                scope_kind: Some(RqbitTransportDeclarationScopeKind::StaticFullCapability),
                holder_scope: Some(translation_only_scope(
                    TransportObjectKind::DeploymentCiphertext,
                )),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));
    let r_static_bound_narrowed =
        RqbitTransportDeclaration::try_new(build_rqbit_transport_declaration_constructor_params(
            RqbitTransportDeclarationConstructorParamsOverrides {
                scope_kind: Some(RqbitTransportDeclarationScopeKind::StaticFullCapability),
                max_retry_attempts: Some(MAX_RETRY_ATTEMPTS - 1),
                ..RqbitTransportDeclarationConstructorParamsOverrides::default()
            },
        ));

    // Assert
    assert_eq!(
        r_per_obj_low,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::PerObjectPeerLimit,
            actual: 0,
            limit: u64::from(MIN_PEER_CONNECTIONS_PER_OBJECT),
        })
    );
    assert_eq!(
        r_per_obj_high,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::PerObjectPeerLimit,
            actual: u64::from(MAX_PEER_CONNECTIONS_PER_OBJECT + 1),
            limit: u64::from(MAX_PEER_CONNECTIONS_PER_OBJECT),
        })
    );
    assert_eq!(
        r_total_low,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::TotalPeerLimit,
            actual: 0,
            limit: u64::from(MIN_TOTAL_PEER_CONNECTIONS),
        })
    );
    assert_eq!(
        r_total_high,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::TotalPeerLimit,
            actual: u64::from(MAX_TOTAL_PEER_CONNECTIONS + 1),
            limit: u64::from(MAX_TOTAL_PEER_CONNECTIONS),
        })
    );
    assert_eq!(
        r_peer_order,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::PeerLimitOrdering,
            actual: 32,
            limit: 64,
        })
    );
    assert_eq!(
        r_deadline_low,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::CallDeadline,
            actual: MIN_CALL_DEADLINE_MILLIS - 1,
            limit: MIN_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        r_deadline_high,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::CallDeadline,
            actual: MAX_CALL_DEADLINE_MILLIS + 1,
            limit: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        r_backoff_low,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::RetryBackoffCeiling,
            actual: MIN_RETRY_BACKOFF_CEILING_MILLIS - 1,
            limit: MIN_RETRY_BACKOFF_CEILING_MILLIS,
        })
    );
    assert_eq!(
        r_backoff_high,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::RetryBackoffCeiling,
            actual: MAX_RETRY_BACKOFF_CEILING_MILLIS + 1,
            limit: MAX_RETRY_BACKOFF_CEILING_MILLIS,
        })
    );
    assert_eq!(
        r_backoff_order,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::BackoffDeadlineOrdering,
            actual: 3_000,
            limit: 2_000,
        })
    );
    assert_eq!(
        r_retries_high,
        Err(RqbitTransportDeclarationError::BoundViolation {
            field: RqbitDeclarationBoundField::RetryAttempts,
            actual: u64::from(MAX_RETRY_ATTEMPTS + 1),
            limit: u64::from(MAX_RETRY_ATTEMPTS),
        })
    );
    assert_eq!(
        r_static_scope_narrowed,
        Err(RqbitTransportDeclarationError::ScopeSettingsMismatch {
            scope_kind: RqbitTransportDeclarationScopeKind::StaticFullCapability,
        })
    );
    assert_eq!(
        r_static_bound_narrowed,
        Err(RqbitTransportDeclarationError::ScopeSettingsMismatch {
            scope_kind: RqbitTransportDeclarationScopeKind::StaticFullCapability,
        })
    );
}
