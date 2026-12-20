//! Unit tests covering static member declarations and secret-free `Display` / `Error::source` formatting in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::{
    HostArchitectureIdentifier, MAX_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_MILLIS, MAX_STORE_ROOT_PATH_BYTES, MIN_DISCOVERY_DEADLINE_MILLIS,
    MIN_RETRY_BACKOFF_MILLIS, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind,
    PlatformPathsDeclarationDomain, PlatformPathsDeclarationError, PlatformPathsIdentifier,
    PlatformPathsIrreversibilityMode, PlatformPathsMemberDeclaration,
    PlatformPathsMemberDeclarationConstructorParamsOverrides, PlatformPathsSlotRelation,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootKind,
    StoreRootPathByteLimitConstructorParamsOverrides,
    ValidatedPlatformPathsMemberDeclarationParamsOverrides,
    build_platform_paths_member_declaration_constructor_params, build_store_root_path_byte_limit,
    build_validated_platform_paths_member_declaration_params,
};

/// Covers: SI-03, SI-05, ST-02, BRANCH-MEMBER-DECL-FROM-VALIDATED, BRANCH-MEMBER-DECL-VALID
/// Contract: PlatformPathsMemberDeclaration::from_validated and try_new construct equal validated declarations exposing all accessors plus max_supported_path_bytes_u16.
/// Arrange: ValidatedPlatformPathsMemberDeclarationParams and matching PlatformPathsMemberDeclarationConstructorParams for Windows with distinct primary and additional items in each set plus a non-empty retryable_transient_failures set.
/// Act: construct PlatformPathsMemberDeclaration via from_validated and via try_new and query every accessor.
/// Assert: both declarations are equal, merge every primary and additional set entry, include all four PlatformPathsSlotRelation::ALL invariants, preserve retryable_transient_failures, fix read-only leaf-adapter flags, and expose exact member, path_syntax, sets, byte limit, and u16 ceiling.
#[test]
fn member_declaration_from_validated_and_try_new_agree_and_expose_all_accessors() {
    // Arrange
    let limit =
        build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(260),
        });
    let expected_transient_failures: BTreeSet<PlatformPathsTransientFailureClass> =
        [PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy]
            .into_iter()
            .collect();
    let validated_params = build_validated_platform_paths_member_declaration_params(
        ValidatedPlatformPathsMemberDeclarationParamsOverrides {
            member: Some(PlatformPathsIdentifier::Windows),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            primary_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            additional_principal_forms: Some(
                [PrincipalIdFormDescriptor::EvmBytes20]
                    .into_iter()
                    .collect(),
            ),
            primary_architecture: Some(HostArchitectureIdentifier::Aarch64),
            additional_architectures: Some(
                [HostArchitectureIdentifier::X86_64].into_iter().collect(),
            ),
            primary_permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            additional_permission_scopes: Some(
                [PrincipalPermissionScope::HolderUserExclusive]
                    .into_iter()
                    .collect(),
            ),
            max_supported_path_bytes: Some(limit),
            primary_execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            additional_execution_scopes: Some(
                [ExecutionIdempotencyScopeKind::StageExecution]
                    .into_iter()
                    .collect(),
            ),
            retryable_transient_failures: Some(expected_transient_failures.clone()),
        },
    );
    let expected_principals: BTreeSet<PrincipalIdFormDescriptor> = [
        PrincipalIdFormDescriptor::EvmBytes20,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    ]
    .into_iter()
    .collect();
    let expected_archs: BTreeSet<HostArchitectureIdentifier> = [
        HostArchitectureIdentifier::X86_64,
        HostArchitectureIdentifier::Aarch64,
    ]
    .into_iter()
    .collect();
    let expected_perms: BTreeSet<PrincipalPermissionScope> = [
        PrincipalPermissionScope::HolderUserExclusive,
        PrincipalPermissionScope::ServicePrincipalExclusive,
    ]
    .into_iter()
    .collect();
    let expected_execs: BTreeSet<ExecutionIdempotencyScopeKind> = [
        ExecutionIdempotencyScopeKind::StageExecution,
        ExecutionIdempotencyScopeKind::InnerFamilyCall,
    ]
    .into_iter()
    .collect();
    let expected_relations: BTreeSet<PlatformPathsSlotRelation> =
        PlatformPathsSlotRelation::ALL.into_iter().collect();
    let raw_params = build_platform_paths_member_declaration_constructor_params(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Windows),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            accepted_principal_forms: Some(expected_principals.clone()),
            supported_architectures: Some(expected_archs.clone()),
            supported_permission_scopes: Some(expected_perms.clone()),
            max_supported_path_bytes: Some(260),
            admitted_execution_scopes: Some(expected_execs.clone()),
            retryable_transient_failures: Some(expected_transient_failures.clone()),
            ..Default::default()
        },
    );

    // Act
    let from_validated = PlatformPathsMemberDeclaration::from_validated(validated_params);
    let from_try_new =
        PlatformPathsMemberDeclaration::try_new(raw_params).expect("valid member declaration");

    // Assert
    assert_eq!(from_validated, from_try_new);
    assert_eq!(from_validated.member(), PlatformPathsIdentifier::Windows);
    assert_eq!(
        from_validated.path_syntax(),
        PathSyntaxKind::WindowsAbsolute
    );
    assert_eq!(
        from_validated.accepted_principal_forms(),
        &expected_principals
    );
    assert_eq!(from_validated.supported_architectures(), &expected_archs);
    assert_eq!(
        from_validated.supported_permission_scopes(),
        &expected_perms
    );
    assert_eq!(from_validated.max_supported_path_bytes(), limit);
    assert_eq!(from_validated.max_supported_path_bytes_u16(), 260);
    assert_eq!(
        from_validated.required_slot_relations(),
        &expected_relations
    );
    assert_eq!(from_validated.admitted_execution_scopes(), &expected_execs);
    assert_eq!(
        from_validated.retryable_transient_failures(),
        &expected_transient_failures
    );
    assert_eq!(
        from_validated.irreversibility_mode(),
        PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly
    );
    assert!(from_validated.crash_repetition_safe());
    assert!(from_validated.can_raise_post_admission_refusal());
    assert!(!from_validated.can_refuse_after_own_effect());
    assert!(!from_validated.has_inner_family_selections());
} // member_declaration_from_validated_and_try_new_agree_and_expose_all_accessors

/// Covers: SI-03, SI-05, ST-02, BRANCH-MEMBER-DECL-EMPTY-PRINCIPAL-FORMS, BRANCH-MEMBER-DECL-EMPTY-ARCHITECTURES, BRANCH-MEMBER-DECL-EMPTY-PERMISSION-SCOPES, BRANCH-MEMBER-DECL-PATH-BYTES-OUT-OF-BOUNDS, BRANCH-MEMBER-DECL-MISSING-SLOT-RELATION, BRANCH-MEMBER-DECL-EMPTY-EXECUTION-SCOPES, BRANCH-MEMBER-DECL-NON-CRASH-SAFE, BRANCH-MEMBER-DECL-MISSING-POST-ADMISSION-REFUSAL, BRANCH-MEMBER-DECL-FORBIDDEN-POST-EFFECT-REFUSAL, BRANCH-MEMBER-DECL-FORBIDDEN-INNER-SELECTION
/// Contract: PlatformPathsMemberDeclaration::try_new refuses every empty required set, out-of-range byte ceiling, missing slot relation in canonical order, and invalid read-only leaf-adapter flag.
/// Arrange: ten single-defect PlatformPathsMemberDeclarationConstructorParams variants covering each refusal branch in order.
/// Act: invoke PlatformPathsMemberDeclaration::try_new on each defective input.
/// Assert: every defective input returns its exact expected PlatformPathsDeclarationError variant.
#[test]
fn member_declaration_try_new_refuses_every_invalid_set_bound_and_flag() {
    // Arrange
    let mut incomplete_relations: BTreeSet<PlatformPathsSlotRelation> =
        PlatformPathsSlotRelation::ALL.into_iter().collect();
    incomplete_relations
        .remove(&PlatformPathsSlotRelation::PermissionScopeEnforcedAcrossAllSixRoots);
    incomplete_relations
        .remove(&PlatformPathsSlotRelation::AllSixStoreRootsDistinctAndNonCoincident);

    let below_min = MIN_STORE_ROOT_PATH_BYTES
        .checked_sub(1_u16)
        .expect("below-min path byte limit");
    let cases = [
        (
            "BRANCH-MEMBER-DECL-EMPTY-PRINCIPAL-FORMS",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    accepted_principal_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::EmptyAcceptedPrincipalForms,
        ),
        (
            "BRANCH-MEMBER-DECL-EMPTY-ARCHITECTURES",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    supported_architectures: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::EmptySupportedArchitectures,
        ),
        (
            "BRANCH-MEMBER-DECL-EMPTY-PERMISSION-SCOPES",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    supported_permission_scopes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::EmptySupportedPermissionScopes,
        ),
        (
            "BRANCH-MEMBER-DECL-PATH-BYTES-OUT-OF-BOUNDS",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    max_supported_path_bytes: Some(below_min),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::PathBytesOutOfBounds {
                max_path_bytes: below_min,
                min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                max_allowed: MAX_STORE_ROOT_PATH_BYTES,
            },
        ),
        (
            "BRANCH-MEMBER-DECL-MISSING-SLOT-RELATION",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    required_slot_relations: Some(incomplete_relations),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::IncompleteRequiredSlotRelations {
                missing_relation:
                    PlatformPathsSlotRelation::PermissionScopeEnforcedAcrossAllSixRoots,
            },
        ),
        (
            "BRANCH-MEMBER-DECL-EMPTY-EXECUTION-SCOPES",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    admitted_execution_scopes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::EmptyAdmittedExecutionScopes,
        ),
        (
            "BRANCH-MEMBER-DECL-NON-CRASH-SAFE",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    crash_repetition_safe: Some(false),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::NonCrashSafeReadOnlyDeclaration,
        ),
        (
            "BRANCH-MEMBER-DECL-MISSING-POST-ADMISSION-REFUSAL",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    can_raise_post_admission_refusal: Some(false),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::PostAdmissionRefusalMustBeDeclared,
        ),
        (
            "BRANCH-MEMBER-DECL-FORBIDDEN-POST-EFFECT-REFUSAL",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    can_refuse_after_own_effect: Some(true),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::PostEffectRefusalImpossibleForReadOnlyPort,
        ),
        (
            "BRANCH-MEMBER-DECL-FORBIDDEN-INNER-SELECTION",
            build_platform_paths_member_declaration_constructor_params(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    has_inner_family_selections: Some(true),
                    ..Default::default()
                },
            ),
            PlatformPathsDeclarationError::InnerFamilySelectionForbiddenOnLeafAdapter,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                PlatformPathsMemberDeclaration::try_new(params),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, result, expected_error) in results {
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // member_declaration_try_new_refuses_every_invalid_set_bound_and_flag

/// Covers: SI-03, SI-05, ST-02, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: every PlatformPathsDeclarationError variant formats a non-empty secret-free diagnostic message containing canonical identifier spellings and bounded numeric values, returns None from Error::source, and is Send + Sync + 'static.
/// Arrange: one sample instance of each of the 21 PlatformPathsDeclarationError variants.
/// Act: format each variant with Display and inspect std::error::Error::source.
/// Assert: every Display string is non-empty and includes its expected canonical domain/root/relation spelling or numeric values, Error::source returns None for all 21 variants, and PlatformPathsDeclarationError satisfies Send + Sync + 'static.
#[test]
fn declaration_error_display_and_source_cover_all_twenty_one_variants() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<PlatformPathsDeclarationError>();

    let variants: [(&str, PlatformPathsDeclarationError, &str); 21] = [
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:UnknownIdentifierName",
            PlatformPathsDeclarationError::UnknownIdentifierName {
                domain: PlatformPathsDeclarationDomain::PlatformIdentifier,
            },
            "platform_identifier",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:UnknownWireCode",
            PlatformPathsDeclarationError::UnknownWireCode {
                domain: PlatformPathsDeclarationDomain::StoreRootKind,
                wire_code: 99,
            },
            "99",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:PathBytesOutOfBounds",
            PlatformPathsDeclarationError::PathBytesOutOfBounds {
                max_path_bytes: 12,
                min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                max_allowed: MAX_STORE_ROOT_PATH_BYTES,
            },
            "4096",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:MissingStoreRootDescriptor",
            PlatformPathsDeclarationError::MissingStoreRootDescriptor {
                missing_root: StoreRootKind::PlaintextCas,
            },
            "plaintext_cas",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:StoreRootDescriptorKindMismatch",
            PlatformPathsDeclarationError::StoreRootDescriptorKindMismatch {
                slot: StoreRootKind::Config,
                actual_kind: StoreRootKind::Temporary,
            },
            "temporary",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:InconsistentStoreRootSlotSpec",
            PlatformPathsDeclarationError::InconsistentStoreRootSlotSpec {
                slot: StoreRootKind::CiphertextStore,
            },
            "ciphertext_store",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:IncompleteOutputFieldInheritance",
            PlatformPathsDeclarationError::IncompleteOutputFieldInheritance,
            "inheritance",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:DeadlineMillisOutOfBounds",
            PlatformPathsDeclarationError::DeadlineMillisOutOfBounds {
                deadline_millis: 10,
                min_allowed: MIN_DISCOVERY_DEADLINE_MILLIS,
                max_allowed: MAX_DISCOVERY_DEADLINE_MILLIS,
            },
            "30000",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:RetryAttemptsExceedMaximum",
            PlatformPathsDeclarationError::RetryAttemptsExceedMaximum {
                max_retry_attempts: 5,
                max_allowed: MAX_DISCOVERY_RETRY_ATTEMPTS,
            },
            "5",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:RetryConfigInconsistentWithZeroAttempts",
            PlatformPathsDeclarationError::RetryConfigInconsistentWithZeroAttempts,
            "0",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:RetryBackoffMillisOutOfBounds",
            PlatformPathsDeclarationError::RetryBackoffMillisOutOfBounds {
                retry_base_backoff_millis: 9_000,
                min_allowed: MIN_RETRY_BACKOFF_MILLIS,
                max_allowed: MAX_RETRY_BACKOFF_MILLIS,
            },
            "9000",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:EmptyRetryableTransientFailures",
            PlatformPathsDeclarationError::EmptyRetryableTransientFailures,
            "transient",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:EmptyAcceptedPrincipalForms",
            PlatformPathsDeclarationError::EmptyAcceptedPrincipalForms,
            "principal",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:EmptySupportedArchitectures",
            PlatformPathsDeclarationError::EmptySupportedArchitectures,
            "architecture",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:EmptySupportedPermissionScopes",
            PlatformPathsDeclarationError::EmptySupportedPermissionScopes,
            "permission",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:IncompleteRequiredSlotRelations",
            PlatformPathsDeclarationError::IncompleteRequiredSlotRelations {
                missing_relation: PlatformPathsSlotRelation::HostArchitectureSupportedByMember,
            },
            "host_architecture_supported_by_member",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:EmptyAdmittedExecutionScopes",
            PlatformPathsDeclarationError::EmptyAdmittedExecutionScopes,
            "execution",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:NonCrashSafeReadOnlyDeclaration",
            PlatformPathsDeclarationError::NonCrashSafeReadOnlyDeclaration,
            "crash",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:PostAdmissionRefusalMustBeDeclared",
            PlatformPathsDeclarationError::PostAdmissionRefusalMustBeDeclared,
            "post-admission",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:PostEffectRefusalImpossibleForReadOnlyPort",
            PlatformPathsDeclarationError::PostEffectRefusalImpossibleForReadOnlyPort,
            "post-effect",
        ),
        (
            "BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE:InnerFamilySelectionForbiddenOnLeafAdapter",
            PlatformPathsDeclarationError::InnerFamilySelectionForbiddenOnLeafAdapter,
            "inner",
        ),
    ];

    // Act
    let outputs: Vec<(String, bool)> = variants
        .iter()
        .map(|(_, err, _)| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for ((case_name, _, expected_token), (rendered, source_is_none)) in variants.iter().zip(outputs)
    {
        assert!(!rendered.is_empty(), "{case_name}");
        assert!(
            rendered.contains(expected_token),
            "{case_name}: expected {rendered:?} to contain {expected_token:?}"
        );
        assert!(source_is_none, "{case_name}");
    }
} // declaration_error_display_and_source_cover_all_twenty_one_variants
