//! Unit tests covering path-byte limits, host-target descriptors, store-root slot specs, and store-root form descriptors in [`super`].

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpecOverrides,
    MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind,
    PlatformPathsDeclarationError, PlatformPathsInputFormsOverrides, PrincipalPermissionScope,
    StoreRootFormDescriptor, StoreRootFormDescriptorParamsOverrides, StoreRootKind,
    StoreRootPathByteLimit, StoreRootPathByteLimitConstructorParamsOverrides, StoreRootSlotSpec,
    StoreRootSlotSpecConstructorParamsOverrides, ValidatedStoreRootSlotSpecParamsOverrides,
    build_host_target_spec, build_platform_paths_input_forms,
    build_store_root_form_descriptor_params, build_store_root_path_byte_limit,
    build_store_root_path_byte_limit_constructor_params, build_store_root_slot_spec,
    build_store_root_slot_spec_constructor_params, build_validated_store_root_slot_spec_params,
};

/// Covers: ST-02, BRANCH-PATH-BYTE-LIMIT-OUT-OF-BOUNDS
/// Contract: StoreRootPathByteLimit::try_new refuses ceilings below MIN_STORE_ROOT_PATH_BYTES or above MAX_STORE_ROOT_PATH_BYTES with PathBytesOutOfBounds.
/// Arrange: constructor params with 0, MIN_STORE_ROOT_PATH_BYTES - 1, MAX_STORE_ROOT_PATH_BYTES + 1, and u16::MAX.
/// Act: invoke StoreRootPathByteLimit::try_new on each out-of-range value.
/// Assert: every call returns Err(PathBytesOutOfBounds { max_path_bytes, min_allowed: 16, max_allowed: 4_096 }).
#[test]
fn path_byte_limit_refuses_out_of_bounds_values() {
    // Arrange
    let below_min = MIN_STORE_ROOT_PATH_BYTES
        .checked_sub(1_u16)
        .expect("below-min path byte limit");
    let above_max = MAX_STORE_ROOT_PATH_BYTES
        .checked_add(1_u16)
        .expect("above-max path byte limit");
    let cases = [
        (
            "BRANCH-PATH-BYTE-LIMIT-OUT-OF-BOUNDS:zero",
            build_store_root_path_byte_limit_constructor_params(
                StoreRootPathByteLimitConstructorParamsOverrides {
                    max_path_bytes: Some(0_u16),
                },
            ),
            Err(PlatformPathsDeclarationError::PathBytesOutOfBounds {
                max_path_bytes: 0_u16,
                min_allowed: 16_u16,
                max_allowed: 4_096_u16,
            }),
        ),
        (
            "BRANCH-PATH-BYTE-LIMIT-OUT-OF-BOUNDS:below_min",
            build_store_root_path_byte_limit_constructor_params(
                StoreRootPathByteLimitConstructorParamsOverrides {
                    max_path_bytes: Some(below_min),
                },
            ),
            Err(PlatformPathsDeclarationError::PathBytesOutOfBounds {
                max_path_bytes: 15_u16,
                min_allowed: 16_u16,
                max_allowed: 4_096_u16,
            }),
        ),
        (
            "BRANCH-PATH-BYTE-LIMIT-OUT-OF-BOUNDS:above_max",
            build_store_root_path_byte_limit_constructor_params(
                StoreRootPathByteLimitConstructorParamsOverrides {
                    max_path_bytes: Some(above_max),
                },
            ),
            Err(PlatformPathsDeclarationError::PathBytesOutOfBounds {
                max_path_bytes: 4_097_u16,
                min_allowed: 16_u16,
                max_allowed: 4_096_u16,
            }),
        ),
        (
            "BRANCH-PATH-BYTE-LIMIT-OUT-OF-BOUNDS:u16_max",
            build_store_root_path_byte_limit_constructor_params(
                StoreRootPathByteLimitConstructorParamsOverrides {
                    max_path_bytes: Some(u16::MAX),
                },
            ),
            Err(PlatformPathsDeclarationError::PathBytesOutOfBounds {
                max_path_bytes: u16::MAX,
                min_allowed: 16_u16,
                max_allowed: 4_096_u16,
            }),
        ),
    ];

    // Act
    let results = cases.map(|(case_name, params, expected)| {
        (case_name, StoreRootPathByteLimit::try_new(params), expected)
    });

    // Assert
    for (case_name, result, expected) in results {
        assert_eq!(result, expected, "{case_name}");
    }
} // path_byte_limit_refuses_out_of_bounds_values

/// Covers: ST-02, BRANCH-PATH-BYTE-LIMIT-VALID, BRANCH-PATH-BYTE-LIMIT-EXTREMA
/// Contract: StoreRootPathByteLimit::try_new admits values in [MIN_STORE_ROOT_PATH_BYTES, MAX_STORE_ROOT_PATH_BYTES], and min_limit/max_limit construct the exact declared bounds infallibly.
/// Arrange: lower bound, interior ceiling (260), and upper bound constructor params plus min_limit() and max_limit().
/// Act: construct StoreRootPathByteLimit via try_new, min_limit, and max_limit, and inspect as_u16.
/// Assert: try_new admits each valid value with matching as_u16, min_limit equals try_new(16), and max_limit equals try_new(4_096).
#[test]
fn path_byte_limit_admits_in_range_values_and_extrema() {
    // Arrange
    let min_params = build_store_root_path_byte_limit_constructor_params(
        StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
        },
    );
    let mid_params = build_store_root_path_byte_limit_constructor_params(
        StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(260),
        },
    );
    let max_params = build_store_root_path_byte_limit_constructor_params(
        StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(MAX_STORE_ROOT_PATH_BYTES),
        },
    );

    // Act
    let min_admitted = StoreRootPathByteLimit::try_new(min_params).expect("min limit valid");
    let mid_admitted = StoreRootPathByteLimit::try_new(mid_params).expect("mid limit valid");
    let max_admitted = StoreRootPathByteLimit::try_new(max_params).expect("max limit valid");
    let min_const = StoreRootPathByteLimit::min_limit();
    let max_const = StoreRootPathByteLimit::max_limit();

    // Assert
    assert_eq!(min_admitted.as_u16(), MIN_STORE_ROOT_PATH_BYTES);
    assert_eq!(mid_admitted.as_u16(), 260);
    assert_eq!(max_admitted.as_u16(), MAX_STORE_ROOT_PATH_BYTES);
    assert_eq!(min_const, min_admitted);
    assert_eq!(max_const, max_admitted);
    assert_eq!(min_const.as_u16(), 16);
    assert_eq!(max_const.as_u16(), 4_096);
} // path_byte_limit_admits_in_range_values_and_extrema

/// Covers: SI-03, SI-05, BRANCH-HOST-TARGET-DESCRIPTOR-ACCESSORS
/// Contract: HostTargetFormDescriptor accessors project path_syntax, architecture, permission_scope, and spec across PosixAbsolute and WindowsAbsolute variants.
/// Arrange: PosixAbsolute(X86_64, HolderUserExclusive) and WindowsAbsolute(Aarch64, ServicePrincipalExclusive) descriptors plus PlatformPathsInputForms built over WindowsAbsolute.
/// Act: read path_syntax, architecture, permission_scope, and spec from both variants.
/// Assert: every accessor returns the exact path syntax, architecture, permission scope, and HostTargetSpec for each variant, and PlatformPathsInputForms holds the exact holder_principal and host_target.
#[test]
fn host_target_form_descriptor_accessors_project_exact_fields() {
    // Arrange
    let posix_spec = build_host_target_spec(HostTargetSpecOverrides::default());
    let windows_spec = build_host_target_spec(HostTargetSpecOverrides {
        architecture: Some(HostArchitectureIdentifier::Aarch64),
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
    });
    let posix_desc = HostTargetFormDescriptor::PosixAbsolute(posix_spec);
    let windows_desc = HostTargetFormDescriptor::WindowsAbsolute(windows_spec);
    let input_forms = build_platform_paths_input_forms(PlatformPathsInputFormsOverrides {
        holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        host_target: Some(windows_desc),
    });

    // Act
    let posix_projected = (
        posix_desc.path_syntax(),
        posix_desc.architecture(),
        posix_desc.permission_scope(),
        posix_desc.spec(),
    );
    let windows_projected = (
        windows_desc.path_syntax(),
        windows_desc.architecture(),
        windows_desc.permission_scope(),
        windows_desc.spec(),
    );

    // Assert
    assert_eq!(
        posix_projected,
        (
            PathSyntaxKind::PosixAbsolute,
            HostArchitectureIdentifier::X86_64,
            PrincipalPermissionScope::HolderUserExclusive,
            posix_spec,
        )
    );
    assert_eq!(
        windows_projected,
        (
            PathSyntaxKind::WindowsAbsolute,
            HostArchitectureIdentifier::Aarch64,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            windows_spec,
        )
    );
    assert_eq!(
        input_forms.holder_principal,
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(input_forms.host_target, windows_desc);
} // host_target_form_descriptor_accessors_project_exact_fields

/// Covers: SI-03, SI-05, ST-02, BRANCH-STORE-ROOT-SLOT-SPEC-OUT-OF-BOUNDS
/// Contract: StoreRootSlotSpec::try_new refuses ceilings outside [MIN_STORE_ROOT_PATH_BYTES, MAX_STORE_ROOT_PATH_BYTES] with PathBytesOutOfBounds.
/// Arrange: StoreRootSlotSpecConstructorParams with max_path_bytes set to 15 and 4_097.
/// Act: invoke StoreRootSlotSpec::try_new for both out-of-range params.
/// Assert: both calls return Err(PathBytesOutOfBounds) carrying the rejected byte count and declared bounds.
#[test]
fn store_root_slot_spec_try_new_refuses_out_of_bounds_path_bytes() {
    // Arrange
    let below_min = MIN_STORE_ROOT_PATH_BYTES
        .checked_sub(1_u16)
        .expect("below-min path byte limit");
    let above_max = MAX_STORE_ROOT_PATH_BYTES
        .checked_add(1_u16)
        .expect("above-max path byte limit");
    let too_small = build_store_root_slot_spec_constructor_params(
        StoreRootSlotSpecConstructorParamsOverrides {
            max_path_bytes: Some(below_min),
            ..Default::default()
        },
    );
    let too_large = build_store_root_slot_spec_constructor_params(
        StoreRootSlotSpecConstructorParamsOverrides {
            max_path_bytes: Some(above_max),
            ..Default::default()
        },
    );

    // Act
    let small_res = StoreRootSlotSpec::try_new(too_small);
    let large_res = StoreRootSlotSpec::try_new(too_large);

    // Assert
    assert_eq!(
        small_res,
        Err(PlatformPathsDeclarationError::PathBytesOutOfBounds {
            max_path_bytes: 15,
            min_allowed: MIN_STORE_ROOT_PATH_BYTES,
            max_allowed: MAX_STORE_ROOT_PATH_BYTES,
        })
    );
    assert_eq!(
        large_res,
        Err(PlatformPathsDeclarationError::PathBytesOutOfBounds {
            max_path_bytes: 4_097,
            min_allowed: MIN_STORE_ROOT_PATH_BYTES,
            max_allowed: MAX_STORE_ROOT_PATH_BYTES,
        })
    );
} // store_root_slot_spec_try_new_refuses_out_of_bounds_path_bytes

/// Covers: SI-03, SI-05, ST-02, BRANCH-STORE-ROOT-SLOT-SPEC-VALID, BRANCH-STORE-ROOT-SLOT-SPEC-FROM-VALIDATED
/// Contract: StoreRootSlotSpec::try_new admits valid ceilings via StoreRootPathByteLimit::try_new and agrees identically with StoreRootSlotSpec::from_validated across all four accessors.
/// Arrange: StoreRootSlotSpecConstructorParams and ValidatedStoreRootSlotSpecParams for WindowsAbsolute, ServicePrincipalExclusive, and 1_024 bytes.
/// Act: construct StoreRootSlotSpec via try_new and via from_validated.
/// Assert: both values are equal and expose exact path_syntax, permission_scope, path_byte_limit, and max_path_bytes.
#[test]
fn store_root_slot_spec_try_new_and_from_validated_construct_identical_specs() {
    // Arrange
    let limit =
        build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(1_024),
        });
    let raw_params = build_store_root_slot_spec_constructor_params(
        StoreRootSlotSpecConstructorParamsOverrides {
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            max_path_bytes: Some(1_024),
        },
    );
    let validated_params =
        build_validated_store_root_slot_spec_params(ValidatedStoreRootSlotSpecParamsOverrides {
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            path_byte_limit: Some(limit),
        });

    // Act
    let from_raw = StoreRootSlotSpec::try_new(raw_params).expect("valid raw slot spec");
    let from_validated = StoreRootSlotSpec::from_validated(validated_params);

    // Assert
    assert_eq!(from_raw, from_validated);
    assert_eq!(from_raw.path_syntax(), PathSyntaxKind::WindowsAbsolute);
    assert_eq!(
        from_raw.permission_scope(),
        PrincipalPermissionScope::ServicePrincipalExclusive
    );
    assert_eq!(from_raw.path_byte_limit(), limit);
    assert_eq!(from_raw.max_path_bytes(), 1_024);
} // store_root_slot_spec_try_new_and_from_validated_construct_identical_specs

/// Covers: SI-03, SI-05, ST-02, BRANCH-STORE-ROOT-FORM-DESCRIPTOR-CONSTRUCT-AND-INSPECT
/// Contract: StoreRootFormDescriptor::for_kind constructs the exact matching variant for every StoreRootKind and projects all eight properties accurately.
/// Arrange: a validated WindowsAbsolute ServicePrincipalExclusive 2_048-byte StoreRootSlotSpec and every StoreRootKind::ALL variant.
/// Act: construct each StoreRootFormDescriptor via for_kind and query all eight accessors.
/// Assert: each descriptor matches its expected enum variant and returns exact store_root_kind, slot_spec, path_syntax, permission_scope, persistence_class, relocation_mode, path_byte_limit, and max_path_bytes.
#[test]
fn store_root_form_descriptor_for_kind_and_accessors_cover_all_six_roots() {
    // Arrange
    let spec = build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides {
        path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        max_path_bytes: Some(2_048),
    });

    // Act
    let descriptors = StoreRootKind::ALL.map(|kind| {
        StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
            StoreRootFormDescriptorParamsOverrides {
                store_root_kind: Some(kind),
                spec: Some(spec),
            },
        ))
    });

    // Assert
    assert_eq!(
        descriptors,
        [
            StoreRootFormDescriptor::Config(spec),
            StoreRootFormDescriptor::PlaintextCas(spec),
            StoreRootFormDescriptor::CiphertextStore(spec),
            StoreRootFormDescriptor::JobStore(spec),
            StoreRootFormDescriptor::LogsAndMetrics(spec),
            StoreRootFormDescriptor::Temporary(spec),
        ]
    );
    for (kind, desc) in StoreRootKind::ALL.into_iter().zip(descriptors) {
        assert_eq!(desc.store_root_kind(), kind);
        assert_eq!(desc.slot_spec(), spec);
        assert_eq!(desc.path_syntax(), PathSyntaxKind::WindowsAbsolute);
        assert_eq!(
            desc.permission_scope(),
            PrincipalPermissionScope::ServicePrincipalExclusive
        );
        assert_eq!(desc.persistence_class(), kind.persistence_class());
        assert_eq!(desc.relocation_mode(), kind.relocation_mode());
        assert_eq!(desc.path_byte_limit(), spec.path_byte_limit());
        assert_eq!(desc.max_path_bytes(), 2_048);
    }
} // store_root_form_descriptor_for_kind_and_accessors_cover_all_six_roots
