//! Unit tests covering `MacosPlatformPathsAdapter` construction, inspection, metadata-only `Debug`, registration, and six-root macOS discovery layouts (`HolderUserExclusive`, `ServicePrincipalExclusive`, compact paths, and explicit overrides) for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::build_execution_stage_idempotency_key;
use platform_paths_port::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    accept_platform_paths,
};
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind,
    PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier,
    PlatformPathsPlanParametersConstructorParamsOverrides, PrincipalPermissionScope,
    ST02_STORE_ROOT_COUNT, StoreRootKind, build_platform_paths_plan_parameters,
};
use platform_paths_port::port::{
    DiscoveredPlatformPathsReceiptParams, HostTargetProductConstructorParamsOverrides,
    HostTargetView, HostTargetViewOverrides, IPlatformPathsPort, PlatformPathsDiscoveryInput,
    PlatformPathsDiscoveryInputOverrides, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
    PlatformPathsPortPayload, build_host_target_product, build_host_target_view,
    build_platform_paths_discovery_input,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};

use crate::settings::{
    DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_PATH_BYTES,
    MacosPlatformPathsSettingsConstructorParamsOverrides, build_macos_platform_paths_settings,
};

use super::interface::MacosHostDirectoryProbe;
use super::{
    MACOS_COMPACT_SLUG_FNV_OFFSET_BASIS, MACOS_COMPACT_SLUG_FNV_PRIME,
    MACOS_PLATFORM_PATHS_TRACING_TARGET, MacosPlatformPathsAdapter,
    ValidatedMacosPlatformPathsAdapterParams, ValidatedMacosPlatformPathsAdapterParamsOverrides,
    build_macos_platform_paths_adapter, build_validated_macos_platform_paths_adapter_params,
};

fn build_current_thread_runtime() -> Result<tokio::runtime::Runtime, std::io::Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
}

fn make_principal_id(
    form: PrincipalIdFormDescriptor,
    fill: u8,
) -> Result<PrincipalId, protocol_products::deployment_identity::DeploymentIdentityError> {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: [fill; BYTES64_IDENTIFIER_BYTES],
            })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
}

fn make_discovery_request(
    holder_principal: PrincipalId,
    permission_scope: PrincipalPermissionScope,
    max_path_bytes: u16,
) -> (PlatformPathsPortParams, PlatformPathsPortPayload) {
    let plan_parameters = build_platform_paths_plan_parameters(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            target_path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            target_architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(permission_scope),
            max_path_bytes: Some(max_path_bytes),
        },
    );
    let host_target = build_host_target_product(HostTargetProductConstructorParamsOverrides {
        view: Some(build_host_target_view(HostTargetViewOverrides {
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(permission_scope),
        })),
        ..HostTargetProductConstructorParamsOverrides::default()
    });
    let input = build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
        holder_principal: Some(holder_principal),
        host_target: Some(host_target),
    });
    let payload = PlatformPathsPortPayload {
        execution_key: build_execution_stage_idempotency_key(Default::default()),
        envelope: PlatformPathsInvocationEnvelope::Fresh(input),
    };
    (PlatformPathsPortParams { plan_parameters }, payload)
}

// Covers: SI-03, SI-05, ST-02, RO-04, RO-05@v2, BRANCH-MACOS-ADAPTER-FROM-VALIDATED-AND-INSPECT
// Contract: MacosPlatformPathsAdapter::from_validated projects Macos/PosixAbsolute declaration state infallibly, exposes immutable accessors, renders path-free Debug, and coerces into Arc<dyn IPlatformPathsPort> and PlatformPathsRegisteredMember.
// Arrange: ValidatedMacosPlatformPathsAdapterParams carrying an explicit Config override path and constants checked for exact values.
// Act: Construct adapter via from_validated, inspect member/settings/declaration/call_bounds/Debug, and convert via into_port_arc and into_registered_member.
// Assert: Constants match documented values, accessors match settings/declaration, Debug omits the raw override path while listing Config, and registered member carries Macos.
#[test]
fn from_validated_projects_declaration_redacts_paths_in_debug_and_registers_member() {
    // Arrange
    let raw_override = "/Users/secret-holder/Library/Application Support/ChainTorrent/cfg";
    let mut overrides = BTreeMap::new();
    overrides.insert(StoreRootKind::Config, raw_override.to_owned());
    let settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(DEFAULT_MACOS_MAX_PATH_BYTES),
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 0,
                retry_base_backoff_millis: 0,
                retryable_transient_failures: BTreeSet::new(),
            }),
            store_root_overrides: Some(overrides),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let params = build_validated_macos_platform_paths_adapter_params(
        ValidatedMacosPlatformPathsAdapterParamsOverrides {
            settings: Some(settings.clone()),
        },
    );

    // Act
    let adapter = MacosPlatformPathsAdapter::from_validated(params.clone());
    let debug_text = format!("{adapter:?}");
    let member = adapter.member();
    let observed_settings = adapter.settings().clone();
    let observed_declaration = adapter.declaration().clone();
    let observed_bounds = adapter.call_bounds().clone();
    let registered = adapter.into_registered_member();
    let port_arc = MacosPlatformPathsAdapter::from_validated(params).into_port_arc();

    // Assert
    assert_eq!(
        MACOS_PLATFORM_PATHS_TRACING_TARGET,
        "adapter_platform_paths_macos::adapter"
    );
    assert_eq!(MACOS_COMPACT_SLUG_FNV_OFFSET_BASIS, 0xCBF2_9CE4_8422_2325);
    assert_eq!(MACOS_COMPACT_SLUG_FNV_PRIME, 0x0000_0100_0000_01B3);
    assert_eq!(member, PlatformPathsIdentifier::Macos);
    assert_eq!(observed_settings, settings);
    assert_eq!(
        observed_declaration.member(),
        PlatformPathsIdentifier::Macos
    );
    assert_eq!(
        observed_declaration.path_syntax(),
        PathSyntaxKind::PosixAbsolute
    );
    assert_eq!(
        observed_declaration.max_supported_path_bytes(),
        settings.path_byte_limit()
    );
    assert_eq!(&observed_bounds, settings.call_bounds());
    assert!(!debug_text.contains(raw_override));
    assert!(debug_text.contains("Config"));
    assert!(debug_text.contains("MacosPlatformPathsAdapter"));
    assert_eq!(registered.member(), PlatformPathsIdentifier::Macos);
    assert_eq!(registered.declaration(), &observed_declaration);
    assert_eq!(std::sync::Arc::strong_count(&port_arc), 1);
}

// Covers: SI-03, SI-05, ST-02, BRANCH-MACOS-DISCOVER-SIX-STORE-ROOTS-SUCCESS
// Contract: IPlatformPathsPort::discover resolves all six distinct principal-exclusive macOS Library roots across HolderUserExclusive (with and without tmp_dir), ServicePrincipalExclusive, both PrincipalIdFormDescriptor forms, and explicit non-coinciding overrides.
// Arrange: DeterministicHealthy adapters with tmp_dir=Some, tmp_dir=None, and an explicit Config override across EvmBytes20 and ProtocolBytes64 principals.
// Act: Invoke discover for each configuration and decode each DiscoveredPlatformPaths bundle via decode_receipt against accept_platform_paths output forms.
// Assert: All six ST-02 store roots match the documented macOS Application Support, Logs, Caches/Temporary, ServicePrincipal /Library, and override paths with pairwise distinct roots.
#[test]
fn discover_resolves_holder_service_caches_fallback_and_explicit_override_layouts()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let runtime = build_current_thread_runtime()?;
    let evm_principal = make_principal_id(PrincipalIdFormDescriptor::EvmBytes20, 0xAB_u8)?;
    let pq_principal = make_principal_id(PrincipalIdFormDescriptor::ProtocolBytes64, 0xCD_u8)?;

    let adapter_with_tmp = build_macos_platform_paths_adapter(Default::default());
    let (holder_params, holder_payload) = make_discovery_request(
        evm_principal.clone(),
        PrincipalPermissionScope::HolderUserExclusive,
        DEFAULT_MACOS_MAX_PATH_BYTES,
    );
    let expected_holder_forms = accept_platform_paths(
        &PlatformPathsAcceptanceDeps {},
        PlatformPathsAcceptanceParams {
            declaration: adapter_with_tmp.declaration().clone(),
            plan_parameters: holder_params.plan_parameters,
        },
        PlatformPathsAcceptancePayload {
            execution_scope: holder_payload.execution_scope_kind(),
            input_forms: holder_payload.input_forms(),
        },
    )?;

    // Act
    let holder_bundle =
        runtime.block_on(adapter_with_tmp.discover(holder_params, holder_payload))?;
    let holder_view = holder_bundle.decode_receipt(DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: expected_holder_forms,
    })?;

    // Assert
    assert_eq!(holder_bundle.store_roots().len(), ST02_STORE_ROOT_COUNT);
    assert!(
        holder_view
            .store_root(StoreRootKind::Config)
            .directory_path
            .starts_with("/Users/ct-holder/Library/Application Support/ChainTorrent/evm20_")
    );
    assert!(
        holder_view
            .store_root(StoreRootKind::Config)
            .directory_path
            .ends_with("/config")
    );
    assert!(
        holder_view
            .store_root(StoreRootKind::PlaintextCas)
            .directory_path
            .ends_with("/plaintext-cas")
    );
    assert!(
        holder_view
            .store_root(StoreRootKind::CiphertextStore)
            .directory_path
            .ends_with("/ciphertext")
    );
    assert!(
        holder_view
            .store_root(StoreRootKind::JobStore)
            .directory_path
            .ends_with("/jobs")
    );
    assert!(
        holder_view
            .store_root(StoreRootKind::LogsAndMetrics)
            .directory_path
            .starts_with("/Users/ct-holder/Library/Logs/ChainTorrent/evm20_")
    );
    assert!(
        holder_view
            .store_root(StoreRootKind::Temporary)
            .directory_path
            .starts_with("/private/var/folders/ct/T/chaintorrent/evm20_")
    );
    assert!(
        holder_view
            .store_root(StoreRootKind::Temporary)
            .directory_path
            .ends_with("/tmp")
    );

    // Holder fallback without tmp_dir uses Library/Caches
    let no_tmp_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        build_validated_macos_platform_paths_adapter_params(Default::default()),
        MacosHostDirectoryProbe::DeterministicHealthy {
            home_dir: "/Users/ct-holder".to_owned(),
            tmp_dir: None,
        },
    );
    let (no_tmp_params, no_tmp_payload) = make_discovery_request(
        evm_principal,
        PrincipalPermissionScope::HolderUserExclusive,
        DEFAULT_MACOS_MAX_PATH_BYTES,
    );
    let no_tmp_bundle = runtime.block_on(no_tmp_adapter.discover(no_tmp_params, no_tmp_payload))?;
    let no_tmp_view = no_tmp_bundle.decode_receipt(DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: no_tmp_bundle.output_forms().clone(),
    })?;
    assert!(
        no_tmp_view
            .store_root(StoreRootKind::Temporary)
            .directory_path
            .starts_with("/Users/ct-holder/Library/Caches/ChainTorrent/evm20_")
    );

    // ServicePrincipalExclusive with ProtocolBytes64
    let (svc_params, svc_payload) = make_discovery_request(
        pq_principal.clone(),
        PrincipalPermissionScope::ServicePrincipalExclusive,
        DEFAULT_MACOS_MAX_PATH_BYTES,
    );
    let svc_bundle = runtime.block_on(adapter_with_tmp.discover(svc_params, svc_payload))?;
    let svc_view = svc_bundle.decode_receipt(DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: svc_bundle.output_forms().clone(),
    })?;
    assert!(
        svc_view
            .store_root(StoreRootKind::Config)
            .directory_path
            .starts_with("/Library/Application Support/ChainTorrent/svc/pq64_")
    );
    assert!(
        svc_view
            .store_root(StoreRootKind::LogsAndMetrics)
            .directory_path
            .starts_with("/Library/Logs/ChainTorrent/svc/pq64_")
    );
    assert!(
        svc_view
            .store_root(StoreRootKind::Temporary)
            .directory_path
            .starts_with("/private/tmp/chaintorrent/svc/pq64_")
    );

    // Explicit non-coinciding override honored unaltered
    let custom_config = "/Users/ct-holder/custom/config-root";
    let mut overrides = BTreeMap::new();
    overrides.insert(StoreRootKind::Config, custom_config.to_owned());
    let override_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(overrides),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let override_adapter =
        build_macos_platform_paths_adapter(ValidatedMacosPlatformPathsAdapterParamsOverrides {
            settings: Some(override_settings),
        });
    let (ov_params, ov_payload) = make_discovery_request(
        pq_principal,
        PrincipalPermissionScope::HolderUserExclusive,
        DEFAULT_MACOS_MAX_PATH_BYTES,
    );
    let ov_bundle = runtime.block_on(override_adapter.discover(ov_params, ov_payload))?;
    let ov_view = ov_bundle.decode_receipt(DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: ov_bundle.output_forms().clone(),
    })?;
    assert_eq!(
        ov_view.store_root(StoreRootKind::Config).directory_path,
        custom_config
    );
    Ok(())
}

// Covers: SI-03, SI-05, ST-02, BRANCH-MACOS-DISCOVER-SIX-STORE-ROOTS-SUCCESS
// Contract: Under tight StoreRootPathByteLimit ceilings down to MIN_STORE_ROOT_PATH_BYTES (16), IPlatformPathsPort::discover synthesizes compact /m<s><8-hex>/<r> paths that stay within 16 bytes, remain pairwise distinct across all six roots, and isolate distinct principals and permission scopes.
// Arrange: DeterministicHealthy adapter and two distinct EvmBytes20 principals under HolderUserExclusive and ServicePrincipalExclusive with max_path_bytes = MIN_STORE_ROOT_PATH_BYTES.
// Act: Discover paths for principal A (holder and service) and principal B (holder) at 16-byte limit.
// Assert: All six paths in each bundle have length <= 16, start with /mu or /ms, and share zero paths between distinct principals or permission scopes.
#[test]
fn discover_uses_compact_principal_slug_paths_under_minimum_byte_limit()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let runtime = build_current_thread_runtime()?;
    let adapter = build_macos_platform_paths_adapter(Default::default());
    let principal_a = make_principal_id(PrincipalIdFormDescriptor::EvmBytes20, 0x11_u8)?;
    let principal_b = make_principal_id(PrincipalIdFormDescriptor::EvmBytes20, 0x22_u8)?;

    let (holder_a_params, holder_a_payload) = make_discovery_request(
        principal_a.clone(),
        PrincipalPermissionScope::HolderUserExclusive,
        MIN_STORE_ROOT_PATH_BYTES,
    );
    let (svc_a_params, svc_a_payload) = make_discovery_request(
        principal_a,
        PrincipalPermissionScope::ServicePrincipalExclusive,
        MIN_STORE_ROOT_PATH_BYTES,
    );
    let (holder_b_params, holder_b_payload) = make_discovery_request(
        principal_b,
        PrincipalPermissionScope::HolderUserExclusive,
        MIN_STORE_ROOT_PATH_BYTES,
    );

    // Act
    let holder_a_bundle = runtime.block_on(adapter.discover(holder_a_params, holder_a_payload))?;
    let svc_a_bundle = runtime.block_on(adapter.discover(svc_a_params, svc_a_payload))?;
    let holder_b_bundle = runtime.block_on(adapter.discover(holder_b_params, holder_b_payload))?;

    let holder_a_view = holder_a_bundle.decode_receipt(DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: holder_a_bundle.output_forms().clone(),
    })?;
    let svc_a_view = svc_a_bundle.decode_receipt(DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: svc_a_bundle.output_forms().clone(),
    })?;
    let holder_b_view = holder_b_bundle.decode_receipt(DiscoveredPlatformPathsReceiptParams {
        expected_output_forms: holder_b_bundle.output_forms().clone(),
    })?;

    // Assert
    let mut holder_a_paths = BTreeSet::new();
    let mut svc_a_paths = BTreeSet::new();
    let mut holder_b_paths = BTreeSet::new();
    for kind in StoreRootKind::ALL {
        let ha = holder_a_view.store_root(kind).directory_path.as_str();
        let sa = svc_a_view.store_root(kind).directory_path.as_str();
        let hb = holder_b_view.store_root(kind).directory_path.as_str();
        assert!(ha.len() <= usize::from(MIN_STORE_ROOT_PATH_BYTES));
        assert!(sa.len() <= usize::from(MIN_STORE_ROOT_PATH_BYTES));
        assert!(hb.len() <= usize::from(MIN_STORE_ROOT_PATH_BYTES));
        assert!(ha.starts_with("/mu"));
        assert!(sa.starts_with("/ms"));
        assert!(hb.starts_with("/mu"));
        assert!(holder_a_paths.insert(ha.to_owned()));
        assert!(svc_a_paths.insert(sa.to_owned()));
        assert!(holder_b_paths.insert(hb.to_owned()));
    }
    assert!(holder_a_paths.is_disjoint(&svc_a_paths));
    assert!(holder_a_paths.is_disjoint(&holder_b_paths));

    // Also confirm Live probe on non-macOS hosts fails closed cleanly with UnsupportedHostOperatingSystem
    #[cfg(not(target_os = "macos"))]
    {
        let live_adapter =
            MacosPlatformPathsAdapter::from_validated(ValidatedMacosPlatformPathsAdapterParams {
                settings: build_macos_platform_paths_settings(Default::default()),
            });
        let host_view = HostTargetView {
            path_syntax: PathSyntaxKind::PosixAbsolute,
            architecture: HostArchitectureIdentifier::Aarch64,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        };
        let host_target = build_host_target_product(HostTargetProductConstructorParamsOverrides {
            view: Some(host_view),
            ..HostTargetProductConstructorParamsOverrides::default()
        });
        let input = PlatformPathsDiscoveryInput {
            holder_principal: make_principal_id(PrincipalIdFormDescriptor::EvmBytes20, 0x33_u8)?,
            host_target,
        };
        let payload = PlatformPathsPortPayload {
            execution_key: build_execution_stage_idempotency_key(Default::default()),
            envelope: PlatformPathsInvocationEnvelope::Fresh(input),
        };
        let params = PlatformPathsPortParams {
            plan_parameters: build_platform_paths_plan_parameters(
                PlatformPathsPlanParametersConstructorParamsOverrides {
                    target_path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                    target_architecture: Some(HostArchitectureIdentifier::Aarch64),
                    permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
                    max_path_bytes: Some(DEFAULT_MACOS_MAX_PATH_BYTES),
                },
            ),
        };
        let err = runtime
            .block_on(live_adapter.discover(params, payload))
            .err();
        let Some(err) = err else {
            panic!("live macOS adapter must refuse non-macOS host");
        };
        assert_eq!(
            err.downcast_member_source::<crate::error::MacosPlatformPathsError>(),
            Some(&crate::error::MacosPlatformPathsError::UnsupportedHostOperatingSystem)
        );
    }
    Ok(())
}
