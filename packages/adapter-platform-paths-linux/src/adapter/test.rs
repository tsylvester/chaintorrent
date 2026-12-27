//! Unit tests covering `LinuxPlatformPathsAdapter` construction, inspection, full XDG/FHS resolution, compact bounded resolution, explicit overrides, and direct `tracing` telemetry capture (`SI-03`, `SI-05`, `ST-02`, `RO-04`, `RO-05@v2`).

use std::collections::BTreeMap;
use std::future::Future;

use platform_paths_port::declaration::{
    HostArchitectureIdentifier, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsIdentifier,
    PlatformPathsPlanParameters, PlatformPathsPlanParametersConstructorParams,
    PrincipalPermissionScope, StoreRootKind,
};
use platform_paths_port::port::{
    DiscoveredPlatformPathsReceiptParams, HostTargetProduct, HostTargetProductConstructorParams,
    HostTargetView, IPlatformPathsPort, PlatformPathsDiscoveryInput,
    PlatformPathsInvocationEnvelope, PlatformPathsPortParams, PlatformPathsPortPayload,
    build_platform_paths_port_payload,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, ProtocolBytes64PrincipalView,
};
use telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, arm};

use crate::error::LinuxEnvironmentVariable;
use crate::settings::{
    LinuxPlatformPathsSettingsConstructorParamsOverrides, build_linux_platform_paths_settings,
};

use super::{
    LINUX_PLATFORM_PATHS_DISCOVER_SPAN, LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
    LinuxPlatformPathsAdapter, LinuxPlatformPathsAdapterParams,
    LinuxPlatformPathsAdapterParamsOverrides, LinuxTestEnvironmentSnapshotOverrides,
    build_linux_platform_paths_adapter, build_linux_platform_paths_adapter_with_test_env,
};

fn run_paused_async<F: Future<Output = ()>>(future: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future);
}

fn arm_adapter_telemetry() -> telemetry_capture::capture::CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec![LINUX_PLATFORM_PATHS_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    })
}

fn assert_no_duration_or_secret_fields(captured: &CapturedTelemetry, forbidden_values: &[&str]) {
    for span in &captured.spans {
        for (key, value) in &span.fields {
            assert!(!key.contains("duration") && !key.contains("elapsed"));
            for &forbidden in forbidden_values {
                assert!(!value.contains(forbidden));
            }
        }
    }
    for event in &captured.events {
        for (key, value) in &event.fields {
            assert!(!key.contains("duration") && !key.contains("elapsed"));
            for &forbidden in forbidden_values {
                assert!(!value.contains(forbidden));
            }
        }
    }
}

fn make_payload(
    principal: PrincipalId,
    permission_scope: PrincipalPermissionScope,
    architecture: HostArchitectureIdentifier,
) -> PlatformPathsPortPayload {
    let host_view = HostTargetView {
        path_syntax: PathSyntaxKind::PosixAbsolute,
        architecture,
        permission_scope,
    };
    let host_target = HostTargetProduct::try_new(HostTargetProductConstructorParams {
        form_descriptor: host_view.form_descriptor(),
        view: host_view,
    })
    .unwrap();
    build_platform_paths_port_payload(
        platform_paths_port::port::PlatformPathsPortPayloadOverrides {
            envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
                PlatformPathsDiscoveryInput {
                    holder_principal: principal,
                    host_target,
                },
            )),
            ..Default::default()
        },
    )
}

/// Covers: SI-03, SI-05, ST-02, BRANCH-ADAPTER-FROM-VALIDATED-AND-INSPECT
/// Contract: LinuxPlatformPathsAdapter::from_validated projects the Linux declaration infallibly, exposes immutable accessors and secret-free Debug, and coerces into Arc<dyn IPlatformPathsPort> and PlatformPathsRegisteredMember.
/// Arrange: validated LinuxPlatformPathsSettings built via mock helper and static Send + Sync bound check.
/// Act: construct LinuxPlatformPathsAdapter via from_validated and build_linux_platform_paths_adapter, inspect accessors and Debug, and convert via into_port_arc and into_registered_member.
/// Assert: member() is Linux, settings() and declaration() match, Debug contains metadata only, and both into_port_arc and into_registered_member succeed.
#[test]
fn from_validated_projects_declaration_exposes_accessors_debug_and_dyn_registration() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<LinuxPlatformPathsAdapter>();

    // Arrange
    let settings = build_linux_platform_paths_settings(Default::default());
    let adapter = LinuxPlatformPathsAdapter::from_validated(LinuxPlatformPathsAdapterParams {
        settings: settings.clone(),
    });
    let built = build_linux_platform_paths_adapter(LinuxPlatformPathsAdapterParamsOverrides {
        settings: Some(settings.clone()),
    });

    // Act
    let member = adapter.member();
    let exposed_settings = adapter.settings().clone();
    let declaration = adapter.declaration().clone();
    let debug_text = format!("{adapter:?}");
    let port_arc = adapter.into_port_arc();
    let registered = built.into_registered_member();

    // Assert
    assert_eq!(member, PlatformPathsIdentifier::Linux);
    assert_eq!(exposed_settings, settings);
    assert_eq!(declaration.member(), PlatformPathsIdentifier::Linux);
    assert_eq!(declaration.path_syntax(), PathSyntaxKind::PosixAbsolute);
    assert!(!declaration.has_inner_family_selections());
    assert!(debug_text.contains("LinuxPlatformPathsAdapter"));
    assert!(debug_text.contains("declaration"));
    assert!(debug_text.contains("settings"));
    assert!(!debug_text.contains("env_backend"));
    assert_eq!(registered.member(), PlatformPathsIdentifier::Linux);
    let _dyn_ref: &dyn IPlatformPathsPort = port_arc.as_ref();
}

/// Covers: SI-03, SI-05, ST-02, RO-04, RO-05@v2, BRANCH-DISCOVER-FULL-XDG-FHS-SUCCESS
/// Contract: IPlatformPathsPort::discover resolves all six distinct XDG HolderUserExclusive and FHS ServicePrincipalExclusive roots with injective principal slugs and emits secret-free tracing spans and outcome events with zero durations.
/// Arrange: hermetic Linux adapter with custom XDG variables and HOME fallback, EvmBytes20 and ProtocolBytes64 principals, and armed telemetry capture.
/// Act: discover under HolderUserExclusive (with XDG vars and HOME fallback) and ServicePrincipalExclusive, decode receipts, and finish telemetry capture.
/// Assert: all six roots match exact XDG/FHS layouts, HolderUserExclusive and ServicePrincipalExclusive are strictly disjoint, distinct principals are disjoint, and captured telemetry holds discover spans and ok outcome events with zero raw paths or durations.
#[test]
fn discover_full_xdg_holder_user_and_fhs_service_principal_with_telemetry() {
    run_paused_async(async {
        // Arrange
        let mut xdg_vars = BTreeMap::new();
        xdg_vars.insert(
            LinuxEnvironmentVariable::Home,
            b"/home/alice-secret".to_vec(),
        );
        xdg_vars.insert(
            LinuxEnvironmentVariable::XdgConfigHome,
            b"/xdg/cfg".to_vec(),
        );
        xdg_vars.insert(LinuxEnvironmentVariable::XdgDataHome, b"/xdg/data".to_vec());
        xdg_vars.insert(
            LinuxEnvironmentVariable::XdgStateHome,
            b"/xdg/state".to_vec(),
        );
        xdg_vars.insert(
            LinuxEnvironmentVariable::XdgRuntimeDir,
            b"/run/user/1000".to_vec(),
        );
        let adapter_xdg = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                variables: Some(xdg_vars),
                ..Default::default()
            },
        );
        let adapter_home_only = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            Default::default(),
        );
        let evm_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: protocol_products::deployment_identity::PrincipalIdView::EvmBytes20(
                EvmBytes20PrincipalView {
                    bytes: [0xAB_u8; EVM_PRINCIPAL_ID_BYTES],
                },
            ),
        })
        .unwrap();
        let pq_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
            view: protocol_products::deployment_identity::PrincipalIdView::ProtocolBytes64(
                ProtocolBytes64PrincipalView {
                    bytes: [0xCD_u8; BYTES64_IDENTIFIER_BYTES],
                },
            ),
        })
        .unwrap();
        let expected_evm_slug = format!("evm20_{}", "ab".repeat(EVM_PRINCIPAL_ID_BYTES));
        let expected_pq_slug = format!("pq64_{}", "cd".repeat(BYTES64_IDENTIFIER_BYTES));

        let user_plan =
            PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
                target_path_syntax: PathSyntaxKind::PosixAbsolute,
                target_architecture: HostArchitectureIdentifier::X86_64,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                max_path_bytes: 512,
            })
            .unwrap();
        let svc_plan =
            PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
                target_path_syntax: PathSyntaxKind::PosixAbsolute,
                target_architecture: HostArchitectureIdentifier::Aarch64,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
                max_path_bytes: 512,
            })
            .unwrap();

        // Act
        let guard = arm_adapter_telemetry();
        let xdg_bundle = adapter_xdg
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: user_plan,
                },
                make_payload(
                    evm_principal.clone(),
                    PrincipalPermissionScope::HolderUserExclusive,
                    HostArchitectureIdentifier::X86_64,
                ),
            )
            .await
            .unwrap();
        let home_bundle = adapter_home_only
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: user_plan,
                },
                make_payload(
                    pq_principal.clone(),
                    PrincipalPermissionScope::HolderUserExclusive,
                    HostArchitectureIdentifier::X86_64,
                ),
            )
            .await
            .unwrap();
        let svc_bundle = adapter_xdg
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: svc_plan,
                },
                make_payload(
                    evm_principal,
                    PrincipalPermissionScope::ServicePrincipalExclusive,
                    HostArchitectureIdentifier::Aarch64,
                ),
            )
            .await
            .unwrap();
        let captured = guard.finish();

        let xdg_view = xdg_bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: xdg_bundle.output_forms().clone(),
            })
            .unwrap();
        let home_view = home_bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: home_bundle.output_forms().clone(),
            })
            .unwrap();
        let svc_view = svc_bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: svc_bundle.output_forms().clone(),
            })
            .unwrap();

        // Assert
        assert_eq!(
            xdg_view.store_root(StoreRootKind::Config).directory_path,
            format!("/xdg/cfg/chaintorrent/{expected_evm_slug}/config")
        );
        assert_eq!(
            xdg_view
                .store_root(StoreRootKind::PlaintextCas)
                .directory_path,
            format!("/xdg/data/chaintorrent/{expected_evm_slug}/plaintext-cas")
        );
        assert_eq!(
            xdg_view
                .store_root(StoreRootKind::CiphertextStore)
                .directory_path,
            format!("/xdg/data/chaintorrent/{expected_evm_slug}/ciphertext-store")
        );
        assert_eq!(
            xdg_view.store_root(StoreRootKind::JobStore).directory_path,
            format!("/xdg/state/chaintorrent/{expected_evm_slug}/job-store")
        );
        assert_eq!(
            xdg_view
                .store_root(StoreRootKind::LogsAndMetrics)
                .directory_path,
            format!("/xdg/state/chaintorrent/{expected_evm_slug}/logs-and-metrics")
        );
        assert_eq!(
            xdg_view.store_root(StoreRootKind::Temporary).directory_path,
            format!("/run/user/1000/chaintorrent/{expected_evm_slug}/tmp")
        );
        assert_eq!(
            home_view.store_root(StoreRootKind::Config).directory_path,
            format!("/home/ct/.config/chaintorrent/{expected_pq_slug}/config")
        );
        assert_eq!(
            home_view
                .store_root(StoreRootKind::Temporary)
                .directory_path,
            format!("/home/ct/.cache/chaintorrent/{expected_pq_slug}/tmp")
        );
        assert_eq!(
            svc_view.store_root(StoreRootKind::Config).directory_path,
            format!("/etc/chaintorrent/{expected_evm_slug}/config")
        );
        assert_eq!(
            svc_view
                .store_root(StoreRootKind::PlaintextCas)
                .directory_path,
            format!("/var/lib/chaintorrent/{expected_evm_slug}/plaintext-cas")
        );
        assert_eq!(
            svc_view
                .store_root(StoreRootKind::LogsAndMetrics)
                .directory_path,
            format!("/var/log/chaintorrent/{expected_evm_slug}/logs-and-metrics")
        );
        assert_eq!(
            svc_view.store_root(StoreRootKind::Temporary).directory_path,
            format!("/run/chaintorrent/{expected_evm_slug}/tmp")
        );
        assert_eq!(captured.spans.len(), 3);
        for span in &captured.spans {
            assert_eq!(span.name, LINUX_PLATFORM_PATHS_DISCOVER_SPAN);
            assert_eq!(span.target, LINUX_PLATFORM_PATHS_TELEMETRY_TARGET);
            assert_eq!(span.field("member"), Some("linux"));
            assert_eq!(span.field("path_syntax"), Some("posix_absolute"));
        }
        assert_eq!(captured.events.len(), 3);
        for (idx, event) in captured.events.iter().enumerate() {
            assert_eq!(event.field("outcome"), Some("ok"));
            assert_eq!(event.parent_span_id, Some(captured.spans[idx].id));
        }
        assert_no_duration_or_secret_fields(&captured, &["alice-secret", "/xdg/cfg", "/home/"]);
    });
}

/// Covers: SI-03, SI-05, ST-02, RO-04, RO-05@v2, BRANCH-DISCOVER-COMPACT-BOUNDED-SUCCESS
/// Contract: When full XDG/FHS paths exceed max_path_bytes (down to MIN_STORE_ROOT_PATH_BYTES = 16), discover emits deterministic 13-byte /l<s><8-hex>/<r> canonical POSIX paths isolated by principal and permission scope.
/// Arrange: hermetic Linux adapter with short valid HOME="/h" and plan max_path_bytes == MIN_STORE_ROOT_PATH_BYTES (16).
/// Act: discover for HolderUserExclusive and ServicePrincipalExclusive with the same principal and decode receipts.
/// Assert: every root path is exactly 13 bytes starting with /lu or /ls, distinct across roots and scopes, and fits within 16 bytes.
#[test]
fn discover_compact_bounded_paths_within_minimum_ceiling() {
    run_paused_async(async {
        // Arrange
        let mut vars = BTreeMap::new();
        vars.insert(LinuxEnvironmentVariable::Home, b"/h".to_vec());
        let adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                variables: Some(vars),
                ..Default::default()
            },
        );
        let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: protocol_products::deployment_identity::PrincipalIdView::EvmBytes20(
                EvmBytes20PrincipalView {
                    bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
                },
            ),
        })
        .unwrap();
        let user_plan =
            PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
                target_path_syntax: PathSyntaxKind::PosixAbsolute,
                target_architecture: HostArchitectureIdentifier::X86_64,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
            })
            .unwrap();
        let svc_plan =
            PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
                target_path_syntax: PathSyntaxKind::PosixAbsolute,
                target_architecture: HostArchitectureIdentifier::X86_64,
                permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
                max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
            })
            .unwrap();

        // Act
        let user_bundle = adapter
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: user_plan,
                },
                make_payload(
                    principal.clone(),
                    PrincipalPermissionScope::HolderUserExclusive,
                    HostArchitectureIdentifier::X86_64,
                ),
            )
            .await
            .unwrap();
        let svc_bundle = adapter
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: svc_plan,
                },
                make_payload(
                    principal,
                    PrincipalPermissionScope::ServicePrincipalExclusive,
                    HostArchitectureIdentifier::X86_64,
                ),
            )
            .await
            .unwrap();

        let user_view = user_bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: user_bundle.output_forms().clone(),
            })
            .unwrap();
        let svc_view = svc_bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: svc_bundle.output_forms().clone(),
            })
            .unwrap();

        // Assert
        for kind in StoreRootKind::ALL {
            let user_path = &user_view.store_root(kind).directory_path;
            let svc_path = &svc_view.store_root(kind).directory_path;
            assert_eq!(user_path.len(), 13);
            assert_eq!(svc_path.len(), 13);
            assert!(user_path.starts_with("/lu"));
            assert!(svc_path.starts_with("/ls"));
            assert_ne!(user_path, svc_path);
        }
    });
}

/// Covers: SI-03, SI-05, ST-02, RO-04, RO-05@v2, BRANCH-DISCOVER-EXPLICIT-OVERRIDES-SUCCESS
/// Contract: discover applies operator-configured store_root_overrides verbatim while resolving non-overridden ST-02 roots under Linux XDG defaults.
/// Arrange: LinuxPlatformPathsSettings with explicit overrides for Config and Temporary plus hermetic test environment.
/// Act: discover under HolderUserExclusive and decode the returned DiscoveredPlatformPaths receipt.
/// Assert: Config and Temporary equal exact operator overrides while the other four roots resolve under HOME/.local/{share,state}.
#[test]
fn discover_applies_explicit_overrides_verbatim_alongside_linux_defaults() {
    run_paused_async(async {
        // Arrange
        let mut overrides = BTreeMap::new();
        overrides.insert(StoreRootKind::Config, "/opt/ct/custom-config".to_owned());
        overrides.insert(StoreRootKind::Temporary, "/srv/ct/custom-tmp".to_owned());
        let settings = build_linux_platform_paths_settings(
            LinuxPlatformPathsSettingsConstructorParamsOverrides {
                store_root_overrides: Some(overrides),
                ..Default::default()
            },
        );
        let adapter = build_linux_platform_paths_adapter_with_test_env(
            LinuxPlatformPathsAdapterParamsOverrides {
                settings: Some(settings),
            },
            Default::default(),
        );
        let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: protocol_products::deployment_identity::PrincipalIdView::EvmBytes20(
                EvmBytes20PrincipalView {
                    bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
                },
            ),
        })
        .unwrap();
        let plan =
            PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
                target_path_syntax: PathSyntaxKind::PosixAbsolute,
                target_architecture: HostArchitectureIdentifier::X86_64,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                max_path_bytes: 512,
            })
            .unwrap();

        // Act
        let bundle = adapter
            .discover(
                PlatformPathsPortParams {
                    plan_parameters: plan,
                },
                make_payload(
                    principal,
                    PrincipalPermissionScope::HolderUserExclusive,
                    HostArchitectureIdentifier::X86_64,
                ),
            )
            .await
            .unwrap();
        let view = bundle
            .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                expected_output_forms: bundle.output_forms().clone(),
            })
            .unwrap();

        // Assert
        assert_eq!(
            view.store_root(StoreRootKind::Config).directory_path,
            "/opt/ct/custom-config"
        );
        assert_eq!(
            view.store_root(StoreRootKind::Temporary).directory_path,
            "/srv/ct/custom-tmp"
        );
        assert!(
            view.store_root(StoreRootKind::PlaintextCas)
                .directory_path
                .starts_with("/home/ct/.local/share/chaintorrent/evm20_")
        );
        assert!(
            view.store_root(StoreRootKind::JobStore)
                .directory_path
                .starts_with("/home/ct/.local/state/chaintorrent/evm20_")
        );
    });
}
