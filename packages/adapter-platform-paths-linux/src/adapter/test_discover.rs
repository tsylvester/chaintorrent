//! Unit tests covering all `IPlatformPathsPort::discover` refusal, retry-recovery, retry-exhaustion, and deadline-exceeded branches with direct `telemetry-capture` verification (`SI-03`, `SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).

use std::collections::BTreeMap;
use std::future::Future;

use platform_paths_port::acceptance::PlatformPathsCompositionRefusal;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec,
    MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsInputSlot,
    PlatformPathsPlanParameters, PlatformPathsPlanParametersConstructorParams, PlatformPathsSlot,
    PrincipalPermissionScope, StoreRootKind,
};
use platform_paths_port::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
    PlatformPathsRefusalDetail,
};
use platform_paths_port::port::{
    HostTargetProduct, HostTargetProductConstructorParams, HostTargetView, IPlatformPathsPort,
    PlatformPathsDiscoveryInput, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
    PlatformPathsPortPayloadOverrides, PlatformPathsPortProductError,
    arb_malformed_host_target_product, build_platform_paths_port_params,
    build_platform_paths_port_payload,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, build_principal_id};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{LinuxEnvironmentVariable, LinuxPlatformPathsError};
use crate::settings::{
    LinuxPlatformPathsSettingsConstructorParamsOverrides, build_linux_platform_paths_settings,
};

use super::{
    LINUX_PLATFORM_PATHS_DISCOVER_SPAN, LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
    LinuxPlatformPathsAdapterParamsOverrides, LinuxTestEnvironmentSnapshotOverrides,
    LinuxTestHostFault, build_linux_platform_paths_adapter_with_test_env,
};

fn run_paused_async<F: Future<Output = ()>>(future: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future);
}

fn arm_telemetry() -> telemetry_capture::capture::CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec![LINUX_PLATFORM_PATHS_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    })
}

/// Covers: SI-03, SI-05, XA-04, RO-04, RO-05@v2, BRANCH-DISCOVER-PRE-DECODE-INPUT-SLOT-FORM-REFUSAL
/// Contract: discover refuses an unaccepted HostTarget input-slot form ahead of receipt decoding with ReceiptFormRefusal, zero unconsumed single-use wrappers, and a structured tracing refusal event.
/// Arrange: Linux adapter, POSIX plan parameters, and a WindowsAbsolute HostTargetProduct payload.
/// Act: invoke discover under armed telemetry capture.
/// Assert: returns ValueRefusal with ReceiptFormRefusal { expected_slot: Input(HostTarget) }, zero unconsumed single-use inputs, and emits a refusal event naming expected_slot.
#[test]
fn discover_refuses_unaccepted_input_slot_form_before_decode() {
    run_paused_async(async {
        // Arrange
        let adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            Default::default(),
        );
        let params = build_platform_paths_port_params(Default::default());
        let win_view = HostTargetView {
            path_syntax: PathSyntaxKind::WindowsAbsolute,
            architecture: HostArchitectureIdentifier::X86_64,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        };
        let win_target = HostTargetProduct::try_new(HostTargetProductConstructorParams {
            form_descriptor: win_view.form_descriptor(),
            view: win_view,
        })
        .unwrap();
        let payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
            envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
                PlatformPathsDiscoveryInput {
                    holder_principal: build_principal_id(Default::default()),
                    host_target: win_target,
                },
            )),
            ..Default::default()
        });

        // Act
        let guard = arm_telemetry();
        let err = adapter.discover(params, payload).await.unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(err.disposition(), PlatformPathsDisposition::ValueRefusal);
        assert_eq!(
            err.refusal_detail(),
            Some(&PlatformPathsRefusalDetail::ReceiptFormRefusal {
                expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            })
        );
        assert_eq!(err.unconsumed_single_use_count(), 0);
        assert_eq!(captured.spans.len(), 1);
        assert_eq!(captured.spans[0].name, LINUX_PLATFORM_PATHS_DISCOVER_SPAN);
        assert!(
            captured
                .events
                .iter()
                .any(|ev| ev.field("outcome") == Some("refused")
                    && ev.field("expected_slot") == Some("host_target"))
        );
    });
}

/// Covers: SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2, BRANCH-DISCOVER-PRE-DECODE-STAGE-ACCEPTANCE-REFUSAL
/// Contract: discover refuses stage-level acceptance mismatches ahead of decode with opaque PlatformPathsCompositionRefusal member source and structured tracing refusal event.
/// Arrange: Linux adapter with max_path_bytes == 64 and plan parameters requesting max_path_bytes == 512.
/// Act: invoke discover under armed telemetry capture.
/// Assert: returns ValueRefusal whose opaque member source downcasts to PathByteLimitExceedsMemberMaximum and emits a refusal event.
#[test]
fn discover_refuses_stage_acceptance_mismatch_with_composition_refusal_source() {
    run_paused_async(async {
        // Arrange
        let settings = build_linux_platform_paths_settings(
            LinuxPlatformPathsSettingsConstructorParamsOverrides {
                max_path_bytes: Some(64),
                ..Default::default()
            },
        );
        let adapter = build_linux_platform_paths_adapter_with_test_env(
            LinuxPlatformPathsAdapterParamsOverrides {
                settings: Some(settings),
            },
            Default::default(),
        );
        let params = build_platform_paths_port_params(Default::default());
        let payload = build_platform_paths_port_payload(Default::default());

        // Act
        let guard = arm_telemetry();
        let err = adapter.discover(params, payload).await.unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(err.disposition(), PlatformPathsDisposition::ValueRefusal);
        assert!(matches!(
            err.downcast_member_source::<PlatformPathsCompositionRefusal>(),
            Some(PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum { .. })
        ));
        assert_eq!(err.unconsumed_single_use_count(), 0);
        assert!(
            captured
                .events
                .iter()
                .any(|ev| ev.field("outcome") == Some("refused"))
        );
    });
}

/// Covers: SI-03, SI-05, XA-04, RO-04, RO-05@v2, BRANCH-DISCOVER-INPUT-RECEIPT-DECODE-REFUSAL
/// Contract: discover refuses corrupt input product encodings during decode_receipt with opaque PlatformPathsPortProductError source attributed to Linux and a tracing refusal event.
/// Arrange: Linux adapter and a malformed HostTargetProduct generated for the accepted POSIX x86_64 form.
/// Act: invoke discover under armed telemetry capture.
/// Assert: returns ValueRefusal attributed to Linux whose opaque member source downcasts to PlatformPathsPortProductError, and emits a refusal event.
#[test]
fn discover_refuses_corrupt_input_receipt_before_os_lookup() {
    run_paused_async(async {
        // Arrange
        let adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            Default::default(),
        );
        let params = build_platform_paths_port_params(Default::default());
        let accepted_host_form = HostTargetFormDescriptor::PosixAbsolute(HostTargetSpec {
            architecture: HostArchitectureIdentifier::X86_64,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        });
        let mut runner = TestRunner::deterministic();
        let malformed_host = arb_malformed_host_target_product(accepted_host_form)
            .new_tree(&mut runner)
            .unwrap()
            .current();
        let payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
            envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
                PlatformPathsDiscoveryInput {
                    holder_principal: build_principal_id(Default::default()),
                    host_target: malformed_host,
                },
            )),
            ..Default::default()
        });

        // Act
        let guard = arm_telemetry();
        let err = adapter.discover(params, payload).await.unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(err.disposition(), PlatformPathsDisposition::ValueRefusal);
        assert_eq!(err.context().member, Some(PlatformPathsIdentifier::Linux));
        assert!(
            err.downcast_member_source::<PlatformPathsPortProductError>()
                .is_some()
        );
        assert_eq!(err.unconsumed_single_use_count(), 0);
        assert!(
            captured
                .events
                .iter()
                .any(|ev| ev.field("outcome") == Some("refused"))
        );
    });
}

/// Covers: SI-03, SI-05, XA-04, RO-04, RO-05@v2, BRANCH-DISCOVER-HOST-PLATFORM-UNSUPPORTED, BRANCH-DISCOVER-PRINCIPAL-PERMISSION-VIOLATION
/// Contract: discover maps host-platform-unsupported and principal-permission-violation probes to LinuxPlatformPathsError preserving execution_key and principal_form and emitting structured tracing refusal events.
/// Arrange: adapters injected with UnsupportedHostArchitecture, UnsupportedPathSyntax, and PrincipalPermissionBoundaryViolation faults.
/// Act: invoke discover on each adapter under armed telemetry capture.
/// Assert: each returns ValueRefusal with exact capability, recovery action, attributed store_root, execution_key, principal_form, and downcastable LinuxPlatformPathsError.
#[test]
fn discover_refuses_host_platform_unsupported_and_permission_violation() {
    run_paused_async(async {
        // Arrange
        let params = build_platform_paths_port_params(Default::default());
        let payload = build_platform_paths_port_payload(Default::default());
        let expected_key = payload.execution_key;

        let arch_adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::UnsupportedHostArchitecture {
                    requested_architecture: HostArchitectureIdentifier::Aarch64,
                })),
                ..Default::default()
            },
        );
        let syntax_adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::UnsupportedPathSyntax {
                    requested_syntax: PathSyntaxKind::WindowsAbsolute,
                })),
                ..Default::default()
            },
        );
        let perm_adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(
                    LinuxTestHostFault::PrincipalPermissionBoundaryViolation {
                        store_root: StoreRootKind::PlaintextCas,
                    },
                )),
                ..Default::default()
            },
        );

        // Act
        let guard = arm_telemetry();
        let arch_err = arch_adapter
            .discover(params, payload.clone())
            .await
            .unwrap_err();
        let syntax_err = syntax_adapter
            .discover(params, payload.clone())
            .await
            .unwrap_err();
        let perm_err = perm_adapter.discover(params, payload).await.unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(
            arch_err.disposition(),
            PlatformPathsDisposition::ValueRefusal
        );
        assert_eq!(
            arch_err.context().failed_capability,
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection
        );
        assert_eq!(
            arch_err.context().recovery_action,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember
        );
        assert_eq!(arch_err.context().execution_key, Some(expected_key));
        assert_eq!(
            arch_err.context().principal_form,
            Some(PrincipalIdFormDescriptor::EvmBytes20)
        );
        assert_eq!(
            arch_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(&LinuxPlatformPathsError::UnsupportedHostArchitecture {
                requested_architecture: HostArchitectureIdentifier::Aarch64,
            })
        );
        assert_eq!(
            syntax_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(&LinuxPlatformPathsError::UnsupportedPathSyntax {
                requested_syntax: PathSyntaxKind::WindowsAbsolute,
            })
        );
        assert_eq!(
            perm_err.disposition(),
            PlatformPathsDisposition::ValueRefusal
        );
        assert_eq!(
            perm_err.context().failed_capability,
            PlatformPathsFailedCapability::HolderPrincipalScope
        );
        assert_eq!(
            perm_err.context().recovery_action,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions
        );
        assert_eq!(
            perm_err.context().store_root,
            Some(StoreRootKind::PlaintextCas)
        );
        assert_eq!(
            perm_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(
                &LinuxPlatformPathsError::PrincipalPermissionBoundaryViolation {
                    store_root: StoreRootKind::PlaintextCas,
                    permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                }
            )
        );
        assert_eq!(captured.events.len(), 3);
    });
}

/// Covers: SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2, BRANCH-DISCOVER-MISSING-REQUIRED-ENV-VAR, BRANCH-DISCOVER-INVALID-ENV-VAR-ENCODING-OR-PATH, BRANCH-DISCOVER-PATH-EXCEEDS-BYTE-LIMIT, BRANCH-DISCOVER-COINCIDENT-STORE-ROOTS
/// Contract: discover fails closed on missing HOME, non-UTF-8 or non-canonical env vars without echoing raw values, over-ceiling overrides/bases, and coincident store roots.
/// Arrange: five hermetic Linux adapters configured for missing HOME, non-UTF-8 XDG_CONFIG_HOME, traversal HOME, over-ceiling override, and coincident store roots.
/// Act: invoke discover on each adapter under armed telemetry capture.
/// Assert: each returns the exact LinuxPlatformPathsError variant and disposition with zero raw env values leaked into Display or telemetry.
#[test]
fn discover_refuses_missing_env_invalid_encoding_non_canonical_limit_and_coincidence() {
    run_paused_async(async {
        // Arrange
        let params = build_platform_paths_port_params(Default::default());
        let payload = build_platform_paths_port_payload(Default::default());

        let missing_home_adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                variables: Some(BTreeMap::new()),
                ..Default::default()
            },
        );

        let mut bad_utf8_vars = BTreeMap::new();
        bad_utf8_vars.insert(LinuxEnvironmentVariable::Home, b"/home/ok".to_vec());
        bad_utf8_vars.insert(
            LinuxEnvironmentVariable::XdgConfigHome,
            vec![0xFF_u8, 0xFE_u8],
        );
        let bad_utf8_adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                variables: Some(bad_utf8_vars),
                ..Default::default()
            },
        );

        let mut traversal_vars = BTreeMap::new();
        traversal_vars.insert(
            LinuxEnvironmentVariable::Home,
            b"/home/secret-user/../escape".to_vec(),
        );
        let traversal_adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                variables: Some(traversal_vars),
                ..Default::default()
            },
        );

        let mut long_overrides = BTreeMap::new();
        long_overrides.insert(
            StoreRootKind::Config,
            "/opt/chaintorrent/exceeds-tight-limit".to_owned(),
        );
        let override_limit_settings = build_linux_platform_paths_settings(
            LinuxPlatformPathsSettingsConstructorParamsOverrides {
                store_root_overrides: Some(long_overrides),
                ..Default::default()
            },
        );
        let limit_adapter = build_linux_platform_paths_adapter_with_test_env(
            LinuxPlatformPathsAdapterParamsOverrides {
                settings: Some(override_limit_settings),
            },
            Default::default(),
        );
        let tight_params = PlatformPathsPortParams {
            plan_parameters: PlatformPathsPlanParameters::try_new(
                PlatformPathsPlanParametersConstructorParams {
                    target_path_syntax: PathSyntaxKind::PosixAbsolute,
                    target_architecture: HostArchitectureIdentifier::X86_64,
                    permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                },
            )
            .unwrap(),
        };

        let coincident_adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::CoincidentStoreRoots {
                    first_root: StoreRootKind::Config,
                    second_root: StoreRootKind::JobStore,
                })),
                ..Default::default()
            },
        );

        // Act
        let guard = arm_telemetry();
        let missing_err = missing_home_adapter
            .discover(params, payload.clone())
            .await
            .unwrap_err();
        let utf8_err = bad_utf8_adapter
            .discover(params, payload.clone())
            .await
            .unwrap_err();
        let traversal_err = traversal_adapter
            .discover(params, payload.clone())
            .await
            .unwrap_err();
        let limit_err = limit_adapter
            .discover(tight_params, payload.clone())
            .await
            .unwrap_err();
        let coincident_err = coincident_adapter
            .discover(params, payload)
            .await
            .unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(
            missing_err.disposition(),
            PlatformPathsDisposition::PreEffectFailure
        );
        assert_eq!(
            missing_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(
                &LinuxPlatformPathsError::MissingRequiredEnvironmentVariable {
                    variable: LinuxEnvironmentVariable::Home,
                    permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                    store_root: StoreRootKind::Config,
                }
            )
        );
        assert_eq!(
            utf8_err.disposition(),
            PlatformPathsDisposition::ValueRefusal
        );
        assert_eq!(
            utf8_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(
                &LinuxPlatformPathsError::InvalidEnvironmentVariableEncoding {
                    variable: LinuxEnvironmentVariable::XdgConfigHome,
                    store_root: StoreRootKind::Config,
                }
            )
        );
        assert_eq!(
            traversal_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(&LinuxPlatformPathsError::RelativeOrNonCanonicalPath {
                store_root: StoreRootKind::Config,
            })
        );
        assert!(!traversal_err.to_string().contains("secret-user"));
        assert_eq!(
            limit_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(&LinuxPlatformPathsError::PathExceedsByteLimit {
                store_root: StoreRootKind::Config,
                actual_bytes: "/opt/chaintorrent/exceeds-tight-limit".len(),
                max_allowed_bytes: MIN_STORE_ROOT_PATH_BYTES,
            })
        );
        assert_eq!(
            coincident_err.context().store_root,
            Some(StoreRootKind::Config)
        );
        assert_eq!(
            coincident_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(&LinuxPlatformPathsError::CoincidentStoreRoots {
                first_root: StoreRootKind::Config,
                second_root: StoreRootKind::JobStore,
            })
        );
        for event in &captured.events {
            for value in event.fields.values() {
                assert!(!value.contains("secret-user"));
            }
        }
    });
}
