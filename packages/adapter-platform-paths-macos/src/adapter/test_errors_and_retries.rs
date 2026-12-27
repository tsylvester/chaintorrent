//! Unit tests covering pre-decode refusals, receipt-decode failures, host/scope value refusals, missing base dirs, unretryable transients, deadline exhaustion, retry exhaustion/recovery, and layout limit/coincidence refusals for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicU8;

use boundary_wrappers::idempotency_primitives::build_execution_stage_idempotency_key;
use platform_paths_port::acceptance::PlatformPathsCompositionRefusal;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, MIN_DISCOVERY_DEADLINE_MILLIS, MIN_RETRY_BACKOFF_MILLIS,
    MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsIdentifier, PlatformPathsInputSlot,
    PlatformPathsPlanParametersConstructorParamsOverrides, PlatformPathsSlot,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootKind,
    build_platform_paths_plan_parameters,
};
use platform_paths_port::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRefusalDetail,
};
use platform_paths_port::port::{
    HostTargetProductConstructorParamsOverrides, HostTargetViewOverrides, IPlatformPathsPort,
    PlatformPathsDiscoveryInputOverrides, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
    PlatformPathsPortPayload, PlatformPathsPortProductError, arb_malformed_host_target_product,
    build_host_target_product, build_host_target_view, build_platform_paths_discovery_input,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config as ProptestConfig, TestRng, TestRunner};

use crate::error::{MacosDirectorySourceKind, MacosPlatformPathsError};
use crate::settings::{
    DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_PATH_BYTES,
    MacosPlatformPathsSettingsConstructorParamsOverrides, build_macos_platform_paths_settings,
};

use super::interface::MacosHostDirectoryProbe;
use super::{
    MacosPlatformPathsAdapter, ValidatedMacosPlatformPathsAdapterParams,
    ValidatedMacosPlatformPathsAdapterParamsOverrides, build_macos_platform_paths_adapter,
    build_validated_macos_platform_paths_adapter_params,
};

fn build_paused_runtime() -> Result<tokio::runtime::Runtime, std::io::Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
}

fn default_posix_request(
    max_path_bytes: u16,
) -> (PlatformPathsPortParams, PlatformPathsPortPayload) {
    let plan_parameters = build_platform_paths_plan_parameters(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            target_path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            target_architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
            max_path_bytes: Some(max_path_bytes),
        },
    );
    let host_target = build_host_target_product(HostTargetProductConstructorParamsOverrides {
        view: Some(build_host_target_view(HostTargetViewOverrides {
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
        })),
        ..HostTargetProductConstructorParamsOverrides::default()
    });
    let input = build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
        host_target: Some(host_target),
        ..PlatformPathsDiscoveryInputOverrides::default()
    });
    let payload = PlatformPathsPortPayload {
        execution_key: build_execution_stage_idempotency_key(Default::default()),
        envelope: PlatformPathsInvocationEnvelope::Fresh(input),
    };
    (PlatformPathsPortParams { plan_parameters }, payload)
}

// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-MACOS-DISCOVER-PRE-DECODE-INPUT-SLOT-REFUSAL, BRANCH-MACOS-DISCOVER-PRE-DECODE-STAGE-REFUSAL, BRANCH-MACOS-DISCOVER-INPUT-RECEIPT-REFUSAL
// Contract: Pre-decode acceptance refuses input-slot mismatches with ReceiptFormRefusal, refuses stage-level plan mismatches with opaque PlatformPathsCompositionRefusal, and receipt decoding refuses malformed HostTargetProduct encodings with opaque PlatformPathsPortProductError.
// Arrange: Healthy macOS adapter with (a) WindowsAbsolute HostTarget, (b) WindowsAbsolute plan and over-member-limit plan, and (c) a malformed HostTargetProduct from arb_malformed_host_target_product.
// Act: Invoke discover for each refusal case on a paused Tokio runtime.
// Assert: Each returns ValueRefusal attributed to Macos with zero unconsumed single-use wrappers and exact refusal detail or downcasted opaque member source.
#[test]
fn discover_refuses_pre_decode_input_slot_stage_and_receipt_decode_errors()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let runtime = build_paused_runtime()?;
    let adapter = build_macos_platform_paths_adapter(Default::default());

    // (a) Input-slot mismatch: WindowsAbsolute HostTarget
    let (slot_params, mut slot_payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let windows_host = build_host_target_product(HostTargetProductConstructorParamsOverrides {
        view: Some(build_host_target_view(HostTargetViewOverrides {
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
        })),
        ..HostTargetProductConstructorParamsOverrides::default()
    });
    slot_payload.envelope = PlatformPathsInvocationEnvelope::Fresh(
        build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
            host_target: Some(windows_host),
            ..PlatformPathsDiscoveryInputOverrides::default()
        }),
    );

    // Act & Assert (a)
    let Err(slot_err) = runtime.block_on(adapter.discover(slot_params, slot_payload)) else {
        panic!("WindowsAbsolute HostTarget must fail pre-decode acceptance");
    };
    assert_eq!(
        slot_err.disposition(),
        PlatformPathsDisposition::ValueRefusal
    );
    assert_eq!(
        slot_err.context().member,
        Some(PlatformPathsIdentifier::Macos)
    );
    assert_eq!(slot_err.unconsumed_single_use_count(), 0);
    assert_eq!(
        slot_err.refusal_detail(),
        Some(&PlatformPathsRefusalDetail::ReceiptFormRefusal {
            expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
        })
    );

    // (b1) Stage refusal: PlanPathSyntaxMismatch
    let (mut stage_params, stage_payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    stage_params.plan_parameters = build_platform_paths_plan_parameters(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            target_path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            target_architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
            max_path_bytes: Some(DEFAULT_MACOS_MAX_PATH_BYTES),
        },
    );
    let Err(stage_err) = runtime.block_on(adapter.discover(stage_params, stage_payload)) else {
        panic!("WindowsAbsolute plan must fail pre-decode stage acceptance");
    };
    assert_eq!(
        stage_err.disposition(),
        PlatformPathsDisposition::ValueRefusal
    );
    assert_eq!(stage_err.unconsumed_single_use_count(), 0);
    assert_eq!(
        stage_err.downcast_member_source::<PlatformPathsCompositionRefusal>(),
        Some(&PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch {
            member: PlatformPathsIdentifier::Macos,
            declared_path_syntax: PathSyntaxKind::PosixAbsolute,
            planned_path_syntax: PathSyntaxKind::WindowsAbsolute,
        })
    );

    // (b2) Stage refusal: PathByteLimitExceedsMemberMaximum
    let (limit_params, limit_payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES + 1);
    let Err(limit_err) = runtime.block_on(adapter.discover(limit_params, limit_payload)) else {
        panic!("over-member-max path_byte_limit must fail pre-decode stage acceptance");
    };
    assert_eq!(
        limit_err.disposition(),
        PlatformPathsDisposition::ValueRefusal
    );
    assert!(matches!(
        limit_err.downcast_member_source::<PlatformPathsCompositionRefusal>(),
        Some(PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum { .. })
    ));

    // (c) Receipt-decode refusal: malformed HostTargetProduct encoding
    let (receipt_params, mut receipt_payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let expected_host_form = receipt_payload.input_forms().host_target;
    let mut runner = TestRunner::new_with_rng(
        ProptestConfig::default(),
        TestRng::from_seed(proptest::test_runner::RngAlgorithm::ChaCha, &[0x5A_u8; 32]),
    );
    let malformed_host = arb_malformed_host_target_product(expected_host_form)
        .new_tree(&mut runner)
        .map_err(|reason| format!("failed to synthesize malformed host target: {reason}"))?
        .current();
    receipt_payload.envelope = PlatformPathsInvocationEnvelope::Fresh(
        build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
            host_target: Some(malformed_host),
            ..PlatformPathsDiscoveryInputOverrides::default()
        }),
    );
    let Err(receipt_err) = runtime.block_on(adapter.discover(receipt_params, receipt_payload))
    else {
        panic!("malformed HostTargetProduct must fail receipt decoding");
    };
    assert_eq!(
        receipt_err.disposition(),
        PlatformPathsDisposition::ValueRefusal
    );
    assert_eq!(
        receipt_err.context().member,
        Some(PlatformPathsIdentifier::Macos)
    );
    assert_eq!(receipt_err.unconsumed_single_use_count(), 0);
    assert!(
        receipt_err
            .downcast_member_source::<PlatformPathsPortProductError>()
            .is_some()
    );
    Ok(())
}

// Covers: SI-03, SI-05, XA-04, BRANCH-MACOS-DISCOVER-HOST-OR-SCOPE-VALUE-REFUSAL, BRANCH-MACOS-DISCOVER-MISSING-BASE-DIR-OR-UNRETRYABLE-TRANSIENT
// Contract: Host/scope value refusals and missing-base-dir or unretryable transient failures fail closed without retrying, preserving disposition, capability, and exact downcasted MacosPlatformPathsError.
// Arrange: Table of StaticError host/scope refusals, NonExclusiveScope, MissingBaseDir, zero-retry transient failure, and unconfigured transient failure class.
// Act: Invoke discover for each probe case.
// Assert: Value refusals return ValueRefusal, missing-base-dir and unretryable transient return PreEffectFailure with attempts_made == 1, and every error downcasts to the exact MacosPlatformPathsError.
#[test]
fn discover_fails_closed_on_host_scope_missing_base_and_unretryable_transient_errors()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let runtime = build_paused_runtime()?;
    let base_params = build_validated_macos_platform_paths_adapter_params(Default::default());

    let value_refusal_cases = [
        (
            MacosHostDirectoryProbe::StaticError(
                MacosPlatformPathsError::UnsupportedHostOperatingSystem,
            ),
            MacosPlatformPathsError::UnsupportedHostOperatingSystem,
        ),
        (
            MacosHostDirectoryProbe::StaticError(
                MacosPlatformPathsError::UnsupportedHostArchitecture {
                    architecture: HostArchitectureIdentifier::Aarch64,
                },
            ),
            MacosPlatformPathsError::UnsupportedHostArchitecture {
                architecture: HostArchitectureIdentifier::Aarch64,
            },
        ),
        (
            MacosHostDirectoryProbe::StaticError(MacosPlatformPathsError::UnsupportedPathSyntax {
                actual_syntax: PathSyntaxKind::WindowsAbsolute,
            }),
            MacosPlatformPathsError::UnsupportedPathSyntax {
                actual_syntax: PathSyntaxKind::WindowsAbsolute,
            },
        ),
        (
            MacosHostDirectoryProbe::NonExclusiveScope {
                store_root: StoreRootKind::Config,
            },
            MacosPlatformPathsError::NonExclusivePermissionScope {
                store_root: StoreRootKind::Config,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            },
        ),
    ];

    for (probe, expected_source) in value_refusal_cases {
        let adapter =
            MacosPlatformPathsAdapter::from_validated_with_probe(base_params.clone(), probe);
        let (params, payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
        let Err(err) = runtime.block_on(adapter.discover(params, payload)) else {
            panic!("host/scope refusal probe must return Err");
        };
        assert_eq!(err.disposition(), PlatformPathsDisposition::ValueRefusal);
        assert_eq!(err.context().member, Some(PlatformPathsIdentifier::Macos));
        assert_eq!(err.unconsumed_single_use_count(), 0);
        assert_eq!(
            err.downcast_member_source::<MacosPlatformPathsError>(),
            Some(&expected_source)
        );
    }

    // MissingMacosBaseDirectory
    let missing_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        base_params,
        MacosHostDirectoryProbe::MissingBaseDir {
            source: MacosDirectorySourceKind::HomeEnvironment,
        },
    );
    let (params, payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let Err(missing_err) = runtime.block_on(missing_adapter.discover(params, payload)) else {
        panic!("MissingBaseDir probe must return Err");
    };
    assert_eq!(
        missing_err.disposition(),
        PlatformPathsDisposition::PreEffectFailure
    );
    assert_eq!(
        missing_err.downcast_member_source::<MacosPlatformPathsError>(),
        Some(&MacosPlatformPathsError::MissingMacosBaseDirectory {
            source: MacosDirectorySourceKind::HomeEnvironment,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        })
    );

    // Unretryable transient: max_retry_attempts == 0
    let zero_retry_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 0,
                retry_base_backoff_millis: 0,
                retryable_transient_failures: BTreeSet::new(),
            }),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let zero_retry_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        ValidatedMacosPlatformPathsAdapterParams {
            settings: zero_retry_settings,
        },
        MacosHostDirectoryProbe::TransientCountdown {
            source: MacosDirectorySourceKind::HomeEnvironment,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            remaining_failures: AtomicU8::new(1),
            home_dir: "/Users/ct-holder".to_owned(),
            tmp_dir: None,
        },
    );
    let (params, payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let Err(zero_retry_err) = runtime.block_on(zero_retry_adapter.discover(params, payload)) else {
        panic!("zero-retry transient probe must fail immediately");
    };
    assert_eq!(
        zero_retry_err.disposition(),
        PlatformPathsDisposition::PreEffectFailure
    );
    assert_eq!(
        zero_retry_err.downcast_member_source::<MacosPlatformPathsError>(),
        Some(&MacosPlatformPathsError::TransientOsDiscoveryFailure {
            source: MacosDirectorySourceKind::HomeEnvironment,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            attempts_made: 1,
        })
    );

    // Unretryable transient: failure_class not in retryable_transient_failures
    let selective_retry_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 2,
                retry_base_backoff_millis: MIN_RETRY_BACKOFF_MILLIS,
                retryable_transient_failures: BTreeSet::from([
                    PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                ]),
            }),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let selective_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        ValidatedMacosPlatformPathsAdapterParams {
            settings: selective_retry_settings,
        },
        MacosHostDirectoryProbe::TransientCountdown {
            source: MacosDirectorySourceKind::ApplicationSupportDirectory,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            remaining_failures: AtomicU8::new(1),
            home_dir: "/Users/ct-holder".to_owned(),
            tmp_dir: None,
        },
    );
    let (params, payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let Err(selective_err) = runtime.block_on(selective_adapter.discover(params, payload)) else {
        panic!("unadmitted transient failure class must fail immediately without retry");
    };
    assert_eq!(
        selective_err.downcast_member_source::<MacosPlatformPathsError>(),
        Some(&MacosPlatformPathsError::TransientOsDiscoveryFailure {
            source: MacosDirectorySourceKind::ApplicationSupportDirectory,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            attempts_made: 1,
        })
    );
    Ok(())
}

// Covers: SI-03, ST-02, XA-04, BRANCH-MACOS-DISCOVER-DEADLINE-EXCEEDED, BRANCH-MACOS-DISCOVER-TRANSIENT-RETRY-EXHAUSTED, BRANCH-MACOS-DISCOVER-LAYOUT-LIMIT-OR-COINCIDENCE-REFUSAL, BRANCH-MACOS-DISCOVER-SIX-STORE-ROOTS-SUCCESS
// Contract: Pending lookups exceed deadline_millis under tokio::time::timeout; retryable transients exhaust at 1 + max_retry_attempts or recover within budget; oversized overrides/roots and coinciding roots fail closed with ValueRefusal.
// Arrange: Paused Tokio runtime with PendingForever, TransientCountdown (exhausted and recovering), OversizedRoot, over-limit explicit override, and CoincidingBaseDirs adapters.
// Act: Invoke discover for each scenario.
// Assert: DeadlineExceeded, TransientOsDiscoveryFailure(attempts_made = 3), recovery Ok, StoreRootPathExceedsLimit, and CoincidingStoreRoots match exact expected dispositions and member sources.
#[test]
fn discover_enforces_deadlines_retries_recovery_and_layout_refusals()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let runtime = build_paused_runtime()?;

    // 1. Deadline exceeded
    let deadline_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: MIN_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 0,
                retry_base_backoff_millis: 0,
                retryable_transient_failures: BTreeSet::new(),
            }),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let deadline_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        ValidatedMacosPlatformPathsAdapterParams {
            settings: deadline_settings,
        },
        MacosHostDirectoryProbe::PendingForever {
            source: MacosDirectorySourceKind::HomeEnvironment,
        },
    );
    let (params, payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let Err(deadline_err) = runtime.block_on(deadline_adapter.discover(params, payload)) else {
        panic!("PendingForever probe must trigger DiscoveryDeadlineExceeded");
    };
    assert_eq!(
        deadline_err.disposition(),
        PlatformPathsDisposition::PreEffectFailure
    );
    assert_eq!(
        deadline_err.context().failed_capability,
        PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
    );
    assert_eq!(
        deadline_err.downcast_member_source::<MacosPlatformPathsError>(),
        Some(&MacosPlatformPathsError::DiscoveryDeadlineExceeded {
            source: MacosDirectorySourceKind::HomeEnvironment,
            deadline_millis: MIN_DISCOVERY_DEADLINE_MILLIS,
        })
    );

    // 2. Retry exhausted (max_retry_attempts = 2 -> attempts_made = 3)
    let retry_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 2,
                retry_base_backoff_millis: MIN_RETRY_BACKOFF_MILLIS,
                retryable_transient_failures: BTreeSet::from([
                    PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                ]),
            }),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let exhausted_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        ValidatedMacosPlatformPathsAdapterParams {
            settings: retry_settings.clone(),
        },
        MacosHostDirectoryProbe::TransientCountdown {
            source: MacosDirectorySourceKind::HomeEnvironment,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            remaining_failures: AtomicU8::new(5),
            home_dir: "/Users/ct-holder".to_owned(),
            tmp_dir: None,
        },
    );
    let (params, payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let Err(exhausted_err) = runtime.block_on(exhausted_adapter.discover(params, payload)) else {
        panic!("transient countdown exceeding retry budget must fail");
    };
    assert_eq!(
        exhausted_err.disposition(),
        PlatformPathsDisposition::PreEffectFailure
    );
    assert_eq!(
        exhausted_err.downcast_member_source::<MacosPlatformPathsError>(),
        Some(&MacosPlatformPathsError::TransientOsDiscoveryFailure {
            source: MacosDirectorySourceKind::HomeEnvironment,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            attempts_made: 3,
        })
    );

    // 3. Transient retry recovery (remaining_failures = 2 <= max_retry_attempts = 2)
    let recovering_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        ValidatedMacosPlatformPathsAdapterParams {
            settings: retry_settings,
        },
        MacosHostDirectoryProbe::TransientCountdown {
            source: MacosDirectorySourceKind::HomeEnvironment,
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            remaining_failures: AtomicU8::new(2),
            home_dir: "/Users/ct-holder".to_owned(),
            tmp_dir: None,
        },
    );
    let (params, payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let recovered = runtime.block_on(recovering_adapter.discover(params, payload))?;
    assert_eq!(recovered.store_roots().len(), 6);

    // 4. Layout refusal: OversizedRoot probe and over-plan-limit explicit override
    let oversized_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        build_validated_macos_platform_paths_adapter_params(Default::default()),
        MacosHostDirectoryProbe::OversizedRoot {
            store_root: StoreRootKind::Config,
        },
    );
    let (params, payload) = default_posix_request(64);
    let Err(oversized_err) = runtime.block_on(oversized_adapter.discover(params, payload)) else {
        panic!("OversizedRoot probe must fail with StoreRootPathExceedsLimit");
    };
    assert_eq!(
        oversized_err.disposition(),
        PlatformPathsDisposition::ValueRefusal
    );
    assert_eq!(
        oversized_err.context().failed_capability,
        PlatformPathsFailedCapability::StoreRootDirectoryLayout
    );
    assert!(matches!(
        oversized_err.downcast_member_source::<MacosPlatformPathsError>(),
        Some(MacosPlatformPathsError::StoreRootPathExceedsLimit {
            store_root: StoreRootKind::Config,
            ..
        })
    ));

    let mut long_overrides = BTreeMap::new();
    long_overrides.insert(
        StoreRootKind::Config,
        "/Users/ct-holder/very-long-explicit-config-override".to_owned(),
    );
    let override_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            store_root_overrides: Some(long_overrides),
            ..MacosPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let over_limit_override_adapter =
        build_macos_platform_paths_adapter(ValidatedMacosPlatformPathsAdapterParamsOverrides {
            settings: Some(override_settings),
        });
    let (tight_params, tight_payload) = default_posix_request(MIN_STORE_ROOT_PATH_BYTES);
    let Err(over_limit_err) =
        runtime.block_on(over_limit_override_adapter.discover(tight_params, tight_payload))
    else {
        panic!("explicit override exceeding plan path_byte_limit must fail closed");
    };
    assert!(matches!(
        over_limit_err.downcast_member_source::<MacosPlatformPathsError>(),
        Some(MacosPlatformPathsError::StoreRootPathExceedsLimit {
            store_root: StoreRootKind::Config,
            ..
        })
    ));

    // 5. Layout refusal: CoincidingBaseDirs
    let coinciding_adapter = MacosPlatformPathsAdapter::from_validated_with_probe(
        build_validated_macos_platform_paths_adapter_params(Default::default()),
        MacosHostDirectoryProbe::CoincidingBaseDirs,
    );
    let (params, payload) = default_posix_request(DEFAULT_MACOS_MAX_PATH_BYTES);
    let Err(coinciding_err) = runtime.block_on(coinciding_adapter.discover(params, payload)) else {
        panic!("CoincidingBaseDirs probe must fail with CoincidingStoreRoots");
    };
    assert_eq!(
        coinciding_err.disposition(),
        PlatformPathsDisposition::ValueRefusal
    );
    assert_eq!(
        coinciding_err.context().failed_capability,
        PlatformPathsFailedCapability::StoreRootDirectoryLayout
    );
    assert_eq!(
        coinciding_err.downcast_member_source::<MacosPlatformPathsError>(),
        Some(&MacosPlatformPathsError::CoincidingStoreRoots {
            left_root: StoreRootKind::Config,
            right_root: StoreRootKind::PlaintextCas,
        })
    );
    Ok(())
}
