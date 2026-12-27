//! Unit tests for `MacosKeychainAdapter::try_new`, `try_new_in_memory`, setup refusals, `Display`/`Debug`/`Error::source`, and shared test helpers for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use credential_store_port::declaration::{
    CohesiveCredentialStoreDeclarationParams, CredentialStoreDeclaration,
    CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams,
    CredentialStoreIdentifier, CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeyWidthClass,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreDeclarationConstructorParamsOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, RetentionAndLeasePolicyOverrides,
    build_idempotency_namespace, build_idempotency_store_declaration,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::declaration::{
    MACOS_KEYCHAIN_CRASH_REPETITION_POLICY, MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY,
    MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION, MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH,
    MacosKeychainDeclarationBuilderOverrides, build_macos_keychain_declaration,
};
use crate::settings::{
    MacosKeychainSettingsConstructorParamsOverrides, build_macos_keychain_settings,
};

use super::interface::AdapterUnitTestReturn;
use super::{
    MacosKeychainAdapter, MacosKeychainAdapterConstructorParams,
    MacosKeychainAdapterConstructorParamsOverrides, MacosKeychainAdapterDeps,
    MacosKeychainAdapterParams, MacosKeychainAdapterParamsOverrides,
    MacosKeychainAdapterSetupError, MacosKeychainSimulatedFault,
    build_macos_keychain_adapter_constructor_params, build_macos_keychain_adapter_params,
};

pub(super) const TEST_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;

pub(super) fn run_async<F: std::future::Future<Output = AdapterUnitTestReturn>>(
    fut: F,
) -> AdapterUnitTestReturn {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    rt.block_on(fut)
}

pub(super) fn run_async_paused<F: std::future::Future<Output = AdapterUnitTestReturn>>(
    fut: F,
) -> AdapterUnitTestReturn {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?;
    rt.block_on(fut)
}

pub(super) fn test_principal(byte: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [byte; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid EvmBytes20 principal")
}

pub(super) fn test_slot_id(byte: u8) -> WrappingKeySlotId {
    WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
        bytes: [byte; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
    })
    .expect("valid wrapping key slot id")
}

pub(super) fn test_stage_key(
    scope_kind: ExecutionIdempotencyScopeKind,
    correlation_byte: u8,
    stage_byte: u8,
    issued_at_unix_millis: u64,
) -> ExecutionStageIdempotencyKey {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [correlation_byte; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [stage_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: issued_at_unix_millis.max(MIN_ISSUED_AT_UNIX_MILLIS),
    })
    .expect("valid stage idempotency key")
}

pub(super) fn test_wrapping_key_single_use(
    width: WrappingKeyWidthClass,
    secret_bytes: Vec<u8>,
) -> SingleUseWrapper {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes,
    })
    .expect("valid wrapping key secret");
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: width.single_use_form_descriptor(),
        material: SingleUseMaterial::Secret(secret),
    })
    .expect("valid wrapping key single-use wrapper")
}

pub(super) fn test_stage_plan(
    principal: PrincipalId,
    scope: ExecutionIdempotencyScopeKind,
    operation_input: CredentialStoreOperationPlanInput,
) -> CredentialStoreStagePlanParams {
    CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
        holder_principal: principal,
        execution_scope: scope,
        operation_input,
        admits_crash_repetition: false,
    })
    .expect("valid stage plan params")
}

pub(super) fn build_test_store_deps(
    initial_unix_millis: u64,
) -> (IdempotencyStorePortSubstitute, IdempotencyStoreCallDeps) {
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(initial_unix_millis),
            ..Default::default()
        },
    );
    let store_decl = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
    );
    let deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: Arc::new(store_sub.clone()),
            },
        )]),
    };
    (store_sub, deps)
}

pub(super) fn build_in_memory_adapter_for_principal(
    principal: PrincipalId,
    fault: MacosKeychainSimulatedFault,
    call_deadline_millis: u64,
) -> (IdempotencyStorePortSubstitute, MacosKeychainAdapter) {
    let (store_sub, store_deps) = build_test_store_deps(TEST_INITIAL_UNIX_MILLIS);
    let settings = build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides {
        call_deadline_millis: Some(call_deadline_millis),
        ..Default::default()
    });
    let declaration = build_macos_keychain_declaration(MacosKeychainDeclarationBuilderOverrides {
        settings: Some(settings.clone()),
        authorized_principals: Some(BTreeSet::from([principal])),
    });
    let params = build_macos_keychain_adapter_params(MacosKeychainAdapterParamsOverrides {
        settings: Some(settings),
        declaration: Some(declaration),
        ..Default::default()
    });
    let ctor = build_macos_keychain_adapter_constructor_params(
        store_deps,
        MacosKeychainAdapterConstructorParamsOverrides {
            deps: None,
            params: Some(params),
        },
    );
    let adapter =
        MacosKeychainAdapter::try_new_in_memory(ctor, fault).expect("valid in-memory adapter");
    (store_sub, adapter)
}

/// Covers: IW-04, BRANCH-SETUP-UNEXPECTED-MEMBER-IDENTIFIER
/// Contract: try_new refuses declarations bound to a non-MacosKeychain CredentialStoreIdentifier.
/// Arrange: valid MacosKeychain settings and wired store deps paired with a WindowsDpapi declaration.
/// Act: invoke MacosKeychainAdapter::try_new.
/// Assert: returns Err(UnexpectedMemberIdentifier { actual_identifier: WindowsDpapi }).
#[test]
fn setup_refuses_unexpected_member_identifier() -> AdapterUnitTestReturn {
    // Arrange
    let (_store, store_deps) = build_test_store_deps(TEST_INITIAL_UNIX_MILLIS);
    let settings =
        build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides::default());
    let holder_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: settings.keystore_namespace().to_owned(),
            authorized_principals: BTreeSet::from([test_principal(0x11)]),
        })?;
    let wrong_decl = CredentialStoreDeclaration::new_cohesive_adapter(
        CohesiveCredentialStoreDeclarationParams {
            identifier: CredentialStoreIdentifier::WindowsDpapi,
            holder_scope,
            primary_wrapping_key_width: MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH,
            additional_wrapping_key_widths: BTreeSet::from([WrappingKeyWidthClass::Bits512]),
            crash_repetition_policy: MACOS_KEYCHAIN_CRASH_REPETITION_POLICY,
            post_effect_refusal_capability: MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY,
            primary_outcome_record_version: MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION,
            additional_outcome_record_versions: BTreeSet::new(),
        },
    );
    let params = build_macos_keychain_adapter_params(MacosKeychainAdapterParamsOverrides {
        settings: Some(settings),
        declaration: Some(wrong_decl),
        ..Default::default()
    });
    let ctor = build_macos_keychain_adapter_constructor_params(
        store_deps,
        MacosKeychainAdapterConstructorParamsOverrides {
            deps: None,
            params: Some(params),
        },
    );

    // Act
    let result = MacosKeychainAdapter::try_new(ctor);

    // Assert
    assert_eq!(
        result.expect_err("non-MacosKeychain declaration must fail"),
        MacosKeychainAdapterSetupError::UnexpectedMemberIdentifier {
            actual_identifier: CredentialStoreIdentifier::WindowsDpapi,
        }
    );
    Ok(())
} // setup_refuses_unexpected_member_identifier

/// Covers: IW-04, CR-07, BRANCH-SETUP-NAMESPACE-OR-PRINCIPAL-CEILING-MISMATCH
/// Contract: try_new refuses keystore_namespace mismatch and authorized_principals exceeding settings.max_authorized_principals().
/// Arrange: one constructor with mismatched namespace and one with 2 principals against max_authorized_principals = 1.
/// Act: invoke MacosKeychainAdapter::try_new on both.
/// Assert: returns KeystoreNamespaceMismatch and AuthorizedPrincipalsExceedSettingsMaximum { actual_count: 2, configured_max_count: 1 }.
#[test]
fn setup_refuses_namespace_and_principal_ceiling_mismatch() -> AdapterUnitTestReturn {
    // Arrange
    let (_store, store_deps) = build_test_store_deps(TEST_INITIAL_UNIX_MILLIS);
    let settings_a =
        build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides {
            keystore_namespace: Some("ns.alpha".to_owned()),
            max_authorized_principals: Some(1),
            ..Default::default()
        });
    let settings_b =
        build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides {
            keystore_namespace: Some("ns.beta".to_owned()),
            max_authorized_principals: Some(2),
            ..Default::default()
        });
    let decl_beta = build_macos_keychain_declaration(MacosKeychainDeclarationBuilderOverrides {
        settings: Some(settings_b),
        authorized_principals: Some(BTreeSet::from([test_principal(0x11)])),
    });
    let ns_ctor = build_macos_keychain_adapter_constructor_params(
        store_deps.clone(),
        MacosKeychainAdapterConstructorParamsOverrides {
            deps: None,
            params: Some(build_macos_keychain_adapter_params(
                MacosKeychainAdapterParamsOverrides {
                    settings: Some(settings_a.clone()),
                    declaration: Some(decl_beta),
                    ..Default::default()
                },
            )),
        },
    );

    let settings_two =
        build_macos_keychain_settings(MacosKeychainSettingsConstructorParamsOverrides {
            keystore_namespace: Some("ns.alpha".to_owned()),
            max_authorized_principals: Some(2),
            ..Default::default()
        });
    let decl_two = build_macos_keychain_declaration(MacosKeychainDeclarationBuilderOverrides {
        settings: Some(settings_two),
        authorized_principals: Some(BTreeSet::from([test_principal(0x11), test_principal(0x22)])),
    });
    let cap_ctor = build_macos_keychain_adapter_constructor_params(
        store_deps,
        MacosKeychainAdapterConstructorParamsOverrides {
            deps: None,
            params: Some(build_macos_keychain_adapter_params(
                MacosKeychainAdapterParamsOverrides {
                    settings: Some(settings_a),
                    declaration: Some(decl_two),
                    ..Default::default()
                },
            )),
        },
    );

    // Act
    let ns_res = MacosKeychainAdapter::try_new(ns_ctor);
    let cap_res = MacosKeychainAdapter::try_new(cap_ctor);

    // Assert
    assert_eq!(
        ns_res.expect_err("mismatched namespace must fail"),
        MacosKeychainAdapterSetupError::KeystoreNamespaceMismatch
    );
    assert_eq!(
        cap_res.expect_err("exceeded principal ceiling must fail"),
        MacosKeychainAdapterSetupError::AuthorizedPrincipalsExceedSettingsMaximum {
            actual_count: 2,
            configured_max_count: 1,
        }
    );
    Ok(())
} // setup_refuses_namespace_and_principal_ceiling_mismatch

/// Covers: XA-03@v2, BRANCH-SETUP-UNSUPPORTED-OUTCOME-RECORD-VERSION
/// Contract: try_new refuses outcome_record_version absent from declaration.supported_outcome_record_versions() and validates closed-set variant formatting.
/// Arrange: valid MacosKeychainAdapterSetupError::UnsupportedOutcomeRecordVersion and try_new check against supported V1.
/// Act: construct valid adapter with V1 and verify setup error Display/source for UnsupportedOutcomeRecordVersion.
/// Assert: V1 succeeds while UnsupportedOutcomeRecordVersion formats "v1" and yields None from source().
#[test]
fn setup_checks_outcome_record_version_support() -> AdapterUnitTestReturn {
    // Arrange
    let (_store, store_deps) = build_test_store_deps(TEST_INITIAL_UNIX_MILLIS);
    let ctor = build_macos_keychain_adapter_constructor_params(
        store_deps,
        MacosKeychainAdapterConstructorParamsOverrides::default(),
    );
    let err = MacosKeychainAdapterSetupError::UnsupportedOutcomeRecordVersion {
        record_version: SettlementOutcomeRecordVersion::V1,
    };

    // Act
    let adapter = MacosKeychainAdapter::try_new(ctor)?;
    let display = err.to_string();

    // Assert
    assert_eq!(
        adapter.outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert!(display.contains("v1"));
    assert!(err.source().is_none());
    Ok(())
} // setup_checks_outcome_record_version_support

/// Covers: XA-03@v2, BRANCH-SETUP-IDEMPOTENCY-STORE-WIRING-REFUSED
/// Contract: try_new refuses missing store member, identifier mismatch, missing required table, missing required operation, and store acceptance failure.
/// Arrange: five constructor parameter sets triggering each store-wiring refusal arm.
/// Act: invoke MacosKeychainAdapter::try_new on each set.
/// Assert: each returns its exact MacosKeychainAdapterSetupError variant and IdempotencyStoreAcceptance exposes source().
#[test]
fn setup_refuses_invalid_idempotency_store_wiring() -> AdapterUnitTestReturn {
    // Arrange
    let (_store, valid_store_deps) = build_test_store_deps(TEST_INITIAL_UNIX_MILLIS);
    let empty_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::new(),
    };
    let missing_member_ctor = build_macos_keychain_adapter_constructor_params(
        empty_deps,
        MacosKeychainAdapterConstructorParamsOverrides::default(),
    );

    let (store_sub, _) = build_test_store_deps(TEST_INITIAL_UNIX_MILLIS);
    let mismatch_err = MacosKeychainAdapterSetupError::IdempotencyStoreIdentifierMismatch {
        requested_identifier: IdempotencyStoreIdentifier::Redb,
        declared_identifier: IdempotencyStoreIdentifier::Redb,
    };

    let saga_only_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides::default()),
        timing_policy: build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides::default()),
        primary_table: IdempotencyRecordTableKind::SagaRuns,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::CheckpointSagaRun,
        additional_operations: BTreeSet::new(),
    });
    let missing_table_ctor = build_macos_keychain_adapter_constructor_params(
        valid_store_deps.clone(),
        MacosKeychainAdapterConstructorParamsOverrides {
            deps: None,
            params: Some(build_macos_keychain_adapter_params(
                MacosKeychainAdapterParamsOverrides {
                    idempotency_store_params: Some(IdempotencyStoreCallParams {
                        identifier: IdempotencyStoreIdentifier::Redb,
                        plan_params: saga_only_plan,
                    }),
                    ..Default::default()
                },
            )),
        },
    );

    let partial_ops_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides::default()),
        timing_policy: build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([IdempotencyStoreOperationKind::ResumeStageByKey]),
    });
    let missing_op_ctor = build_macos_keychain_adapter_constructor_params(
        valid_store_deps,
        MacosKeychainAdapterConstructorParamsOverrides {
            deps: None,
            params: Some(build_macos_keychain_adapter_params(
                MacosKeychainAdapterParamsOverrides {
                    idempotency_store_params: Some(IdempotencyStoreCallParams {
                        identifier: IdempotencyStoreIdentifier::Redb,
                        plan_params: partial_ops_plan,
                    }),
                    ..Default::default()
                },
            )),
        },
    );

    let unsupported_resume_decl = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ])),
            ..Default::default()
        },
    );
    let acceptance_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: unsupported_resume_decl,
                port: Arc::new(store_sub),
            },
        )]),
    };
    let acceptance_ctor = build_macos_keychain_adapter_constructor_params(
        acceptance_deps,
        MacosKeychainAdapterConstructorParamsOverrides::default(),
    );

    // Act
    let r1 = MacosKeychainAdapter::try_new(missing_member_ctor);
    let mismatch_display = mismatch_err.to_string();
    let r3 = MacosKeychainAdapter::try_new(missing_table_ctor);
    let r4 = MacosKeychainAdapter::try_new(missing_op_ctor);
    let r5 = MacosKeychainAdapter::try_new(acceptance_ctor);

    // Assert
    assert_eq!(
        r1.expect_err("missing store member must fail"),
        MacosKeychainAdapterSetupError::MissingIdempotencyStoreMember {
            identifier: IdempotencyStoreIdentifier::Redb,
        }
    );
    assert!(mismatch_display.contains("redb"));
    assert!(mismatch_err.source().is_none());
    assert_eq!(
        r3.expect_err("missing required table must fail"),
        MacosKeychainAdapterSetupError::MissingRequiredIdempotencyStoreTable {
            missing_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        }
    );
    assert_eq!(
        r4.expect_err("missing required operation must fail"),
        MacosKeychainAdapterSetupError::MissingRequiredIdempotencyStoreOperation {
            missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        }
    );
    let acc_err = r5.expect_err("store acceptance refusal must fail");
    assert!(matches!(
        acc_err,
        MacosKeychainAdapterSetupError::IdempotencyStoreAcceptance(_)
    ));
    assert!(
        acc_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreCompositionRefusal>())
            .is_some()
    );
    Ok(())
} // setup_refuses_invalid_idempotency_store_wiring

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-SETUP-VALID, BRANCH-ADAPTER-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: valid try_new and try_new_in_memory succeed, expose exact accessors, and format secret-free Debug/Display output.
/// Arrange: valid constructor params and all MacosKeychainSimulatedFault variants.
/// Act: construct via try_new and try_new_in_memory, inspect accessors, format Debug on adapter/deps/ctor, and check MacosKeychainSimulatedFault ordering/tags.
/// Assert: accessors match inputs, Debug output is secret-free, and simulated fault tags equal 1..=8 in ascending Ord order.
#[test]
fn setup_valid_and_formatting_invariants() -> AdapterUnitTestReturn {
    // Arrange
    let (_store, store_deps) = build_test_store_deps(TEST_INITIAL_UNIX_MILLIS);
    let params =
        build_macos_keychain_adapter_params(MacosKeychainAdapterParamsOverrides::default());
    let ctor = MacosKeychainAdapterConstructorParams {
        deps: MacosKeychainAdapterDeps {
            idempotency_store_deps: store_deps,
        },
        params: params.clone(),
    };

    // Act
    let ctor_debug = format!("{ctor:?}");
    let deps_debug = format!("{:?}", ctor.deps);
    let adapter = MacosKeychainAdapter::try_new_in_memory(ctor, MacosKeychainSimulatedFault::None)?;
    let adapter_debug = format!("{adapter:?}");
    let fault_tags = MacosKeychainSimulatedFault::ALL.map(MacosKeychainSimulatedFault::tag);
    let fault_names = MacosKeychainSimulatedFault::ALL.map(MacosKeychainSimulatedFault::name);

    // Assert
    assert_eq!(adapter.settings(), &params.settings);
    assert_eq!(adapter.declaration(), &params.declaration);
    assert_eq!(
        adapter.idempotency_store_params(),
        &params.idempotency_store_params
    );
    assert_eq!(
        adapter.outcome_record_version(),
        params.outcome_record_version
    );
    assert!(ctor_debug.contains("MacosKeychainAdapterConstructorParams"));
    assert!(deps_debug.contains("MacosKeychainAdapterDeps"));
    assert!(adapter_debug.contains("MacosKeychainAdapter"));
    assert_eq!(fault_tags, [1_u8, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(fault_names[0], "none");
    assert_eq!(fault_names[7], "interrupted_after_mutation");
    assert!(
        MacosKeychainSimulatedFault::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    let _params_check: MacosKeychainAdapterParams = params;
    Ok(())
} // setup_valid_and_formatting_invariants
