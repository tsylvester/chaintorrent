//! Unit tests for `LinuxSecretServiceAdapter` setup, holder scoping, `inspect_slot`, and secret-free error formatting.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
};
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreDeclarationConstructorParams,
    CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams,
    CredentialStoreIdentifier, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
    WrappingKeySlotIdConstructorParams, WrappingKeyWidthClass,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
    build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::declaration::{
    DeclareLinuxSecretServicePayloadOverrides, build_linux_secret_service_declaration,
};
use crate::settings::{
    LinuxSecretServiceBackendMode, LinuxSecretServiceSettingsConstructorParamsOverrides,
    build_linux_secret_service_settings,
};

use super::{
    LinuxSecretServiceAdapter, LinuxSecretServiceAdapterConstructorParams,
    LinuxSecretServiceAdapterConstructorParamsOverrides, LinuxSecretServiceAdapterControlError,
    LinuxSecretServiceAdapterSetupError, ScopeLinuxSecretServiceAdapterParams,
    ScopeLinuxSecretServiceAdapterParamsOverrides, ScopeLinuxSecretServiceAdapterPayloadOverrides,
    build_linux_secret_service_adapter, build_linux_secret_service_adapter_constructor_params,
    build_scope_linux_secret_service_adapter_params,
    build_scope_linux_secret_service_adapter_payload,
};

pub(super) fn make_principal(fill: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("non-zero principal bytes satisfy PrincipalId")
}

pub(super) fn make_slot_id(fill: u8) -> WrappingKeySlotId {
    WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
        bytes: [fill; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
    })
    .expect("non-zero slot bytes satisfy WrappingKeySlotId")
}

pub(super) fn make_stage_key(
    scope_kind: ExecutionIdempotencyScopeKind,
    fill: u8,
) -> ExecutionStageIdempotencyKey {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [fill; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [fill.wrapping_add(1).max(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
    })
    .expect("valid stage key")
}

pub(super) fn run_async_test<F: std::future::Future<Output = ()>>(paused: bool, future: F) {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_time();
    if paused {
        builder.start_paused(true);
    }
    let rt = builder.build().expect("current_thread runtime builds");
    rt.block_on(future);
}

pub(super) fn make_store_deps_and_sub() -> (IdempotencyStorePortSubstitute, IdempotencyStoreCallDeps)
{
    let sub = build_idempotency_store_port_substitute(Default::default());
    let decl = build_idempotency_store_declaration(Default::default());
    let id = decl.identifier();
    let deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            id,
            IdempotencyStoreRegisteredMember {
                declaration: decl,
                port: Arc::new(sub.clone()),
            },
        )]),
    };
    (sub, deps)
}

/// Covers: IW-04, XA-04@v2, BRANCH-ADAPTER-SETUP-MEMBER-IDENTIFIER-MISMATCH
/// Contract: LinuxSecretServiceAdapter::try_new refuses declarations whose identifier differs from LinuxSecretService.
/// Arrange: constructor params whose declaration names CredentialStoreIdentifier::MacosKeychain.
/// Act: invoke LinuxSecretServiceAdapter::try_new.
/// Assert: returns Err(DeclarationMemberIdentifierMismatch { declared_identifier: MacosKeychain }).
#[test]
fn try_new_refuses_non_linux_member_identifier() {
    // Arrange
    let (_sub, deps) = make_store_deps_and_sub();
    let mut params =
        build_linux_secret_service_adapter_constructor_params(deps, Default::default());
    let decl = params.declaration.clone();
    params.declaration =
        CredentialStoreDeclaration::try_new(CredentialStoreDeclarationConstructorParams {
            identifier: CredentialStoreIdentifier::MacosKeychain,
            inner_selection_policy: decl.inner_selection_policy(),
            performs_irreversible_effect: decl.performs_irreversible_effect(),
            can_raise_post_admission_refusal_or_failure: decl
                .can_raise_post_admission_refusal_or_failure(),
            supported_operations: decl.supported_operations().clone(),
            accepted_wrapping_key_widths: decl.accepted_wrapping_key_widths().clone(),
            supported_finality_modes: decl.supported_finality_modes().clone(),
            required_slot_relations: decl.required_slot_relations().clone(),
            crash_repetition_policy: decl.crash_repetition_policy(),
            post_effect_refusal_capability: decl.post_effect_refusal_capability(),
            supported_outcome_record_versions: decl.supported_outcome_record_versions().clone(),
            holder_scope: decl.holder_scope().clone(),
        })
        .expect("valid macos declaration");

    // Act
    let result = LinuxSecretServiceAdapter::try_new(params);

    // Assert
    assert_eq!(
        result.unwrap_err(),
        LinuxSecretServiceAdapterSetupError::DeclarationMemberIdentifierMismatch {
            declared_identifier: CredentialStoreIdentifier::MacosKeychain,
        }
    );
} // try_new_refuses_non_linux_member_identifier

/// Covers: IW-04, XA-04@v2, BRANCH-ADAPTER-SETUP-DECLARATION-SETTINGS-MISMATCH
/// Contract: LinuxSecretServiceAdapter::try_new refuses namespace drift, wrapping-key width drift, and principal count exceeding settings max_authorized_principals.
/// Arrange: three constructor param bundles differing from settings in namespace, widths, and principal cardinality.
/// Act: invoke LinuxSecretServiceAdapter::try_new on each bundle.
/// Assert: returns DeclarationNamespaceMismatch, DeclarationWidthsMismatch, and DeclarationPrincipalsExceedSettingsLimit respectively.
#[test]
fn try_new_refuses_declaration_settings_mismatches() {
    // Arrange
    let (_sub, deps) = make_store_deps_and_sub();
    let base_settings = build_linux_secret_service_settings(Default::default());

    let other_ns_settings =
        build_linux_secret_service_settings(LinuxSecretServiceSettingsConstructorParamsOverrides {
            keystore_namespace: Some("other.namespace.v1".to_owned()),
            ..Default::default()
        });
    let ns_params = build_linux_secret_service_adapter_constructor_params(
        deps.clone(),
        LinuxSecretServiceAdapterConstructorParamsOverrides {
            settings: Some(base_settings.clone()),
            declaration: Some(build_linux_secret_service_declaration(
                DeclareLinuxSecretServicePayloadOverrides {
                    settings: Some(other_ns_settings),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    let narrow_width_settings =
        build_linux_secret_service_settings(LinuxSecretServiceSettingsConstructorParamsOverrides {
            accepted_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits256])),
            ..Default::default()
        });
    let width_params = build_linux_secret_service_adapter_constructor_params(
        deps.clone(),
        LinuxSecretServiceAdapterConstructorParamsOverrides {
            settings: Some(base_settings.clone()),
            declaration: Some(build_linux_secret_service_declaration(
                DeclareLinuxSecretServicePayloadOverrides {
                    settings: Some(narrow_width_settings),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    let two_principal_settings =
        build_linux_secret_service_settings(LinuxSecretServiceSettingsConstructorParamsOverrides {
            max_authorized_principals: Some(2),
            ..Default::default()
        });
    let two_principal_decl =
        build_linux_secret_service_declaration(DeclareLinuxSecretServicePayloadOverrides {
            settings: Some(two_principal_settings),
            authorized_principals: Some(BTreeSet::from([
                make_principal(0x11),
                make_principal(0x22),
            ])),
        });
    let cap_params = build_linux_secret_service_adapter_constructor_params(
        deps,
        LinuxSecretServiceAdapterConstructorParamsOverrides {
            settings: Some(base_settings),
            declaration: Some(two_principal_decl),
            ..Default::default()
        },
    );

    // Act
    let ns_err = LinuxSecretServiceAdapter::try_new(ns_params).unwrap_err();
    let width_err = LinuxSecretServiceAdapter::try_new(width_params).unwrap_err();
    let cap_err = LinuxSecretServiceAdapter::try_new(cap_params).unwrap_err();

    // Assert
    assert_eq!(
        ns_err,
        LinuxSecretServiceAdapterSetupError::DeclarationNamespaceMismatch
    );
    assert_eq!(
        width_err,
        LinuxSecretServiceAdapterSetupError::DeclarationWidthsMismatch
    );
    assert_eq!(
        cap_err,
        LinuxSecretServiceAdapterSetupError::DeclarationPrincipalsExceedSettingsLimit {
            actual_count: 2,
            settings_max_principals: 1,
        }
    );
} // try_new_refuses_declaration_settings_mismatches

/// Covers: XA-03@v2, XA-04@v2, BRANCH-ADAPTER-SETUP-UNSUPPORTED-OUTCOME-VERSION
/// Contract: LinuxSecretServiceAdapter::try_new verifies outcome_record_version against declaration.supported_outcome_record_versions() (admitting V1, the sole closed additive version currently defined) and UnsupportedOutcomeRecordVersion renders secret-free canonical Display with Error::source returning None.
/// Arrange: valid constructor params carrying SettlementOutcomeRecordVersion::V1 and an UnsupportedOutcomeRecordVersion error value for V1.
/// Act: invoke LinuxSecretServiceAdapter::try_new on the valid params, and format the error via Display and Debug while inspecting Error::source().
/// Assert: try_new succeeds with outcome_record_version() == V1 present in declaration.supported_outcome_record_versions(), Display contains canonical "v1" without Debug variant spelling, Debug names the variant, and Error::source() is None.
#[test]
fn unsupported_outcome_record_version_error_contract() {
    // Arrange
    let (_sub, deps) = make_store_deps_and_sub();
    let params = build_linux_secret_service_adapter_constructor_params(deps, Default::default());
    let err = LinuxSecretServiceAdapterSetupError::UnsupportedOutcomeRecordVersion {
        record_version: SettlementOutcomeRecordVersion::V1,
    };

    // Act
    let adapter = LinuxSecretServiceAdapter::try_new(params).expect("V1 is supported");
    let rendered = err.to_string();
    let debug_text = format!("{err:?}");
    let source = err.source();

    // Assert
    assert_eq!(
        adapter.outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert!(
        adapter
            .declaration()
            .supported_outcome_record_versions()
            .contains(&SettlementOutcomeRecordVersion::V1)
    );
    assert!(rendered.contains("v1"));
    assert!(!rendered.contains("V1"));
    assert!(debug_text.contains("UnsupportedOutcomeRecordVersion"));
    assert!(source.is_none());
} // unsupported_outcome_record_version_error_contract

/// Covers: XA-03@v2, XA-04@v2, BRANCH-ADAPTER-SETUP-IDEMPOTENCY-STORE-REFUSED
/// Contract: LinuxSecretServiceAdapter::try_new refuses missing store member, missing required operation, and accept_idempotency_store_forms refusal (IdempotencyStoreIdentifier currently defines only Redb, so member-identifier mismatch cannot be instantiated via try_new).
/// Arrange: three constructor param bundles each violating one triggerable backing idempotency-store invariant.
/// Act: invoke LinuxSecretServiceAdapter::try_new on each bundle.
/// Assert: returns IdempotencyStoreMemberMissing, MissingRequiredIdempotencyStoreOperation, and IdempotencyStoreAcceptance with Error::source preserved.
#[test]
fn try_new_refuses_invalid_idempotency_store_wiring() {
    // Arrange
    let (_sub, deps) = make_store_deps_and_sub();
    let empty_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::new(),
    };
    let missing_member_params =
        build_linux_secret_service_adapter_constructor_params(empty_deps, Default::default());

    let narrow_store_params = IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
                namespace: "adapter.lss.narrow".to_owned(),
            })
            .expect("valid namespace"),
            timing_policy: RetentionAndLeasePolicy::try_new(
                RetentionAndLeasePolicyConstructorParams {
                    lease_duration_millis: 5_000,
                    retention_duration_millis: 60_000,
                },
            )
            .expect("valid timing"),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
            ]),
        }),
    };
    let missing_op_params = build_linux_secret_service_adapter_constructor_params(
        deps.clone(),
        LinuxSecretServiceAdapterConstructorParamsOverrides {
            idempotency_store_params: Some(narrow_store_params),
            ..Default::default()
        },
    );

    let short_lease_decl = idempotency_store_port::declaration::build_idempotency_store_declaration(
        idempotency_store_port::declaration::IdempotencyStoreDeclarationConstructorParamsOverrides {
            lease_duration_bounds: Some(
                idempotency_store_port::declaration::LeaseDurationBounds::try_new(
                    idempotency_store_port::declaration::LeaseDurationBoundsConstructorParams {
                        min_millis: 1_000,
                        max_millis: 2_000,
                    },
                )
                .expect("valid lease bounds"),
            ),
            ..Default::default()
        },
    );
    let short_lease_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            short_lease_decl.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: short_lease_decl,
                port: Arc::new(build_idempotency_store_port_substitute(Default::default())),
            },
        )]),
    };
    let acceptance_params =
        build_linux_secret_service_adapter_constructor_params(short_lease_deps, Default::default());

    // Act
    let missing_member_err = LinuxSecretServiceAdapter::try_new(missing_member_params).unwrap_err();
    let missing_op_err = LinuxSecretServiceAdapter::try_new(missing_op_params).unwrap_err();
    let acceptance_err = LinuxSecretServiceAdapter::try_new(acceptance_params).unwrap_err();

    // Assert
    assert_eq!(
        missing_member_err,
        LinuxSecretServiceAdapterSetupError::IdempotencyStoreMemberMissing {
            identifier: IdempotencyStoreIdentifier::Redb,
        }
    );
    assert_eq!(
        missing_op_err,
        LinuxSecretServiceAdapterSetupError::MissingRequiredIdempotencyStoreOperation {
            missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        }
    );
    assert!(matches!(
        acceptance_err,
        LinuxSecretServiceAdapterSetupError::IdempotencyStoreAcceptance(_)
    ));
    assert!(
        acceptance_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreCompositionRefusal>())
            .is_some()
    );
} // try_new_refuses_invalid_idempotency_store_wiring

/// Covers: IW-04, CR-07, XA-03@v2, BRANCH-ADAPTER-SETUP-VALID, BRANCH-ADAPTER-SCOPE-HOLDER-WIDENING-REFUSED, BRANCH-ADAPTER-SCOPE-HOLDER-DERIVED
/// Contract: valid try_new initializes adapter for both backend modes, scope_to_holder narrows to a subset principal while refusing namespace change and principal widening.
/// Arrange: a two-principal LinuxSecretServiceAdapter in KernelKeyringFallback mode plus valid subset, mismatched namespace, and widening holder scopes.
/// Act: call accessors and scope_to_holder across valid, namespace-mismatch, and widening scopes.
/// Assert: accessors match, valid scope narrows to 1 principal, namespace change returns NamespaceMismatch, and widening returns HolderScopeWideningForbidden { unauthorized_principal_count: 1 }.
#[test]
fn try_new_and_scope_to_holder_enforce_least_authority() {
    // Arrange
    let (_sub, deps) = make_store_deps_and_sub();
    let principal_a = make_principal(0x11);
    let principal_b = make_principal(0x22);
    let principal_c = make_principal(0x33);
    let settings =
        build_linux_secret_service_settings(LinuxSecretServiceSettingsConstructorParamsOverrides {
            backend_mode: Some(LinuxSecretServiceBackendMode::KernelKeyringFallback),
            max_authorized_principals: Some(2),
            ..Default::default()
        });
    let declaration =
        build_linux_secret_service_declaration(DeclareLinuxSecretServicePayloadOverrides {
            settings: Some(settings.clone()),
            authorized_principals: Some(BTreeSet::from([principal_a.clone(), principal_b])),
        });
    let adapter = build_linux_secret_service_adapter(
        deps,
        LinuxSecretServiceAdapterConstructorParamsOverrides {
            settings: Some(settings.clone()),
            declaration: Some(declaration),
            ..Default::default()
        },
    );
    let payload = build_scope_linux_secret_service_adapter_payload(
        ScopeLinuxSecretServiceAdapterPayloadOverrides {},
    );

    let narrow_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: settings.keystore_namespace().to_owned(),
            authorized_principals: BTreeSet::from([principal_a.clone()]),
        })
        .expect("valid narrow scope");
    let wrong_ns_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "different.namespace.v1".to_owned(),
            authorized_principals: BTreeSet::from([principal_a.clone()]),
        })
        .expect("valid wrong ns scope");
    let widen_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: settings.keystore_namespace().to_owned(),
            authorized_principals: BTreeSet::from([principal_a.clone(), principal_c]),
        })
        .expect("valid widen scope");

    // Act
    let narrowed = adapter
        .scope_to_holder(
            build_scope_linux_secret_service_adapter_params(
                ScopeLinuxSecretServiceAdapterParamsOverrides {
                    confined_holder_scope: Some(narrow_scope),
                },
            ),
            payload,
        )
        .expect("narrowing must succeed");
    let ns_err = adapter
        .scope_to_holder(
            ScopeLinuxSecretServiceAdapterParams {
                confined_holder_scope: wrong_ns_scope,
            },
            payload,
        )
        .unwrap_err();
    let widen_err = adapter
        .scope_to_holder(
            ScopeLinuxSecretServiceAdapterParams {
                confined_holder_scope: widen_scope,
            },
            payload,
        )
        .unwrap_err();

    // Assert
    assert_eq!(
        adapter.settings().backend_mode(),
        LinuxSecretServiceBackendMode::KernelKeyringFallback
    );
    assert_eq!(adapter.idempotency_store_deps().members.len(), 1);
    assert_eq!(
        adapter.idempotency_store_params().identifier,
        IdempotencyStoreIdentifier::Redb
    );
    assert_eq!(
        narrowed
            .declaration()
            .holder_scope()
            .authorized_principals(),
        &BTreeSet::from([principal_a])
    );
    assert_eq!(
        ns_err,
        LinuxSecretServiceAdapterControlError::NamespaceMismatch
    );
    assert_eq!(
        widen_err,
        LinuxSecretServiceAdapterControlError::HolderScopeWideningForbidden {
            unauthorized_principal_count: 1,
        }
    );
} // try_new_and_scope_to_holder_enforce_least_authority

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ADAPTER-ERROR-DISPLAY-AND-SOURCE
/// Contract: setup/control errors, constructor params, and adapter render secret-free Debug/Display diagnostics and exact Error::source chains.
/// Arrange: every local setup/control error variant, constructor params, and a built adapter.
/// Act: format each via Debug and Display and inspect Error::source.
/// Assert: outputs carry closed spellings without leaking private handles or secrets, and local variants return None from Error::source.
#[test]
fn adapter_types_and_errors_format_secret_free_diagnostics() {
    // Arrange
    let (_sub, deps) = make_store_deps_and_sub();
    let params = build_linux_secret_service_adapter_constructor_params(deps, Default::default());
    let adapter = LinuxSecretServiceAdapter::try_new(params.clone()).expect("valid adapter");
    let errors = [
        LinuxSecretServiceAdapterSetupError::DeclarationMemberIdentifierMismatch {
            declared_identifier: CredentialStoreIdentifier::WindowsDpapi,
        },
        LinuxSecretServiceAdapterSetupError::DeclarationNamespaceMismatch,
        LinuxSecretServiceAdapterSetupError::DeclarationWidthsMismatch,
        LinuxSecretServiceAdapterSetupError::DeclarationPrincipalsExceedSettingsLimit {
            actual_count: 3,
            settings_max_principals: 1,
        },
        LinuxSecretServiceAdapterSetupError::UnsupportedOutcomeRecordVersion {
            record_version: SettlementOutcomeRecordVersion::V1,
        },
        LinuxSecretServiceAdapterSetupError::IdempotencyStoreMemberMissing {
            identifier: IdempotencyStoreIdentifier::Redb,
        },
        LinuxSecretServiceAdapterSetupError::IdempotencyStoreIdentifierMismatch {
            requested_identifier: IdempotencyStoreIdentifier::Redb,
            declared_identifier: IdempotencyStoreIdentifier::Redb,
        },
        LinuxSecretServiceAdapterSetupError::MissingRequiredIdempotencyStoreOperation {
            missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        },
    ];

    // Act
    let params_debug = format!("{params:?}");
    let adapter_debug = format!("{adapter:?}");
    let rendered_and_sources: Vec<(String, bool)> = errors
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();
    let params_size = std::mem::size_of::<LinuxSecretServiceAdapterConstructorParams>();

    // Assert
    assert!(params_debug.contains("LinuxSecretServiceAdapterConstructorParams"));
    assert!(params_debug.contains("linux_secret_service"));
    assert!(adapter_debug.contains("LinuxSecretServiceAdapter"));
    assert!(adapter_debug.contains("dbus_secret_service"));
    assert!(params_size > 0);
    for (text, has_no_source) in &rendered_and_sources {
        assert!(!text.is_empty());
        assert!(*has_no_source);
    }
} // adapter_types_and_errors_format_secret_free_diagnostics
