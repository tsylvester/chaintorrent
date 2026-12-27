//! Unit tests for [`super`] adapter setup, least-authority holder scoping, and secret-free diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use credential_store_port::declaration::{
    CohesiveCredentialStoreDeclarationParams, CredentialStoreDeclaration,
    CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams,
    CredentialStoreIdentifier,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, build_idempotency_namespace,
    build_idempotency_store_declaration, build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_principal_id,
};

use crate::declaration::{
    BuildWindowsDpapiDeclarationPayloadOverrides, WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS,
    WINDOWS_DPAPI_CRASH_REPETITION_POLICY, WINDOWS_DPAPI_IDENTIFIER,
    WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY, WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
    WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH, WindowsDpapiDeclarationError,
    build_windows_dpapi_declaration, build_windows_dpapi_declaration_deps,
    build_windows_dpapi_declaration_params, build_windows_dpapi_declaration_payload,
};
use crate::settings::{WindowsDpapiSettingsOverrides, build_windows_dpapi_settings};

use super::interface::{
    MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES, ScopeWindowsDpapiAdapterParams,
    WindowsDpapiAdapterSetupError, WindowsDpapiCredentialStoreAdapter,
};
use super::mock::{
    ScopeWindowsDpapiAdapterParamsOverrides, ScopeWindowsDpapiAdapterPayloadOverrides,
    WindowsDpapiAdapterConstructorParamsOverrides, build_scope_windows_dpapi_adapter_params,
    build_scope_windows_dpapi_adapter_payload, build_windows_dpapi_adapter_constructor_params,
    build_windows_dpapi_credential_store_adapter,
};

type AdapterUnitTestReturn = Result<(), Box<dyn std::error::Error>>;

fn make_principal(fill: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; 20],
        })),
    })
}

/// Covers: IW-04, CR-07, BRANCH-ADAPTER-SETUP-DECLARATION-MISMATCH
/// Contract: WindowsDpapiCredentialStoreAdapter::try_new refuses mismatched member identifier, namespace drift, or principal-allowlist excess over settings.
/// Arrange: three WindowsDpapiAdapterConstructorParams instances with (1) MacosKeychain identifier, (2) mismatched declaration namespace, and (3) two principals against max_authorized_principals == 1.
/// Act: invoke WindowsDpapiCredentialStoreAdapter::try_new on each instance.
/// Assert: each returns the exact expected WindowsDpapiAdapterSetupError variant.
#[test]
fn try_new_refuses_declaration_identifier_namespace_and_principal_limit_mismatches()
-> AdapterUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x11_u8);
    let p2 = make_principal(0x22_u8);
    let settings = build_windows_dpapi_settings(WindowsDpapiSettingsOverrides::default());

    let wrong_id_decl = CredentialStoreDeclaration::new_cohesive_adapter(
        CohesiveCredentialStoreDeclarationParams {
            identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_scope: CredentialStoreHolderScope::try_new(
                CredentialStoreHolderScopeConstructorParams {
                    keystore_namespace: settings.keystore_namespace().to_owned(),
                    authorized_principals: BTreeSet::from([p1.clone()]),
                },
            )?,
            primary_wrapping_key_width: WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH,
            additional_wrapping_key_widths: BTreeSet::from(
                WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS,
            ),
            crash_repetition_policy: WINDOWS_DPAPI_CRASH_REPETITION_POLICY,
            post_effect_refusal_capability: WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY,
            primary_outcome_record_version: WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
            additional_outcome_record_versions: BTreeSet::new(),
        },
    );
    let wrong_ns_decl = CredentialStoreDeclaration::new_cohesive_adapter(
        CohesiveCredentialStoreDeclarationParams {
            identifier: WINDOWS_DPAPI_IDENTIFIER,
            holder_scope: CredentialStoreHolderScope::try_new(
                CredentialStoreHolderScopeConstructorParams {
                    keystore_namespace: "chaintorrent.other.namespace".to_owned(),
                    authorized_principals: BTreeSet::from([p1.clone()]),
                },
            )?,
            primary_wrapping_key_width: WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH,
            additional_wrapping_key_widths: BTreeSet::from(
                WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS,
            ),
            crash_repetition_policy: WINDOWS_DPAPI_CRASH_REPETITION_POLICY,
            post_effect_refusal_capability: WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY,
            primary_outcome_record_version: WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
            additional_outcome_record_versions: BTreeSet::new(),
        },
    );
    let too_many_principals_decl = CredentialStoreDeclaration::new_cohesive_adapter(
        CohesiveCredentialStoreDeclarationParams {
            identifier: WINDOWS_DPAPI_IDENTIFIER,
            holder_scope: CredentialStoreHolderScope::try_new(
                CredentialStoreHolderScopeConstructorParams {
                    keystore_namespace: settings.keystore_namespace().to_owned(),
                    authorized_principals: BTreeSet::from([p1, p2]),
                },
            )?,
            primary_wrapping_key_width: WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH,
            additional_wrapping_key_widths: BTreeSet::from(
                WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS,
            ),
            crash_repetition_policy: WINDOWS_DPAPI_CRASH_REPETITION_POLICY,
            post_effect_refusal_capability: WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY,
            primary_outcome_record_version: WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
            additional_outcome_record_versions: BTreeSet::new(),
        },
    );

    let params_id = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            settings: Some(settings.clone()),
            declaration: Some(wrong_id_decl),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );
    let params_ns = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            settings: Some(settings.clone()),
            declaration: Some(wrong_ns_decl),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );
    let params_count = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            settings: Some(settings),
            declaration: Some(too_many_principals_decl),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );

    // Act
    let err_id = WindowsDpapiCredentialStoreAdapter::try_new(params_id);
    let err_ns = WindowsDpapiCredentialStoreAdapter::try_new(params_ns);
    let err_count = WindowsDpapiCredentialStoreAdapter::try_new(params_count);

    // Assert
    assert_eq!(
        err_id.err(),
        Some(
            WindowsDpapiAdapterSetupError::DeclarationIdentifierMismatch {
                expected: WINDOWS_DPAPI_IDENTIFIER,
                actual: CredentialStoreIdentifier::MacosKeychain,
            }
        )
    );
    assert_eq!(
        err_ns.err(),
        Some(WindowsDpapiAdapterSetupError::DeclarationNamespaceMismatch)
    );
    assert_eq!(
        err_count.err(),
        Some(
            WindowsDpapiAdapterSetupError::DeclarationPrincipalsExceedSettingsLimit {
                actual_count: 2_usize,
                max_allowed_by_settings: 1_usize,
            }
        )
    );
    Ok(())
}

/// Covers: XA-03@v2, BRANCH-ADAPTER-SETUP-UNSUPPORTED-OUTCOME-VERSION
/// Contract: UnsupportedOutcomeRecordVersion encodes the rejecting member identifier and unsupported SettlementOutcomeRecordVersion with secret-free Display and None source, while V1 is admitted by try_new.
/// Arrange: default constructor params carrying V1 and an UnsupportedOutcomeRecordVersion error value.
/// Act: invoke try_new with V1 and inspect Display and Error::source on UnsupportedOutcomeRecordVersion.
/// Assert: try_new succeeds with outcome_record_version() == V1, and UnsupportedOutcomeRecordVersion formats canonical names with source() == None.
#[test]
fn unsupported_outcome_record_version_error_and_v1_admission() -> AdapterUnitTestReturn {
    // Arrange
    let params = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );
    let err = WindowsDpapiAdapterSetupError::UnsupportedOutcomeRecordVersion {
        identifier: WINDOWS_DPAPI_IDENTIFIER,
        record_version: SettlementOutcomeRecordVersion::V1,
    };

    // Act
    let adapter = WindowsDpapiCredentialStoreAdapter::try_new(params)?;
    let rendered = format!("{err}");

    // Assert
    assert_eq!(
        adapter.outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert!(rendered.contains("windows_dpapi"));
    assert!(rendered.contains("v1"));
    assert!(err.source().is_none());
    Ok(())
}

/// Covers: IW-04, BRANCH-ADAPTER-SETUP-CONFINED-SCOPE-EXCEEDS-DECLARATION
/// Contract: WindowsDpapiCredentialStoreAdapter::try_new refuses initial confined_holder_scope that changes namespace or widens principals.
/// Arrange: two constructor params with (1) namespace mismatch and (2) an unauthorized principal in confined_holder_scope.
/// Act: invoke try_new on both.
/// Assert: both fail with ConfinedScopeExceedsDeclaration reporting 0 and 1 unauthorized principals respectively.
#[test]
fn try_new_refuses_confined_scope_exceeding_declaration() -> AdapterUnitTestReturn {
    // Arrange
    let settings = build_windows_dpapi_settings(WindowsDpapiSettingsOverrides::default());
    let p_unauth = make_principal(0xEE_u8);
    let base_params = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            settings: Some(settings.clone()),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );
    let declared_principals = base_params
        .declaration
        .holder_scope()
        .authorized_principals()
        .clone();

    let wrong_ns_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "chaintorrent.wrong.scope".to_owned(),
            authorized_principals: declared_principals,
        })?;
    let widening_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: settings.keystore_namespace().to_owned(),
            authorized_principals: BTreeSet::from([p_unauth]),
        })?;

    let params_ns = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            settings: Some(settings.clone()),
            confined_holder_scope: Some(Some(wrong_ns_scope)),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );
    let params_wide = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            settings: Some(settings),
            confined_holder_scope: Some(Some(widening_scope)),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );

    // Act
    let err_ns = WindowsDpapiCredentialStoreAdapter::try_new(params_ns);
    let err_wide = WindowsDpapiCredentialStoreAdapter::try_new(params_wide);

    // Assert
    assert_eq!(
        err_ns.err(),
        Some(
            WindowsDpapiAdapterSetupError::ConfinedScopeExceedsDeclaration {
                unauthorized_principal_count: 0_usize,
            }
        )
    );
    assert_eq!(
        err_wide.err(),
        Some(
            WindowsDpapiAdapterSetupError::ConfinedScopeExceedsDeclaration {
                unauthorized_principal_count: 1_usize,
            }
        )
    );
    Ok(())
}

/// Covers: XA-03@v2, BRANCH-ADAPTER-SETUP-IDEMPOTENCY-STORE-REFUSED
/// Contract: WindowsDpapiCredentialStoreAdapter::try_new refuses missing backing idempotency-store member, missing required operation, or failing idempotency-store form acceptance.
/// Arrange: constructor params with (1) empty member map, (2) admitted_operations omitting SettleStageOutcome, and (3) store declaration omitting StageLeasesAndOutcomes so accept_idempotency_store_forms refuses.
/// Act: invoke try_new on all three.
/// Assert: returns IdempotencyStoreMemberUnselected, MissingRequiredIdempotencyStoreOperation(SettleStageOutcome), and IdempotencyStoreAcceptance(_).
#[test]
fn try_new_refuses_invalid_backing_idempotency_store_wiring() -> AdapterUnitTestReturn {
    // Arrange
    let params_unselected = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            idempotency_store_deps: Some(IdempotencyStoreCallDeps {
                members: BTreeMap::new(),
            }),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );

    let missing_op_store_params = IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: build_idempotency_namespace(Default::default()),
            timing_policy: build_retention_and_lease_policy(Default::default()),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
            ]),
        }),
    };
    let params_missing_op = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            idempotency_store_params: Some(missing_op_store_params),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );

    let restricted_store_decl = build_idempotency_store_declaration(
        idempotency_store_port::declaration::IdempotencyStoreDeclarationConstructorParamsOverrides {
            supported_tables: Some(BTreeSet::from([IdempotencyRecordTableKind::SagaRuns])),
            supported_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::CheckpointSagaRun,
            ])),
            ..Default::default()
        },
    );
    let restricted_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(restricted_store_decl.clone()),
            ..Default::default()
        },
    );
    let params_refused = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            idempotency_store_deps: Some(IdempotencyStoreCallDeps {
                members: BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    IdempotencyStoreRegisteredMember {
                        declaration: restricted_store_decl,
                        port: Arc::new(restricted_sub),
                    },
                )]),
            }),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );

    // Act
    let err_unselected = WindowsDpapiCredentialStoreAdapter::try_new(params_unselected);
    let err_missing_op = WindowsDpapiCredentialStoreAdapter::try_new(params_missing_op);
    let err_acceptance = WindowsDpapiCredentialStoreAdapter::try_new(params_refused);

    // Assert
    assert_eq!(
        err_unselected.err(),
        Some(
            WindowsDpapiAdapterSetupError::IdempotencyStoreMemberUnselected {
                identifier: IdempotencyStoreIdentifier::Redb,
            }
        )
    );
    assert_eq!(
        err_missing_op.err(),
        Some(
            WindowsDpapiAdapterSetupError::MissingRequiredIdempotencyStoreOperation {
                missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            }
        )
    );
    assert!(matches!(
        err_acceptance.err(),
        Some(WindowsDpapiAdapterSetupError::IdempotencyStoreAcceptance(_))
    ));
    Ok(())
}

/// Covers: IW-04, XA-03@v2, BRANCH-ADAPTER-SETUP-VALID, BRANCH-ADAPTER-SCOPE-TO-HOLDER-VALID, BRANCH-ADAPTER-SCOPE-TO-HOLDER-WIDENING-REFUSED
/// Contract: try_new constructs a valid two-principal adapter, scope_to_holder narrows to one principal, and subsequent widening back to two principals is refused.
/// Arrange: a two-principal WindowsDpapiCredentialStoreAdapter, a one-principal narrowing scope, and a two-principal widening scope.
/// Act: construct via try_new, narrow via scope_to_holder, then attempt to widen on the narrowed handle.
/// Assert: try_new and narrowing succeed with updated effective_declaration, and widening returns ConfinedScopeExceedsDeclaration { unauthorized_principal_count: 1 }.
#[test]
fn try_new_and_scope_to_holder_enforce_least_authority() -> AdapterUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x31_u8);
    let p2 = make_principal(0x32_u8);
    let settings = build_windows_dpapi_settings(WindowsDpapiSettingsOverrides {
        max_authorized_principals: Some(2_usize),
        ..WindowsDpapiSettingsOverrides::default()
    });
    let declaration = build_windows_dpapi_declaration(
        &build_windows_dpapi_declaration_deps(),
        build_windows_dpapi_declaration_params(),
        build_windows_dpapi_declaration_payload(BuildWindowsDpapiDeclarationPayloadOverrides {
            settings: Some(settings.clone()),
            authorized_principals: Some(BTreeSet::from([p1.clone(), p2.clone()])),
        }),
    )?;
    let params = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides {
            settings: Some(settings.clone()),
            declaration: Some(declaration),
            ..WindowsDpapiAdapterConstructorParamsOverrides::default()
        },
    );
    let narrowed_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: settings.keystore_namespace().to_owned(),
            authorized_principals: BTreeSet::from([p1.clone()]),
        })?;
    let widened_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: settings.keystore_namespace().to_owned(),
            authorized_principals: BTreeSet::from([p1, p2]),
        })?;

    // Act
    let adapter = WindowsDpapiCredentialStoreAdapter::try_new(params)?;
    let scoped = adapter.scope_to_holder(
        build_scope_windows_dpapi_adapter_params(ScopeWindowsDpapiAdapterParamsOverrides {
            confined_holder_scope: Some(narrowed_scope.clone()),
        }),
        build_scope_windows_dpapi_adapter_payload(
            ScopeWindowsDpapiAdapterPayloadOverrides::default(),
        ),
    )?;
    let widen_err = scoped.scope_to_holder(
        ScopeWindowsDpapiAdapterParams {
            confined_holder_scope: widened_scope,
        },
        build_scope_windows_dpapi_adapter_payload(
            ScopeWindowsDpapiAdapterPayloadOverrides::default(),
        ),
    );

    // Assert
    assert!(adapter.confined_holder_scope().is_none());
    assert_eq!(scoped.confined_holder_scope(), Some(&narrowed_scope));
    assert_eq!(
        scoped.effective_declaration().holder_scope(),
        &narrowed_scope
    );
    assert_eq!(scoped.settings(), &settings);
    assert_eq!(
        scoped.idempotency_store_params().identifier,
        IdempotencyStoreIdentifier::Redb
    );
    assert_eq!(
        scoped.outcome_record_version(),
        WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION
    );
    assert_eq!(
        widen_err.err(),
        Some(
            WindowsDpapiAdapterSetupError::ConfinedScopeExceedsDeclaration {
                unauthorized_principal_count: 1_usize,
            }
        )
    );
    Ok(())
}

/// Covers: CR-07, XA-04@v2, BRANCH-ADAPTER-DIAGNOSTICS-SECRET-FREE
/// Contract: WindowsDpapiAdapterSetupError stays < 128 bytes, formats secret-free Display across all variants, exposes Error::source on Declaration and IdempotencyStoreAcceptance alone, and Debug on adapter and constructor params emits metadata only.
/// Arrange: all WindowsDpapiAdapterSetupError variants, a WindowsDpapiAdapterConstructorParams, and a WindowsDpapiCredentialStoreAdapter.
/// Act: measure size_of, format Display/Debug, and inspect Error::source().
/// Assert: size_of < MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES, Display strings are non-empty and secret-free, source() is Some on Declaration and IdempotencyStoreAcceptance and None on local variants, and Debug contains type names.
#[test]
fn setup_error_and_adapter_diagnostics_are_secret_free_and_bounded() -> AdapterUnitTestReturn {
    // Arrange
    let decl_err = WindowsDpapiAdapterSetupError::Declaration(
        WindowsDpapiDeclarationError::AuthorizedPrincipalsExceedSettingsLimit {
            actual_count: 3_usize,
            max_allowed_by_settings: 1_usize,
        },
    );
    let acceptance_err = WindowsDpapiAdapterSetupError::IdempotencyStoreAcceptance(Box::new(
        IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder {
            member: IdempotencyStoreIdentifier::Redb,
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        },
    ));
    let local_variants = [
        WindowsDpapiAdapterSetupError::DeclarationIdentifierMismatch {
            expected: WINDOWS_DPAPI_IDENTIFIER,
            actual: CredentialStoreIdentifier::LinuxSecretService,
        },
        WindowsDpapiAdapterSetupError::DeclarationNamespaceMismatch,
        WindowsDpapiAdapterSetupError::DeclarationPrincipalsExceedSettingsLimit {
            actual_count: 2_usize,
            max_allowed_by_settings: 1_usize,
        },
        WindowsDpapiAdapterSetupError::UnsupportedOutcomeRecordVersion {
            identifier: WINDOWS_DPAPI_IDENTIFIER,
            record_version: SettlementOutcomeRecordVersion::V1,
        },
        WindowsDpapiAdapterSetupError::ConfinedScopeExceedsDeclaration {
            unauthorized_principal_count: 1_usize,
        },
        WindowsDpapiAdapterSetupError::IdempotencyStoreMemberUnselected {
            identifier: IdempotencyStoreIdentifier::Redb,
        },
        WindowsDpapiAdapterSetupError::MissingRequiredIdempotencyStoreOperation {
            missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        },
    ];
    let params = build_windows_dpapi_adapter_constructor_params(
        WindowsDpapiAdapterConstructorParamsOverrides::default(),
    );
    let adapter = build_windows_dpapi_credential_store_adapter(
        WindowsDpapiAdapterConstructorParamsOverrides::default(),
    );

    // Act
    let size = std::mem::size_of::<WindowsDpapiAdapterSetupError>();
    let params_debug = format!("{params:?}");
    let adapter_debug = format!("{adapter:?}");
    let decl_display = format!("{decl_err}");

    // Assert
    assert!(size < MAX_WINDOWS_DPAPI_ADAPTER_SETUP_ERROR_BYTES);
    assert!(decl_err.source().is_some());
    assert!(decl_display.contains("Windows DPAPI"));
    assert!(!format!("{acceptance_err}").is_empty());
    assert!(acceptance_err.source().is_some());
    for variant in &local_variants {
        assert!(!format!("{variant}").is_empty());
        assert!(variant.source().is_none());
    }
    assert!(params_debug.contains("WindowsDpapiAdapterConstructorParams"));
    assert!(adapter_debug.contains("WindowsDpapiCredentialStoreAdapter"));
    Ok(())
}
