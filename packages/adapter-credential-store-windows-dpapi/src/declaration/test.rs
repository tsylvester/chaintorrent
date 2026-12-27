//! Unit tests for constants, four-slot declaration builder, and error traits in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use credential_store_port::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclarationError,
    CredentialStoreFinalityMode, CredentialStoreIdentifier, CredentialStoreInnerSelectionPolicy,
    CredentialStoreOperationKind, CredentialStorePostEffectRefusalCapability,
    CredentialStoreSlotRelation, WrappingKeyWidthClass,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_principal_id,
};

use crate::settings::{
    ADAPTER_IDENTIFIER, WindowsDpapiSettingsOverrides, build_windows_dpapi_settings,
};

use super::{
    BuildWindowsDpapiDeclarationDeps, BuildWindowsDpapiDeclarationFn,
    BuildWindowsDpapiDeclarationParams, BuildWindowsDpapiDeclarationPayloadOverrides,
    WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS, WINDOWS_DPAPI_ACCEPTED_SINGLE_USE_FORMS,
    WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS,
    WINDOWS_DPAPI_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE,
    WINDOWS_DPAPI_CRASH_REPETITION_POLICY, WINDOWS_DPAPI_IDENTIFIER,
    WINDOWS_DPAPI_INNER_SELECTION_POLICY, WINDOWS_DPAPI_PERFORMS_IRREVERSIBLE_EFFECT,
    WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY, WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
    WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH, WINDOWS_DPAPI_REQUIRED_SLOT_RELATIONS,
    WINDOWS_DPAPI_SUPPORTED_FINALITY_MODES, WINDOWS_DPAPI_SUPPORTED_OPERATIONS,
    WINDOWS_DPAPI_SUPPORTED_WRAPPING_KEY_WIDTHS, WindowsDpapiDeclarationError,
    build_windows_dpapi_declaration, build_windows_dpapi_declaration_deps,
    build_windows_dpapi_declaration_params, build_windows_dpapi_declaration_payload,
};

fn assert_error_is_send_sync_static<E: Error + Send + Sync + 'static>() {}

fn build_distinct_principal(byte_fill: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [byte_fill; EVM_PRINCIPAL_ID_BYTES],
        })),
    })
}

/// Covers: IW-04, CR-07
/// Contract: non-configurable Windows DPAPI adapter declaration constants fix identifier, inner selection policy, widths, operations, finality modes, slot relations, crash policy, refusal capability, outcome version, and custody-protected wrapping-key forms.
/// Arrange: reference all declared module constants and the BuildWindowsDpapiDeclarationFn alias.
/// Act: bind the function pointer alias and inspect each constant value and form descriptor.
/// Assert: every constant equals its declared protocol value and accepted secret/single-use forms exclude MemoryOnly material.
#[test]
fn declaration_constants_and_function_pointer_match_specification() {
    // Arrange
    let builder_fn: BuildWindowsDpapiDeclarationFn = build_windows_dpapi_declaration;
    let deps = build_windows_dpapi_declaration_deps();
    let params = build_windows_dpapi_declaration_params();
    let payload = build_windows_dpapi_declaration_payload(
        BuildWindowsDpapiDeclarationPayloadOverrides::default(),
    );

    // Act
    let built = builder_fn(&deps, params, payload);

    // Assert
    assert!(built.is_ok());
    assert_eq!(WINDOWS_DPAPI_IDENTIFIER, ADAPTER_IDENTIFIER);
    assert_eq!(
        WINDOWS_DPAPI_IDENTIFIER,
        CredentialStoreIdentifier::WindowsDpapi
    );
    assert_eq!(
        WINDOWS_DPAPI_INNER_SELECTION_POLICY,
        CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections
    );
    assert_eq!(
        WINDOWS_DPAPI_PRIMARY_WRAPPING_KEY_WIDTH,
        WrappingKeyWidthClass::Bits256
    );
    assert_eq!(
        WINDOWS_DPAPI_ADDITIONAL_WRAPPING_KEY_WIDTHS,
        [WrappingKeyWidthClass::Bits512]
    );
    assert_eq!(
        WINDOWS_DPAPI_SUPPORTED_WRAPPING_KEY_WIDTHS,
        WrappingKeyWidthClass::ALL
    );
    assert_eq!(
        WINDOWS_DPAPI_SUPPORTED_OPERATIONS,
        CredentialStoreOperationKind::ALL
    );
    assert_eq!(
        WINDOWS_DPAPI_SUPPORTED_FINALITY_MODES,
        CredentialStoreFinalityMode::ALL
    );
    assert_eq!(
        WINDOWS_DPAPI_REQUIRED_SLOT_RELATIONS,
        CredentialStoreSlotRelation::ALL
    );
    assert_eq!(
        WINDOWS_DPAPI_CRASH_REPETITION_POLICY,
        CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId
    );
    assert_eq!(
        WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY,
        CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect
    );
    assert_eq!(
        WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION,
        SettlementOutcomeRecordVersion::V1
    );
    const {
        assert!(WINDOWS_DPAPI_PERFORMS_IRREVERSIBLE_EFFECT);
        assert!(WINDOWS_DPAPI_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE);
    }
    assert_eq!(
        WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS,
        [
            WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
            WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
        ]
    );
    for secret_form in WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS {
        assert_eq!(
            secret_form.custody_class(),
            SecretCustodyClass::CustodyProtected
        );
        assert_eq!(secret_form.material_kind(), SecretMaterialKind::WrappingKey);
    }
    assert_eq!(
        WINDOWS_DPAPI_ACCEPTED_SINGLE_USE_FORMS,
        [
            SingleUseFormDescriptor::Unscoped {
                secret_form: WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS[0],
            },
            SingleUseFormDescriptor::Unscoped {
                secret_form: WINDOWS_DPAPI_ACCEPTED_SECRET_FORMS[1],
            },
        ]
    );
}

/// Covers: IW-04, BRANCH-DECLARATION-EMPTY-SLOTS
/// Contract: BuildWindowsDpapiDeclarationDeps::empty and BuildWindowsDpapiDeclarationParams::empty construct the fieldless four-slot structs without deriving Default.
/// Arrange: fieldless struct literals and test-support slot builders.
/// Act: call BuildWindowsDpapiDeclarationDeps::empty() and BuildWindowsDpapiDeclarationParams::empty().
/// Assert: returned values equal the struct literals and test-support builders.
#[test]
fn empty_slot_constructors_return_fieldless_deps_and_params() {
    // Arrange
    let expected_deps = BuildWindowsDpapiDeclarationDeps {};
    let expected_params = BuildWindowsDpapiDeclarationParams {};

    // Act
    let deps = BuildWindowsDpapiDeclarationDeps::empty();
    let params = BuildWindowsDpapiDeclarationParams::empty();

    // Assert
    assert_eq!(deps, expected_deps);
    assert_eq!(params, expected_params);
    assert_eq!(deps, build_windows_dpapi_declaration_deps());
    assert_eq!(params, build_windows_dpapi_declaration_params());
}

/// Covers: IW-04, BRANCH-DECLARATION-PRINCIPALS-EXCEED-SETTINGS-LIMIT
/// Contract: build_windows_dpapi_declaration refuses a holder principal allowlist exceeding settings.max_authorized_principals() prior to holder-scope construction.
/// Arrange: settings with max_authorized_principals = 1 and a payload containing two distinct PrincipalId values.
/// Act: invoke build_windows_dpapi_declaration.
/// Assert: returns Err(WindowsDpapiDeclarationError::AuthorizedPrincipalsExceedSettingsLimit { actual_count: 2, max_allowed_by_settings: 1 }).
#[test]
fn build_declaration_refuses_principals_exceeding_settings_limit() {
    // Arrange
    let deps = BuildWindowsDpapiDeclarationDeps::empty();
    let params = BuildWindowsDpapiDeclarationParams::empty();
    let settings = build_windows_dpapi_settings(WindowsDpapiSettingsOverrides {
        max_authorized_principals: Some(1),
        ..WindowsDpapiSettingsOverrides::default()
    });
    let principals = BTreeSet::from([
        build_distinct_principal(0x11),
        build_distinct_principal(0x22),
    ]);
    let payload =
        build_windows_dpapi_declaration_payload(BuildWindowsDpapiDeclarationPayloadOverrides {
            settings: Some(settings),
            authorized_principals: Some(principals),
        });

    // Act
    let result = build_windows_dpapi_declaration(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            WindowsDpapiDeclarationError::AuthorizedPrincipalsExceedSettingsLimit {
                actual_count: 2,
                max_allowed_by_settings: 1,
            }
        )
    );
}

/// Covers: IW-04, CR-07, BRANCH-DECLARATION-HOLDER-SCOPE-REFUSED
/// Contract: build_windows_dpapi_declaration propagates CredentialStoreHolderScope::try_new refusals unchanged inside WindowsDpapiDeclarationError::HolderScope.
/// Arrange: valid settings and an empty authorized_principals BTreeSet.
/// Act: invoke build_windows_dpapi_declaration.
/// Assert: returns Err(WindowsDpapiDeclarationError::HolderScope(CredentialStoreDeclarationError::EmptyAuthorizedPrincipals)).
#[test]
fn build_declaration_propagates_holder_scope_refusal_unchanged() {
    // Arrange
    let deps = BuildWindowsDpapiDeclarationDeps::empty();
    let params = BuildWindowsDpapiDeclarationParams::empty();
    let payload =
        build_windows_dpapi_declaration_payload(BuildWindowsDpapiDeclarationPayloadOverrides {
            authorized_principals: Some(BTreeSet::new()),
            ..BuildWindowsDpapiDeclarationPayloadOverrides::default()
        });

    // Act
    let result = build_windows_dpapi_declaration(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(WindowsDpapiDeclarationError::HolderScope(
            CredentialStoreDeclarationError::EmptyAuthorizedPrincipals
        ))
    );
}

/// Covers: IW-04, CR-07, BRANCH-DECLARATION-BUILD-VALID
/// Contract: build_windows_dpapi_declaration constructs a cohesive CredentialStoreDeclaration bound to WindowsDpapi, ZeroInnerFamilySelections, both finality modes, both wrapping-key widths, and V1 outcome records when authorized_principals lies within 1..=max_authorized_principals.
/// Arrange: settings with custom keystore_namespace and max_authorized_principals = 2 alongside two distinct PrincipalId values.
/// Act: invoke build_windows_dpapi_declaration.
/// Assert: returns Ok with matching identifier, holder_scope, wrapping-key widths, operations, finality modes, slot relations, policies, and outcome record versions.
#[test]
fn build_declaration_admits_valid_settings_and_bounded_principals() {
    // Arrange
    let deps = BuildWindowsDpapiDeclarationDeps::empty();
    let params = BuildWindowsDpapiDeclarationParams::empty();
    let namespace = "chaintorrent.windows_dpapi.test_holder".to_owned();
    let settings = build_windows_dpapi_settings(WindowsDpapiSettingsOverrides {
        keystore_namespace: Some(namespace.clone()),
        max_authorized_principals: Some(2),
        ..WindowsDpapiSettingsOverrides::default()
    });
    let first_principal = build_distinct_principal(0x31);
    let second_principal = build_distinct_principal(0x32);
    let principals = BTreeSet::from([first_principal.clone(), second_principal.clone()]);
    let payload =
        build_windows_dpapi_declaration_payload(BuildWindowsDpapiDeclarationPayloadOverrides {
            settings: Some(settings),
            authorized_principals: Some(principals.clone()),
        });

    // Act
    let result = build_windows_dpapi_declaration(&deps, params, payload);

    // Assert
    let Ok(declaration) = result else {
        panic!("expected valid declaration build, got {result:?}");
    };
    assert_eq!(declaration.identifier(), WINDOWS_DPAPI_IDENTIFIER);
    assert_eq!(declaration.holder_scope().keystore_namespace(), namespace);
    assert_eq!(
        declaration.holder_scope().authorized_principals(),
        &principals
    );
    assert!(
        declaration
            .holder_scope()
            .contains_principal(&first_principal)
    );
    assert!(
        declaration
            .holder_scope()
            .contains_principal(&second_principal)
    );
    assert_eq!(
        declaration.accepted_wrapping_key_widths(),
        &BTreeSet::from(WINDOWS_DPAPI_SUPPORTED_WRAPPING_KEY_WIDTHS)
    );
    assert_eq!(
        declaration.supported_operations(),
        &BTreeSet::from(WINDOWS_DPAPI_SUPPORTED_OPERATIONS)
    );
    assert_eq!(
        declaration.required_slot_relations(),
        &BTreeSet::from(WINDOWS_DPAPI_REQUIRED_SLOT_RELATIONS)
    );
    assert_eq!(
        declaration.inner_selection_policy(),
        WINDOWS_DPAPI_INNER_SELECTION_POLICY
    );
    assert_eq!(
        declaration.performs_irreversible_effect(),
        WINDOWS_DPAPI_PERFORMS_IRREVERSIBLE_EFFECT
    );
    assert_eq!(
        declaration.supported_finality_modes(),
        &BTreeSet::from(WINDOWS_DPAPI_SUPPORTED_FINALITY_MODES)
    );
    assert_eq!(
        declaration.crash_repetition_policy(),
        WINDOWS_DPAPI_CRASH_REPETITION_POLICY
    );
    assert_eq!(
        declaration.can_raise_post_admission_refusal_or_failure(),
        WINDOWS_DPAPI_CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE
    );
    assert_eq!(
        declaration.post_effect_refusal_capability(),
        WINDOWS_DPAPI_POST_EFFECT_REFUSAL_CAPABILITY
    );
    assert_eq!(
        declaration.supported_outcome_record_versions(),
        &BTreeSet::from([WINDOWS_DPAPI_PRIMARY_OUTCOME_RECORD_VERSION])
    );
}

/// Covers: CR-07, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE, BRANCH-DECLARATION-ERROR-SOURCE-NONE
/// Contract: WindowsDpapiDeclarationError is Send + Sync + 'static, formats secret-free Display text for every variant, delegates source() for HolderScope, and returns None for AuthorizedPrincipalsExceedSettingsLimit.
/// Arrange: one AuthorizedPrincipalsExceedSettingsLimit error and one HolderScope(EmptyAuthorizedPrincipals) error.
/// Act: check Send + Sync + 'static bound, format both with Display, and inspect Error::source() on both.
/// Assert: Display outputs are non-empty and contain expected numeric/inner diagnostics without secret leakage, HolderScope::source downcasts to the exact inner CredentialStoreDeclarationError, and AuthorizedPrincipalsExceedSettingsLimit::source is None.
#[test]
fn declaration_error_display_and_source_behave_per_contract() {
    // Arrange
    assert_error_is_send_sync_static::<WindowsDpapiDeclarationError>();
    let limit_error = WindowsDpapiDeclarationError::AuthorizedPrincipalsExceedSettingsLimit {
        actual_count: 3,
        max_allowed_by_settings: 1,
    };
    let inner_error = CredentialStoreDeclarationError::EmptyAuthorizedPrincipals;
    let scope_error = WindowsDpapiDeclarationError::HolderScope(inner_error);

    // Act
    let limit_display = limit_error.to_string();
    let scope_display = scope_error.to_string();
    let limit_source = limit_error.source();
    let scope_source = scope_error.source();

    // Assert
    assert!(limit_display.contains('3'));
    assert!(limit_display.contains('1'));
    assert!(scope_display.contains(&inner_error.to_string()));
    assert!(limit_source.is_none());
    let Some(source_ref) = scope_source else {
        panic!("expected HolderScope::source() to return Some");
    };
    let downcast = source_ref.downcast_ref::<CredentialStoreDeclarationError>();
    assert_eq!(downcast, Some(&inner_error));
}
