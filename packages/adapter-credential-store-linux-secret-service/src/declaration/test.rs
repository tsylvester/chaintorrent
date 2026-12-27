//! Unit tests proving requirement and branch obligations for [`super`].

use std::collections::BTreeSet;
use std::error::Error as StdError;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use credential_store_port::declaration::{
    CredentialStoreDeclarationError, CredentialStoreIdentifier, MAX_HOLDER_SCOPE_PRINCIPALS,
    WrappingKeyWidthClass,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_principal_id,
};

use crate::settings::{
    LinuxSecretServiceSettingsConstructorParamsOverrides, build_linux_secret_service_settings,
};

use super::{
    CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE, CRASH_REPETITION_POLICY,
    DeclareLinuxSecretServiceDeps, DeclareLinuxSecretServiceFn, DeclareLinuxSecretServiceParams,
    DeclareLinuxSecretServicePayloadOverrides, INNER_SELECTION_POLICY,
    LinuxSecretServiceDeclarationError, MEMBER_IDENTIFIER, PERFORMS_IRREVERSIBLE_EFFECT,
    POST_EFFECT_REFUSAL_CAPABILITY, PRIMARY_OUTCOME_RECORD_VERSION, REQUIRED_SLOT_RELATIONS,
    SUPPORTED_FINALITY_MODES, SUPPORTED_OPERATIONS, SUPPORTED_OUTCOME_RECORD_VERSIONS,
    build_declare_linux_secret_service_payload, build_linux_secret_service_declaration,
    declare_linux_secret_service,
};

fn distinct_principal(seed: u8) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [seed; EVM_PRINCIPAL_ID_BYTES],
        })),
    })
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-04, CR-07, BRANCH-DECLARE-SUCCESS
/// Contract: declare_linux_secret_service assembles a cohesive CredentialStoreDeclaration fixed to LinuxSecretService with all declared constants and CustodyProtected Unscoped WrappingKey forms.
/// Arrange: default DeclareLinuxSecretServicePayload from build_declare_linux_secret_service_payload and DeclareLinuxSecretServiceFn function pointer.
/// Act:     invoke declare_linux_secret_service through DeclareLinuxSecretServiceFn.
/// Assert:  returns Ok with fixed LinuxSecretService identifier, matching holder scope and widths, CustodyProtected Unscoped WrappingKey projections, all declared policy constants, and builder parity.
#[test]
fn declare_linux_secret_service_assembles_cohesive_declaration_with_fixed_constants()
-> Result<(), LinuxSecretServiceDeclarationError> {
    // Arrange
    let payload = build_declare_linux_secret_service_payload(
        DeclareLinuxSecretServicePayloadOverrides::default(),
    );
    let expected_namespace = payload.settings.keystore_namespace().to_owned();
    let expected_principals = payload.authorized_principals.clone();
    let expected_widths = payload.settings.accepted_wrapping_key_widths().clone();
    let declare_fn: DeclareLinuxSecretServiceFn = declare_linux_secret_service;

    // Act
    let result = declare_fn(
        &DeclareLinuxSecretServiceDeps {},
        DeclareLinuxSecretServiceParams {},
        payload,
    );

    // Assert
    let declaration = result?;
    assert_eq!(
        MEMBER_IDENTIFIER,
        CredentialStoreIdentifier::LinuxSecretService
    );
    assert_eq!(declaration.identifier(), MEMBER_IDENTIFIER);
    assert_eq!(
        declaration.holder_scope().keystore_namespace(),
        expected_namespace
    );
    assert_eq!(
        declaration.holder_scope().authorized_principals(),
        &expected_principals
    );
    assert_eq!(declaration.accepted_wrapping_key_widths(), &expected_widths);
    for &width in declaration.accepted_wrapping_key_widths() {
        let secret_form = width.secret_form_descriptor();
        assert_eq!(
            secret_form.custody_class(),
            SecretCustodyClass::CustodyProtected
        );
        assert_eq!(secret_form.material_kind(), SecretMaterialKind::WrappingKey);
        assert_eq!(
            width.single_use_form_descriptor(),
            SingleUseFormDescriptor::Unscoped { secret_form }
        );
    }
    assert_eq!(
        declaration.supported_operations(),
        &SUPPORTED_OPERATIONS.into_iter().collect()
    );
    assert_eq!(
        declaration.required_slot_relations(),
        &REQUIRED_SLOT_RELATIONS.into_iter().collect()
    );
    assert_eq!(declaration.inner_selection_policy(), INNER_SELECTION_POLICY);
    assert_eq!(
        declaration.performs_irreversible_effect(),
        PERFORMS_IRREVERSIBLE_EFFECT
    );
    assert_eq!(
        declaration.supported_finality_modes(),
        &SUPPORTED_FINALITY_MODES.into_iter().collect()
    );
    assert_eq!(
        declaration.crash_repetition_policy(),
        CRASH_REPETITION_POLICY
    );
    assert_eq!(
        declaration.can_raise_post_admission_refusal_or_failure(),
        CAN_RAISE_POST_ADMISSION_REFUSAL_OR_FAILURE
    );
    assert_eq!(
        declaration.post_effect_refusal_capability(),
        POST_EFFECT_REFUSAL_CAPABILITY
    );
    assert_eq!(
        declaration.supported_outcome_record_versions(),
        &SUPPORTED_OUTCOME_RECORD_VERSIONS.into_iter().collect()
    );
    assert!(
        declaration
            .supported_outcome_record_versions()
            .contains(&PRIMARY_OUTCOME_RECORD_VERSION)
    );
    assert_eq!(
        declaration,
        build_linux_secret_service_declaration(DeclareLinuxSecretServicePayloadOverrides::default())
    );
    Ok(())
} // declare_linux_secret_service_assembles_cohesive_declaration_with_fixed_constants

/// Covers: IW-04, CR-07, BRANCH-DECLARE-SUCCESS
/// Contract: declare_linux_secret_service succeeds at exact settings max_authorized_principals ceiling and preserves narrowed accepted wrapping-key widths.
/// Arrange: settings widened to max_authorized_principals = 3 with Bits256 width only, paired with 3 distinct principals.
/// Act:     call declare_linux_secret_service with the widened payload.
/// Assert:  returns Ok preserving all 3 principals and the single Bits256 width class.
#[test]
fn declare_linux_secret_service_admits_exact_settings_principal_ceiling_and_narrowed_widths()
-> Result<(), LinuxSecretServiceDeclarationError> {
    // Arrange
    let settings =
        build_linux_secret_service_settings(LinuxSecretServiceSettingsConstructorParamsOverrides {
            max_authorized_principals: Some(3),
            accepted_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits256])),
            ..LinuxSecretServiceSettingsConstructorParamsOverrides::default()
        });
    let authorized_principals = BTreeSet::from([
        distinct_principal(0x11),
        distinct_principal(0x22),
        distinct_principal(0x33),
    ]);
    let payload =
        build_declare_linux_secret_service_payload(DeclareLinuxSecretServicePayloadOverrides {
            settings: Some(settings),
            authorized_principals: Some(authorized_principals.clone()),
        });

    // Act
    let result = declare_linux_secret_service(
        &DeclareLinuxSecretServiceDeps {},
        DeclareLinuxSecretServiceParams {},
        payload,
    );

    // Assert
    let declaration = result?;
    assert_eq!(
        declaration.holder_scope().authorized_principals(),
        &authorized_principals
    );
    assert_eq!(
        declaration.accepted_wrapping_key_widths(),
        &BTreeSet::from([WrappingKeyWidthClass::Bits256])
    );
    Ok(())
} // declare_linux_secret_service_admits_exact_settings_principal_ceiling_and_narrowed_widths

/// Covers: IW-04, BRANCH-DECLARE-PORT-SCOPE-REFUSED
/// Contract: declare_linux_secret_service fails closed with PortDeclaration(EmptyAuthorizedPrincipals) when authorized_principals is empty.
/// Arrange: payload carrying default settings and an empty authorized_principals set.
/// Act:     call declare_linux_secret_service.
/// Assert:  returns Err(LinuxSecretServiceDeclarationError::PortDeclaration(CredentialStoreDeclarationError::EmptyAuthorizedPrincipals)).
#[test]
fn declare_linux_secret_service_refuses_empty_authorized_principals() {
    // Arrange
    let payload =
        build_declare_linux_secret_service_payload(DeclareLinuxSecretServicePayloadOverrides {
            authorized_principals: Some(BTreeSet::new()),
            ..DeclareLinuxSecretServicePayloadOverrides::default()
        });

    // Act
    let result = declare_linux_secret_service(
        &DeclareLinuxSecretServiceDeps {},
        DeclareLinuxSecretServiceParams {},
        payload,
    );

    // Assert
    assert_eq!(
        result,
        Err(LinuxSecretServiceDeclarationError::PortDeclaration(
            CredentialStoreDeclarationError::EmptyAuthorizedPrincipals,
        ))
    );
} // declare_linux_secret_service_refuses_empty_authorized_principals

/// Covers: IW-04, BRANCH-DECLARE-PORT-SCOPE-REFUSED
/// Contract: declare_linux_secret_service fails closed with PortDeclaration(AuthorizedPrincipalsExceedMaximum) when authorized_principals exceeds MAX_HOLDER_SCOPE_PRINCIPALS.
/// Arrange: settings at MAX_HOLDER_SCOPE_PRINCIPALS paired with 65 distinct principals.
/// Act:     call declare_linux_secret_service.
/// Assert:  returns Err(PortDeclaration(AuthorizedPrincipalsExceedMaximum { actual_count: 65, max_count: MAX_HOLDER_SCOPE_PRINCIPALS })).
#[test]
fn declare_linux_secret_service_refuses_principals_exceeding_port_maximum() {
    // Arrange
    let settings =
        build_linux_secret_service_settings(LinuxSecretServiceSettingsConstructorParamsOverrides {
            max_authorized_principals: Some(MAX_HOLDER_SCOPE_PRINCIPALS),
            ..LinuxSecretServiceSettingsConstructorParamsOverrides::default()
        });
    let mut authorized_principals = BTreeSet::new();
    for seed in 1_u8..=65_u8 {
        authorized_principals.insert(distinct_principal(seed));
    }
    let payload =
        build_declare_linux_secret_service_payload(DeclareLinuxSecretServicePayloadOverrides {
            settings: Some(settings),
            authorized_principals: Some(authorized_principals),
        });

    // Act
    let result = declare_linux_secret_service(
        &DeclareLinuxSecretServiceDeps {},
        DeclareLinuxSecretServiceParams {},
        payload,
    );

    // Assert
    assert_eq!(
        result,
        Err(LinuxSecretServiceDeclarationError::PortDeclaration(
            CredentialStoreDeclarationError::AuthorizedPrincipalsExceedMaximum {
                actual_count: 65,
                max_count: MAX_HOLDER_SCOPE_PRINCIPALS,
            },
        ))
    );
} // declare_linux_secret_service_refuses_principals_exceeding_port_maximum

/// Covers: IW-04, BRANCH-DECLARE-PRINCIPALS-EXCEED-SETTINGS-LIMIT
/// Contract: declare_linux_secret_service refuses holder allowlists exceeding LinuxSecretServiceSettings::max_authorized_principals.
/// Arrange: default single-principal settings (max_authorized_principals = 1) paired with 2 distinct principals.
/// Act:     call declare_linux_secret_service.
/// Assert:  returns Err(AuthorizedPrincipalsExceedSettingsLimit { actual_count: 2, settings_max_principals: 1 }).
#[test]
fn declare_linux_secret_service_refuses_principals_exceeding_settings_limit() {
    // Arrange
    let authorized_principals =
        BTreeSet::from([distinct_principal(0x11), distinct_principal(0x22)]);
    let payload =
        build_declare_linux_secret_service_payload(DeclareLinuxSecretServicePayloadOverrides {
            authorized_principals: Some(authorized_principals),
            ..DeclareLinuxSecretServicePayloadOverrides::default()
        });

    // Act
    let result = declare_linux_secret_service(
        &DeclareLinuxSecretServiceDeps {},
        DeclareLinuxSecretServiceParams {},
        payload,
    );

    // Assert
    assert_eq!(
        result,
        Err(
            LinuxSecretServiceDeclarationError::AuthorizedPrincipalsExceedSettingsLimit {
                actual_count: 2,
                settings_max_principals: 1,
            },
        )
    );
} // declare_linux_secret_service_refuses_principals_exceeding_settings_limit

/// Covers: CR-07, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE
/// Contract: LinuxSecretServiceDeclarationError formats both variants without secret bytes or raw principal encodings and is Send + Sync + 'static.
/// Arrange: one PortDeclaration variant and one AuthorizedPrincipalsExceedSettingsLimit variant.
/// Act:     format both variants via Display and verify Send + Sync + 'static trait bounds.
/// Assert:  PortDeclaration delegates to inner Display verbatim, AuthorizedPrincipalsExceedSettingsLimit includes both numeric counts and zero hex/raw principal bytes, and Send + Sync + 'static holds.
#[test]
fn declaration_error_display_is_secret_free_and_thread_safe() {
    // Arrange
    assert_send_sync_static::<LinuxSecretServiceDeclarationError>();
    let inner = CredentialStoreDeclarationError::EmptyAuthorizedPrincipals;
    let port_error = LinuxSecretServiceDeclarationError::PortDeclaration(inner);
    let limit_error = LinuxSecretServiceDeclarationError::AuthorizedPrincipalsExceedSettingsLimit {
        actual_count: 3,
        settings_max_principals: 1,
    };

    // Act
    let port_rendered = port_error.to_string();
    let limit_rendered = limit_error.to_string();

    // Assert
    assert_eq!(port_rendered, inner.to_string());
    assert!(limit_rendered.contains('3'));
    assert!(limit_rendered.contains('1'));
    assert!(!limit_rendered.contains("0x"));
} // declaration_error_display_is_secret_free_and_thread_safe

/// Covers: IW-04, CR-07, BRANCH-DECLARATION-ERROR-SOURCE-PORT
/// Contract: std::error::Error::source on PortDeclaration returns Some pointing to the carried CredentialStoreDeclarationError.
/// Arrange: LinuxSecretServiceDeclarationError::PortDeclaration wrapping CredentialStoreDeclarationError::EmptyAuthorizedPrincipals.
/// Act:     call StdError::source on the error and downcast to CredentialStoreDeclarationError.
/// Assert:  source is Some and downcasts to the exact carried CredentialStoreDeclarationError value.
#[test]
fn declaration_error_source_exposes_port_declaration_error() {
    // Arrange
    let inner = CredentialStoreDeclarationError::EmptyAuthorizedPrincipals;
    let error = LinuxSecretServiceDeclarationError::PortDeclaration(inner);

    // Act
    let source = error.source();

    // Assert
    let downcast = source.and_then(|err| err.downcast_ref::<CredentialStoreDeclarationError>());
    assert_eq!(downcast, Some(&inner));
} // declaration_error_source_exposes_port_declaration_error

/// Covers: IW-04, CR-07, BRANCH-DECLARATION-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source on AuthorizedPrincipalsExceedSettingsLimit returns None.
/// Arrange: LinuxSecretServiceDeclarationError::AuthorizedPrincipalsExceedSettingsLimit { actual_count: 2, settings_max_principals: 1 }.
/// Act:     call StdError::source on the error.
/// Assert:  source is None.
#[test]
fn declaration_error_source_is_none_for_settings_limit_error() {
    // Arrange
    let error = LinuxSecretServiceDeclarationError::AuthorizedPrincipalsExceedSettingsLimit {
        actual_count: 2,
        settings_max_principals: 1,
    };

    // Act
    let source = error.source();

    // Assert
    assert!(source.is_none());
} // declaration_error_source_is_none_for_settings_limit_error
