//! Unit tests for `CredentialStoreCompositionRefusal::identifier` across all thirteen variants and all three members in [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclarationError,
    CredentialStoreFinalityMode, CredentialStoreIdentifier, CredentialStoreOperationKind,
    CredentialStoreSlotRelation, WrappingKeyWidthClass,
};

use super::CredentialStoreCompositionRefusal;

/// Covers: IC-05, IW-04, CR-07, BRANCH-REFUSAL-IDENTIFIER
/// Contract: CredentialStoreCompositionRefusal::identifier returns the refusing member's CredentialStoreIdentifier across all thirteen variants and all three members.
/// Arrange: all thirteen CredentialStoreCompositionRefusal variants instantiated for MacosKeychain, WindowsDpapi, and LinuxSecretService.
/// Act: invoke identifier() on every variant for every member.
/// Assert: every call returns the exact CredentialStoreIdentifier carried by that refusal.
#[test]
fn composition_refusal_identifier_returns_refusing_member_for_every_variant() {
    // Arrange
    let cases = [
        (
            "macos_keychain_unsupported_operation",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnsupportedOperation {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_missing_required_slot_relation",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::MissingRequiredSlotRelation {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                missing_relation: CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_incompatible_execution_scope",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_missing_compensable_saga_wiring",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                finality_mode: CredentialStoreFinalityMode::Compensable,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_unadmitted_crash_repetition",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                crash_repetition_policy: CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_unaccepted_holder_principal_form",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_unauthorized_holder_principal",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                }),
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_holder_principal_form_mismatch",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_unsupported_wrapping_key_width",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_missing_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_unexpected_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                unexpected_form: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_declaration",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::Declaration {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                source: CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "macos_keychain_wrapping_key_width_mismatch",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_width: WrappingKeyWidthClass::Bits256,
                received_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreIdentifier::MacosKeychain,
        ),
        (
            "windows_dpapi_unsupported_operation",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnsupportedOperation {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_missing_required_slot_relation",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::MissingRequiredSlotRelation {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                missing_relation: CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_incompatible_execution_scope",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_missing_compensable_saga_wiring",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                finality_mode: CredentialStoreFinalityMode::Compensable,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_unadmitted_crash_repetition",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                crash_repetition_policy: CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_unaccepted_holder_principal_form",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_unauthorized_holder_principal",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                }),
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_holder_principal_form_mismatch",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_unsupported_wrapping_key_width",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                expected_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_missing_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_unexpected_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                unexpected_form: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_declaration",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::Declaration {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                source: CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "windows_dpapi_wrapping_key_width_mismatch",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                expected_width: WrappingKeyWidthClass::Bits256,
                received_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreIdentifier::WindowsDpapi,
        ),
        (
            "linux_secret_service_unsupported_operation",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnsupportedOperation {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_missing_required_slot_relation",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::MissingRequiredSlotRelation {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                missing_relation: CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_incompatible_execution_scope",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_missing_compensable_saga_wiring",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                finality_mode: CredentialStoreFinalityMode::Compensable,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_unadmitted_crash_repetition",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                crash_repetition_policy: CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_unaccepted_holder_principal_form",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_unauthorized_holder_principal",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                }),
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_holder_principal_form_mismatch",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_unsupported_wrapping_key_width",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                expected_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_missing_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_unexpected_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                unexpected_form: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_declaration",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::Declaration {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                source: CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
        (
            "linux_secret_service_wrapping_key_width_mismatch",
            "BRANCH-REFUSAL-IDENTIFIER",
            CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                expected_width: WrappingKeyWidthClass::Bits256,
                received_width: WrappingKeyWidthClass::Bits512,
            },
            CredentialStoreIdentifier::LinuxSecretService,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, refusal, expected)| {
            (case_name, branch_tag, refusal.identifier(), expected)
        })
        .collect();

    // Assert
    for (case_name, branch_tag, actual, expected) in outcomes {
        assert_eq!(actual, expected, "{case_name} ({branch_tag})");
    }
} // composition_refusal_identifier_returns_refusing_member_for_every_variant
