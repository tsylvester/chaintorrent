//! Unit tests for `CredentialStoreCompositionRefusal` secret-free `Display` and `Error::source` in [`super`].

use std::error::Error;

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

/// Covers: IC-05, IW-04, CR-07, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: Display for CredentialStoreCompositionRefusal renders canonical snake-case spellings, SingleUseFormDescriptor::fmt, and CredentialStoreDeclarationError::fmt with zero Debug enum or raw principal-byte formatting.
/// Arrange: all thirteen CredentialStoreCompositionRefusal variants for LinuxSecretService and their expected canonical token substrings.
/// Act: format every variant via Display.
/// Assert: every formatted message contains linux_secret_service and its variant-specific canonical spellings, and omits all Rust Debug enum names and raw principal hex bytes.
#[test]
fn composition_refusal_display_is_secret_free_and_uses_canonical_spellings() {
    // Arrange
    let cases: [(&str, &str, CredentialStoreCompositionRefusal, &[&str]); 13] = [
        (
            "unsupported_operation",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::UnsupportedOperation {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            },
            &["linux_secret_service", "rotate_wrapping_key"],
        ),
        (
            "missing_required_slot_relation",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::MissingRequiredSlotRelation {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                missing_relation: CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
            },
            &[
                "linux_secret_service",
                "holder_principal_within_declared_scope",
                "store_wrapping_key",
            ],
        ),
        (
            "incompatible_execution_scope",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
            &[
                "linux_secret_service",
                "finalize_wrapping_key",
                "stage_execution",
            ],
        ),
        (
            "missing_compensable_saga_wiring",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                finality_mode: CredentialStoreFinalityMode::Compensable,
            },
            &["linux_secret_service", "compensable", "store_wrapping_key"],
        ),
        (
            "unadmitted_crash_repetition",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                crash_repetition_policy: CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
            },
            &[
                "linux_secret_service",
                "retire_wrapping_key",
                "may_repeat_after_crash",
            ],
        ),
        (
            "unaccepted_holder_principal_form",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            &["linux_secret_service", "principal_id_protocol_bytes64"],
        ),
        (
            "unauthorized_holder_principal",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                }),
            },
            &["linux_secret_service", "principal_id_protocol_bytes64"],
        ),
        (
            "holder_principal_form_mismatch",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            &[
                "linux_secret_service",
                "principal_id_evm_bytes20",
                "principal_id_protocol_bytes64",
            ],
        ),
        (
            "unsupported_wrapping_key_width",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                expected_width: WrappingKeyWidthClass::Bits512,
            },
            &["linux_secret_service", "wrapping_key_512_bit"],
        ),
        (
            "missing_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
            &["linux_secret_service", "store_wrapping_key"],
        ),
        (
            "unexpected_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                unexpected_form: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
            },
            &[
                "linux_secret_service",
                "load_wrapping_key",
                "unscoped:wrapping_key:custody_protected:32B",
            ],
        ),
        (
            "declaration",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::Declaration {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                source: CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            },
            &["linux_secret_service", "decrypted_credential"],
        ),
        (
            "wrapping_key_width_mismatch",
            "BRANCH-REFUSAL-DISPLAY-SECRET-FREE",
            CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                expected_width: WrappingKeyWidthClass::Bits256,
                received_width: WrappingKeyWidthClass::Bits512,
            },
            &[
                "linux_secret_service",
                "wrapping_key_256_bit",
                "wrapping_key_512_bit",
            ],
        ),
    ];
    let forbidden_debug_tokens = [
        "LinuxSecretService",
        "RotateWrappingKey",
        "StoreWrappingKey",
        "FinalizeWrappingKey",
        "RetireWrappingKey",
        "LoadWrappingKey",
        "StageExecution",
        "MayRepeatAfterCrash",
        "EvmBytes20",
        "ProtocolBytes64",
        "PrincipalId",
        "Bits256",
        "Bits512",
        "55555555",
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, refusal, expected_tokens)| {
            (case_name, branch_tag, refusal.to_string(), expected_tokens)
        })
        .collect();

    // Assert
    for (case_name, branch_tag, message, expected_tokens) in outcomes {
        for token in expected_tokens {
            assert!(
                message.contains(token),
                "{case_name} ({branch_tag}): expected Display message '{message}' to contain '{token}'"
            );
        }
        for forbidden in forbidden_debug_tokens {
            assert!(
                !message.contains(forbidden),
                "{case_name} ({branch_tag}): Display message '{message}' must not contain Debug or raw token '{forbidden}'"
            );
        }
    }
} // composition_refusal_display_is_secret_free_and_uses_canonical_spellings

/// Covers: IC-05, IW-04, CR-07, BRANCH-REFUSAL-SOURCE-DECLARATION, BRANCH-REFUSAL-SOURCE-NONE
/// Contract: std::error::Error::source returns Some(source) downcasting to CredentialStoreDeclarationError on Declaration and returns None on all twelve local refusal variants.
/// Arrange: all thirteen CredentialStoreCompositionRefusal variants for MacosKeychain.
/// Act: inspect Error::source() on every variant and downcast Declaration's source.
/// Assert: only Declaration yields Some(&CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden { material_kind: DecryptedCredential }) and all twelve local variants return None.
#[test]
fn composition_refusal_error_source_exposes_declaration_cause_and_none_for_local_variants() {
    // Arrange
    let cases = [
        (
            "unsupported_operation",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::UnsupportedOperation {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            },
            None,
        ),
        (
            "missing_required_slot_relation",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::MissingRequiredSlotRelation {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                missing_relation: CredentialStoreSlotRelation::HolderPrincipalWithinDeclaredScope,
            },
            None,
        ),
        (
            "incompatible_execution_scope",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::IncompatibleExecutionScope {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
            None,
        ),
        (
            "missing_compensable_saga_wiring",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::MissingCompensableSagaWiring {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                finality_mode: CredentialStoreFinalityMode::Compensable,
            },
            None,
        ),
        (
            "unadmitted_crash_repetition",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::UnadmittedCrashRepetition {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                crash_repetition_policy: CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
            },
            None,
        ),
        (
            "unaccepted_holder_principal_form",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            None,
        ),
        (
            "unauthorized_holder_principal",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                holder_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                }),
            },
            None,
        ),
        (
            "holder_principal_form_mismatch",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            None,
        ),
        (
            "unsupported_wrapping_key_width",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_width: WrappingKeyWidthClass::Bits512,
            },
            None,
        ),
        (
            "missing_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
            None,
        ),
        (
            "unexpected_single_use_wrapping_key_slot",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                unexpected_form: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
            },
            None,
        ),
        (
            "declaration",
            "BRANCH-REFUSAL-SOURCE-DECLARATION",
            CredentialStoreCompositionRefusal::Declaration {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                source: CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            },
            Some(
                CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            ),
        ),
        (
            "wrapping_key_width_mismatch",
            "BRANCH-REFUSAL-SOURCE-NONE",
            CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_width: WrappingKeyWidthClass::Bits256,
                received_width: WrappingKeyWidthClass::Bits512,
            },
            None,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, refusal, expected)| {
            let source = refusal.source();
            let is_some = source.is_some();
            let downcast = source
                .and_then(|err| err.downcast_ref::<CredentialStoreDeclarationError>())
                .copied();
            (case_name, branch_tag, is_some, downcast, expected)
        })
        .collect();

    // Assert
    for (case_name, branch_tag, is_some, downcast, expected) in outcomes {
        assert_eq!(
            is_some,
            expected.is_some(),
            "{case_name} ({branch_tag}): Error::source presence mismatch"
        );
        assert_eq!(
            downcast, expected,
            "{case_name} ({branch_tag}): Error::source downcast mismatch"
        );
    }
} // composition_refusal_error_source_exposes_declaration_cause_and_none_for_local_variants
