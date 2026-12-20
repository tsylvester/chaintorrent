//! Unit tests for holder-scope, principal-form, and accepted wrapping-key width refusals in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};

use crate::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides,
    CredentialStoreHolderScopeConstructorParamsOverrides, CredentialStoreIdentifier,
    CredentialStoreInputSlotFormsOverrides, CredentialStoreOperationPlanInput,
    CredentialStoreStagePlanParamsConstructorParamsOverrides, WrappingKeyWidthClass,
    build_credential_store_declaration, build_credential_store_holder_scope,
    build_credential_store_input_slot_forms, build_credential_store_stage_plan_params,
    build_wrapping_key_slot_id,
};

use super::{
    CredentialStoreAcceptanceParamsOverrides, CredentialStoreAcceptancePayloadOverrides,
    CredentialStoreCompositionRefusal, accept_credential_store,
    build_credential_store_acceptance_deps, build_credential_store_acceptance_params,
    build_credential_store_acceptance_payload,
};

/// Covers: IC-05, IW-04, BRANCH-ACCEPT-UNACCEPTED-HOLDER-PRINCIPAL-FORM
/// Contract: accept_credential_store refuses a HolderPrincipal input form absent from every principal in declaration.holder_scope().
/// Arrange: an EvmBytes20-only scope receiving ProtocolBytes64 input form, and a ProtocolBytes64-only scope receiving EvmBytes20 input form.
/// Act: invoke accept_credential_store for both disjoint form pairs.
/// Assert: both return Err(UnacceptedHolderPrincipalForm) carrying the received unaccepted PrincipalIdFormDescriptor.
#[test]
fn unaccepted_holder_principal_form_refused_for_disjoint_scope_forms() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let evm_only_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            identifier: Some(CredentialStoreIdentifier::MacosKeychain),
            holder_scope: Some(build_credential_store_holder_scope(
                CredentialStoreHolderScopeConstructorParamsOverrides {
                    authorized_principals: Some(BTreeSet::from([evm_principal.clone()])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let pq_only_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
            holder_scope: Some(build_credential_store_holder_scope(
                CredentialStoreHolderScopeConstructorParamsOverrides {
                    authorized_principals: Some(BTreeSet::from([pq_principal.clone()])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let evm_scope_refusal = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(evm_only_decl),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    holder_principal: Some(evm_principal),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
        }),
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                },
            )),
        }),
    );
    let pq_scope_refusal = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(pq_only_decl),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    holder_principal: Some(pq_principal),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
        }),
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    holder_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    ..Default::default()
                },
            )),
        }),
    );

    // Assert
    assert_eq!(
        evm_scope_refusal,
        Err(
            CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                holder_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        )
    );
    assert_eq!(
        pq_scope_refusal,
        Err(
            CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            }
        )
    );
} // unaccepted_holder_principal_form_refused_for_disjoint_scope_forms

/// Covers: IC-05, IW-04, BRANCH-ACCEPT-UNAUTHORIZED-HOLDER-PRINCIPAL
/// Contract: accept_credential_store refuses a stage plan targeting a holder PrincipalId absent from declaration.holder_scope().authorized_principals() even when its form is accepted.
/// Arrange: default EvmBytes20 holder scope and a distinct unauthorized EvmBytes20 PrincipalId in stage plan parameters.
/// Act: invoke accept_credential_store.
/// Assert: returns Err(UnauthorizedHolderPrincipal) carrying the unauthorized PrincipalId.
#[test]
fn unauthorized_holder_principal_refused_outside_allowlist() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let unauthorized_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x99_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let params =
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    holder_principal: Some(unauthorized_principal.clone()),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let payload = build_credential_store_acceptance_payload(Default::default());

    // Act
    let result = accept_credential_store(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                holder_principal: unauthorized_principal,
            }
        )
    );
} // unauthorized_holder_principal_refused_outside_allowlist

/// Covers: IC-05, IW-04, BRANCH-ACCEPT-HOLDER-PRINCIPAL-FORM-MISMATCH
/// Contract: accept_credential_store refuses disagreement between input_forms.holder_principal_form and plan_params.holder_principal().form_descriptor() inside a dual-form holder scope.
/// Arrange: a holder scope authorizing both EvmBytes20 and ProtocolBytes64 principals, pairing an EvmBytes20 plan principal with ProtocolBytes64 input form and vice versa.
/// Act: invoke accept_credential_store on both mismatched pairs.
/// Assert: both return Err(HolderPrincipalFormMismatch) with exact expected_form and received_form.
#[test]
fn holder_principal_form_mismatch_refused_in_dual_form_scope() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let dual_scope_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
            holder_scope: Some(build_credential_store_holder_scope(
                CredentialStoreHolderScopeConstructorParamsOverrides {
                    authorized_principals: Some(BTreeSet::from([
                        evm_principal.clone(),
                        pq_principal.clone(),
                    ])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let evm_plan_pq_input = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(dual_scope_decl.clone()),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    holder_principal: Some(evm_principal),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
        }),
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                },
            )),
        }),
    );
    let pq_plan_evm_input = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(dual_scope_decl),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    holder_principal: Some(pq_principal),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
        }),
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    holder_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                    ..Default::default()
                },
            )),
        }),
    );

    // Assert
    assert_eq!(
        evm_plan_pq_input,
        Err(
            CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        )
    );
    assert_eq!(
        pq_plan_evm_input,
        Err(
            CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                received_form: PrincipalIdFormDescriptor::EvmBytes20,
            }
        )
    );
} // holder_principal_form_mismatch_refused_in_dual_form_scope

/// Covers: IC-05, IW-04, BRANCH-ACCEPT-UNSUPPORTED-WRAPPING-KEY-WIDTH
/// Contract: accept_credential_store refuses a stage plan requesting a WrappingKeyWidthClass absent from declaration.accepted_wrapping_key_widths().
/// Arrange: a Bits256-only declaration requested with Bits512 and a Bits512-only declaration requested with Bits256.
/// Act: invoke accept_credential_store for both unsupported width requests.
/// Assert: both return Err(UnsupportedWrappingKeyWidth) carrying the unsupported expected_width.
#[test]
fn unsupported_wrapping_key_width_refused_when_absent_from_declaration() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let slot_id = build_wrapping_key_slot_id(Default::default());
    let bits256_only_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            accepted_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits256])),
            ..Default::default()
        });
    let bits512_only_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
            accepted_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits512])),
            ..Default::default()
        });

    // Act
    let refused_512 = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(bits256_only_decl),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    operation_input: Some(CredentialStoreOperationPlanInput::StoreWrappingKey {
                        target_slot_id: slot_id,
                        expected_width: WrappingKeyWidthClass::Bits512,
                        saga_wiring_present: true,
                    }),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
        }),
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    single_use_wrapping_key_form: Some(Some(
                        WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
                    )),
                    ..Default::default()
                },
            )),
        }),
    );
    let refused_256 = accept_credential_store(
        &deps,
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(bits512_only_decl),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    operation_input: Some(CredentialStoreOperationPlanInput::StoreWrappingKey {
                        target_slot_id: slot_id,
                        expected_width: WrappingKeyWidthClass::Bits256,
                        saga_wiring_present: true,
                    }),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                },
            )),
        }),
        build_credential_store_acceptance_payload(Default::default()),
    );

    // Assert
    assert_eq!(
        refused_512,
        Err(
            CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                expected_width: WrappingKeyWidthClass::Bits512,
            }
        )
    );
    assert_eq!(
        refused_256,
        Err(
            CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                expected_width: WrappingKeyWidthClass::Bits256,
            }
        )
    );
} // unsupported_wrapping_key_width_refused_when_absent_from_declaration
