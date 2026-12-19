//! Exhaustive unaccepted closed form-descriptor rejection cases across identity, key-commitment, DID-anchor, and compatibility-suite families for [`super::mock_consumer_unaccepted`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    build_compatibility_statement_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_did_document_anchor, build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    ChainFormsDeclaration, ChainFormsIdentifier, ChainIdentityInputForms,
    EvmIdentityInputFormsOverrides, PqIdentityInputFormsOverrides, build_evm_identity_input_forms,
    build_pq_identity_input_forms,
};
use crate::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, DerivePrincipalInput,
    DerivePrincipalParamsOverrides, EvmPrincipalBindingInputOverrides,
    PqPrincipalBindingInputOverrides, build_derive_principal_params,
    build_evm_principal_binding_input, build_pq_principal_binding_input,
};

use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerRegressionCase,
};
use super::mock_consumer_cases::plan_for;

pub(super) fn append_unaccepted_identity_cases(
    declaration: ChainFormsDeclaration,
    stage_key: StageIdempotencyKey,
    cases: &mut Vec<ChainFormsConsumerRegressionCase>,
) {
    let identifier = declaration.identifier;
    let plan_params = plan_for(identifier);
    let check = ChainFormsConsumerContractCheck::UnacceptedDescriptorVariants;
    let valid_compat =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: None,
        });

    // Every unaccepted HandshakeKeyCommitmentFormDescriptor variant
    for hk_form in HandshakeKeyCommitmentFormDescriptor::ALL {
        if declaration
            .accepted_handshake_commitment_forms
            .contains(&hk_form)
        {
            continue;
        }
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::DerivePrincipal(
                build_derive_principal_params(DerivePrincipalParamsOverrides {
                    plan_params: Some(plan_params),
                    input_forms: Some(ChainIdentityInputForms::EvmBytes20(
                        build_evm_identity_input_forms(EvmIdentityInputFormsOverrides {
                            word_layout: Some(identifier.word_layout()),
                            handshake_commitment_form: Some(hk_form),
                            ..EvmIdentityInputFormsOverrides::default()
                        }),
                    )),
                    expected_identity_form: Some(identifier.identity_form()),
                    expected_compatibility_form: Some(
                        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    ),
                }),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::DerivePrincipal(
                DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
                    EvmPrincipalBindingInputOverrides {
                        compatibility_statement: Some(valid_compat.clone()),
                        handshake_key_commitment: Some(build_handshake_key_commitment(
                            HandshakeKeyCommitmentConstructorParamsOverrides {
                                form_descriptor: Some(hk_form),
                                view: None,
                            },
                        )),
                        ..EvmPrincipalBindingInputOverrides::default()
                    },
                )),
            )),
            expected_single_use_count: 0,
        });
    }

    // Every unaccepted PqKeyCommitmentFormDescriptor variant
    for pq_form in PqKeyCommitmentFormDescriptor::ALL {
        if declaration.accepted_pq_anchor_forms.contains(&pq_form) {
            continue;
        }
        let pq_commitment = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(pq_form),
            view: None,
        });
        let (input_forms, derive_input) = match identifier {
            ChainFormsIdentifier::Evm => (
                ChainIdentityInputForms::EvmBytes20(build_evm_identity_input_forms(
                    EvmIdentityInputFormsOverrides {
                        pq_anchor_form: Some(pq_form),
                        ..EvmIdentityInputFormsOverrides::default()
                    },
                )),
                DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
                    EvmPrincipalBindingInputOverrides {
                        compatibility_statement: Some(valid_compat.clone()),
                        pq_key_commitment: Some(pq_commitment),
                        ..EvmPrincipalBindingInputOverrides::default()
                    },
                )),
            ),
            ChainFormsIdentifier::Pq => (
                ChainIdentityInputForms::PqBytes64Native(build_pq_identity_input_forms(
                    PqIdentityInputFormsOverrides {
                        pq_anchor_form: Some(pq_form),
                        ..PqIdentityInputFormsOverrides::default()
                    },
                )),
                DerivePrincipalInput::PqNativePrincipal(build_pq_principal_binding_input(
                    PqPrincipalBindingInputOverrides {
                        compatibility_statement: Some(valid_compat.clone()),
                        pq_key_commitment: Some(pq_commitment),
                        ..PqPrincipalBindingInputOverrides::default()
                    },
                )),
            ),
        };
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::DerivePrincipal(
                build_derive_principal_params(DerivePrincipalParamsOverrides {
                    plan_params: Some(plan_params),
                    input_forms: Some(input_forms),
                    expected_identity_form: Some(identifier.identity_form()),
                    expected_compatibility_form: Some(
                        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    ),
                }),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::DerivePrincipal(
                derive_input,
            )),
            expected_single_use_count: 0,
        });
    }

    // Every unaccepted DidDocumentAnchorFormDescriptor variant
    for did_form in DidDocumentAnchorFormDescriptor::ALL {
        if declaration.accepted_did_anchor_forms.contains(&did_form) {
            continue;
        }
        let did_anchor = build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(did_form),
            view: None,
        });
        let (input_forms, derive_input) = match identifier {
            ChainFormsIdentifier::Evm => (
                ChainIdentityInputForms::EvmBytes20(build_evm_identity_input_forms(
                    EvmIdentityInputFormsOverrides {
                        did_anchor_form: Some(did_form),
                        ..EvmIdentityInputFormsOverrides::default()
                    },
                )),
                DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
                    EvmPrincipalBindingInputOverrides {
                        compatibility_statement: Some(valid_compat.clone()),
                        did_document_anchor: Some(did_anchor),
                        ..EvmPrincipalBindingInputOverrides::default()
                    },
                )),
            ),
            ChainFormsIdentifier::Pq => (
                ChainIdentityInputForms::PqBytes64Native(build_pq_identity_input_forms(
                    PqIdentityInputFormsOverrides {
                        did_anchor_form: Some(did_form),
                        ..PqIdentityInputFormsOverrides::default()
                    },
                )),
                DerivePrincipalInput::PqNativePrincipal(build_pq_principal_binding_input(
                    PqPrincipalBindingInputOverrides {
                        compatibility_statement: Some(valid_compat.clone()),
                        did_document_anchor: Some(did_anchor),
                        ..PqPrincipalBindingInputOverrides::default()
                    },
                )),
            ),
        };
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::DerivePrincipal(
                build_derive_principal_params(DerivePrincipalParamsOverrides {
                    plan_params: Some(plan_params),
                    input_forms: Some(input_forms),
                    expected_identity_form: Some(identifier.identity_form()),
                    expected_compatibility_form: Some(
                        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    ),
                }),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::DerivePrincipal(
                derive_input,
            )),
            expected_single_use_count: 0,
        });
    }

    // Every unaccepted CompatibilityStatementFormDescriptor variant
    for compat_form in CompatibilityStatementFormDescriptor::ALL {
        if declaration
            .accepted_compatibility_statement_forms
            .contains(&compat_form)
        {
            continue;
        }
        let bad_compat = build_compatibility_statement_product(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(compat_form),
                view: None,
            },
        );
        let derive_input = match identifier {
            ChainFormsIdentifier::Evm => DerivePrincipalInput::EvmAccount(
                build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides {
                    compatibility_statement: Some(bad_compat),
                    ..EvmPrincipalBindingInputOverrides::default()
                }),
            ),
            ChainFormsIdentifier::Pq => DerivePrincipalInput::PqNativePrincipal(
                build_pq_principal_binding_input(PqPrincipalBindingInputOverrides {
                    compatibility_statement: Some(bad_compat),
                    ..PqPrincipalBindingInputOverrides::default()
                }),
            ),
        };
        cases.push(ChainFormsConsumerRegressionCase {
            check,
            operation_params: ChainFormsOperationParams::DerivePrincipal(
                build_derive_principal_params(DerivePrincipalParamsOverrides {
                    plan_params: Some(plan_params),
                    expected_identity_form: Some(identifier.identity_form()),
                    expected_compatibility_form: Some(compat_form),
                    ..DerivePrincipalParamsOverrides::default()
                }),
            ),
            idempotency_key: stage_key,
            envelope: ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::DerivePrincipal(
                derive_input,
            )),
            expected_single_use_count: 0,
        });
    }
}
