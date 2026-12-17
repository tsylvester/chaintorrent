//! Unaccepted-descriptor `proptest` generator (`arb_unaccepted_descriptor_kem_port_input_for_plan`) for [`super`].

#![allow(clippy::expect_used)]

use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::Union;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, arb_capsule_product_for_form,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, arb_credential_product_for_form,
    arb_issuance_secret_product_for_form, arb_parameter_set_product_for_form,
    arb_single_use_credential_product_for_form,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, arb_deployment_id, arb_entitlement_id_for_form,
};

use crate::declaration::{KemIdentifier, KemOperation, KemStagePlanParams};
use crate::port::{
    KemAssetIdentityBinding, KemDecapsulateInput, KemEncapsulateCoinSource, KemEncapsulateInput,
    KemEntitlementIdentityBinding, KemIdentityBinding, KemIssueInput, KemPortInput,
    KemReissueInput,
};

use super::mock_generators::{
    arb_identity_binding_for_capability_and_scope, arb_kem_related_issue_input_for_form,
};

fn arb_unaccepted_identity_binding(
    identifier: KemIdentifier,
    expected_scope: IdentityScope,
) -> BoxedStrategy<KemIdentityBinding> {
    let mut arms: Vec<BoxedStrategy<KemIdentityBinding>> = Vec::new();
    match expected_scope {
        IdentityScope::Asset => {
            arms.push(
                (
                    arb_deployment_id(),
                    arb_entitlement_id_for_form(EntitlementIdFormDescriptor::EvmUint256),
                )
                    .prop_map(|(deployment_id, entitlement_id)| {
                        KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
                            deployment_id,
                            entitlement_id,
                        })
                    })
                    .boxed(),
            );
        }
        IdentityScope::Entitlement => {
            arms.push(
                arb_deployment_id()
                    .prop_map(|deployment_id| {
                        KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
                            deployment_id,
                        })
                    })
                    .boxed(),
            );
            if !identifier.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq) {
                arms.push(
                    (
                        arb_deployment_id(),
                        arb_entitlement_id_for_form(EntitlementIdFormDescriptor::ProtocolBytes64),
                    )
                        .prop_map(|(deployment_id, entitlement_id)| {
                            KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
                                deployment_id,
                                entitlement_id,
                            })
                        })
                        .boxed(),
                );
            }
        }
    }
    Union::new(arms).boxed()
}

/// Multi-sample `proptest` strategy substituting non-accepted closed `*FormDescriptor` variants, cross-scope [`KemIdentityBinding`] arms, and `ProtocolBytes64` entitlement tokens on classical `Bb1*` members.
pub fn arb_unaccepted_descriptor_kem_port_input_for_plan(
    identifier: KemIdentifier,
    plan_params: KemStagePlanParams,
) -> BoxedStrategy<KemPortInput> {
    let resolved_form: CredentialForm = identifier
        .resolve_credential_form(plan_params.identity_scope)
        .unwrap_or_else(|_| identifier.admitted_credential_forms()[0]);
    let expected_ps = ParameterSetFormDescriptor::from_credential_form(resolved_form);
    let expected_is = IssuanceSecretFormDescriptor::from_credential_form(resolved_form);
    let expected_cred = CredentialProductFormDescriptor::from_credential_form(resolved_form);
    let expected_cap = CapsuleFormDescriptor::from_credential_form(resolved_form);
    let valid_binding = arb_identity_binding_for_capability_and_scope(
        resolved_form.capability_choice(),
        resolved_form.identity_scope(),
    );

    match plan_params.operation {
        KemOperation::Setup => arb_kem_related_issue_input_for_form(resolved_form)
            .prop_map(KemPortInput::Issue)
            .boxed(),
        KemOperation::Issue => {
            let mut arms: Vec<BoxedStrategy<KemPortInput>> = Vec::new();
            for foreign_ps in ParameterSetFormDescriptor::ALL {
                if foreign_ps != expected_ps {
                    arms.push(
                        (
                            arb_parameter_set_product_for_form(foreign_ps),
                            arb_issuance_secret_product_for_form(expected_is),
                            valid_binding.clone(),
                        )
                            .prop_map(|(parameter_set, issuance_secret, identity_binding)| {
                                KemPortInput::Issue(KemIssueInput {
                                    parameter_set,
                                    issuance_secret,
                                    identity_binding,
                                })
                            })
                            .boxed(),
                    );
                }
            }
            for foreign_is in IssuanceSecretFormDescriptor::ALL {
                if foreign_is != expected_is {
                    arms.push(
                        (
                            arb_parameter_set_product_for_form(expected_ps),
                            arb_issuance_secret_product_for_form(foreign_is),
                            valid_binding.clone(),
                        )
                            .prop_map(|(parameter_set, issuance_secret, identity_binding)| {
                                KemPortInput::Issue(KemIssueInput {
                                    parameter_set,
                                    issuance_secret,
                                    identity_binding,
                                })
                            })
                            .boxed(),
                    );
                }
            }
            arms.push(
                (
                    arb_parameter_set_product_for_form(expected_ps),
                    arb_issuance_secret_product_for_form(expected_is),
                    arb_unaccepted_identity_binding(identifier, resolved_form.identity_scope()),
                )
                    .prop_map(|(parameter_set, issuance_secret, identity_binding)| {
                        KemPortInput::Issue(KemIssueInput {
                            parameter_set,
                            issuance_secret,
                            identity_binding,
                        })
                    })
                    .boxed(),
            );
            Union::new(arms).boxed()
        }
        KemOperation::Reissue => {
            let mut arms: Vec<BoxedStrategy<KemPortInput>> = Vec::new();
            for foreign_ps in ParameterSetFormDescriptor::ALL {
                if foreign_ps != expected_ps {
                    arms.push(
                        (
                            arb_parameter_set_product_for_form(foreign_ps),
                            arb_single_use_credential_product_for_form(expected_cred),
                            valid_binding.clone(),
                        )
                            .prop_map(|(parameter_set, source_credential, identity_binding)| {
                                KemPortInput::Reissue(KemReissueInput {
                                    parameter_set,
                                    source_credential,
                                    identity_binding,
                                })
                            })
                            .boxed(),
                    );
                }
            }
            for foreign_cred in CredentialProductFormDescriptor::ALL {
                if foreign_cred != expected_cred {
                    arms.push(
                        (
                            arb_parameter_set_product_for_form(expected_ps),
                            arb_single_use_credential_product_for_form(foreign_cred),
                            valid_binding.clone(),
                        )
                            .prop_map(|(parameter_set, source_credential, identity_binding)| {
                                KemPortInput::Reissue(KemReissueInput {
                                    parameter_set,
                                    source_credential,
                                    identity_binding,
                                })
                            })
                            .boxed(),
                    );
                }
            }
            arms.push(
                (
                    arb_parameter_set_product_for_form(expected_ps),
                    arb_single_use_credential_product_for_form(expected_cred),
                    arb_unaccepted_identity_binding(identifier, resolved_form.identity_scope()),
                )
                    .prop_map(|(parameter_set, source_credential, identity_binding)| {
                        KemPortInput::Reissue(KemReissueInput {
                            parameter_set,
                            source_credential,
                            identity_binding,
                        })
                    })
                    .boxed(),
            );
            Union::new(arms).boxed()
        }
        KemOperation::Encapsulate => {
            let mut arms: Vec<BoxedStrategy<KemPortInput>> = Vec::new();
            for foreign_ps in ParameterSetFormDescriptor::ALL {
                if foreign_ps != expected_ps {
                    arms.push(
                        (
                            arb_parameter_set_product_for_form(foreign_ps),
                            arb_deployment_id(),
                        )
                            .prop_map(|(parameter_set, deployment_id)| {
                                KemPortInput::Encapsulate(KemEncapsulateInput {
                                    parameter_set,
                                    deployment_id,
                                    coin_source: KemEncapsulateCoinSource::FreshEntropy,
                                })
                            })
                            .boxed(),
                    );
                }
            }
            Union::new(arms).boxed()
        }
        KemOperation::Decapsulate => {
            let mut arms: Vec<BoxedStrategy<KemPortInput>> = Vec::new();
            for foreign_ps in ParameterSetFormDescriptor::ALL {
                if foreign_ps != expected_ps {
                    arms.push(
                        (
                            arb_parameter_set_product_for_form(foreign_ps),
                            arb_credential_product_for_form(expected_cred),
                            arb_capsule_product_for_form(expected_cap),
                            valid_binding.clone(),
                        )
                            .prop_map(|(parameter_set, credential, capsule, identity_binding)| {
                                KemPortInput::Decapsulate(KemDecapsulateInput {
                                    parameter_set,
                                    credential,
                                    capsule,
                                    identity_binding,
                                })
                            })
                            .boxed(),
                    );
                }
            }
            for foreign_cred in CredentialProductFormDescriptor::ALL {
                if foreign_cred != expected_cred {
                    arms.push(
                        (
                            arb_parameter_set_product_for_form(expected_ps),
                            arb_credential_product_for_form(foreign_cred),
                            arb_capsule_product_for_form(expected_cap),
                            valid_binding.clone(),
                        )
                            .prop_map(|(parameter_set, credential, capsule, identity_binding)| {
                                KemPortInput::Decapsulate(KemDecapsulateInput {
                                    parameter_set,
                                    credential,
                                    capsule,
                                    identity_binding,
                                })
                            })
                            .boxed(),
                    );
                }
            }
            for foreign_cap in CapsuleFormDescriptor::ALL {
                if foreign_cap != expected_cap {
                    arms.push(
                        (
                            arb_parameter_set_product_for_form(expected_ps),
                            arb_credential_product_for_form(expected_cred),
                            arb_capsule_product_for_form(foreign_cap),
                            valid_binding.clone(),
                        )
                            .prop_map(|(parameter_set, credential, capsule, identity_binding)| {
                                KemPortInput::Decapsulate(KemDecapsulateInput {
                                    parameter_set,
                                    credential,
                                    capsule,
                                    identity_binding,
                                })
                            })
                            .boxed(),
                    );
                }
            }
            arms.push(
                (
                    arb_parameter_set_product_for_form(expected_ps),
                    arb_credential_product_for_form(expected_cred),
                    arb_capsule_product_for_form(expected_cap),
                    arb_unaccepted_identity_binding(identifier, resolved_form.identity_scope()),
                )
                    .prop_map(|(parameter_set, credential, capsule, identity_binding)| {
                        KemPortInput::Decapsulate(KemDecapsulateInput {
                            parameter_set,
                            credential,
                            capsule,
                            identity_binding,
                        })
                    })
                    .boxed(),
            );
            Union::new(arms).boxed()
        }
    }
}
