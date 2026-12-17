//! Per-case consumer contract check executors and byte-bound extreme builders for [`super::mock_consumer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::credential_forms::{
    AlternativeDCredentialMaterialView, AlternativeDIssuanceSecretMaterialView,
    BLS12_381_CREDENTIAL_ENCODED_BYTES, BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
    BN254_CREDENTIAL_ENCODED_BYTES, BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
    C12MpCredentialMaterialView, C12MpIssuanceSecretMaterialView, CredentialForm,
    CredentialProductFormDescriptor, CredentialView, EIP2537_FP_WORD_BYTES,
    EIP2537_FP_ZERO_PAD_BYTES, IdentityScope, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParams, IssuanceSecretView,
    MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES, MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES,
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MAX_C12_MP_CREDENTIAL_ENCODED_BYTES,
    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES, MAX_C12_MP_TRAPDOOR_T0_BYTES, PAIRING_SCALAR_BYTES,
    ParameterSetFormDescriptor, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParams, arb_malformed_issuance_secret_product,
    arb_malformed_single_use_credential_product,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::ParameterSetDigest;

use crate::acceptance::{
    KemAcceptanceDeps, KemAcceptanceParams, KemAcceptancePayload, KemCompositionRefusal,
    accept_kem_forms,
};
use crate::declaration::{
    KemInputSlotForms, KemMemberDeclaration, KemOperation, KemStagePlanParams,
};
use crate::error::{KemDisposition, KemUnconsumedInput};
use crate::port::{
    KemDecapsulateParams, KemDecapsulatePayload, KemEncapsulateParams, KemEncapsulatePayload,
    KemIssueInput, KemIssueParams, KemIssuePayload, KemPortInput, KemPublisherSetupSeed,
    KemReissueInput, KemReissueParams, KemReissuePayload, KemSetupInput, KemSetupParams,
    KemSetupPayload, KemSetupSeedSource,
};

use super::interface::{
    ConsumerCaseReturn, ConsumerShrinkFailure, ConsumerStepOutcomeReturn, DirectMemberInvokeReturn,
    KemConsumerContractCheck, KemConsumerContractError, KemContractRegressionCase, KemPortMember,
};
use super::mock_generators::arb_kem_identity_binding_for_member_scope;
use super::mock_malformed_generators::{sample_pair_at_step, sample_strategy_at_step};
use super::mock_member::{
    make_digest_from_tag, make_issuance_secret_for_form, make_parameter_set_for_form,
    make_single_use_credential_for_form,
};

pub(super) async fn invoke_member_direct(
    member: &KemPortMember,
    plan_params: KemStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    input: KemPortInput,
) -> DirectMemberInvokeReturn {
    let outcome = match input {
        KemPortInput::Setup(setup_input) => member
            .setup(
                KemSetupParams { plan_params },
                KemSetupPayload {
                    idempotency_key,
                    input: setup_input,
                },
            )
            .await
            .map(|_| ()),
        KemPortInput::Issue(issue_input) => member
            .issue(
                KemIssueParams { plan_params },
                KemIssuePayload {
                    idempotency_key,
                    input: issue_input,
                },
            )
            .await
            .map(|_| ()),
        KemPortInput::Reissue(reissue_input) => member
            .reissue(
                KemReissueParams { plan_params },
                KemReissuePayload {
                    idempotency_key,
                    input: reissue_input,
                },
            )
            .await
            .map(|_| ()),
        KemPortInput::Encapsulate(encap_input) => member
            .encapsulate(
                KemEncapsulateParams { plan_params },
                KemEncapsulatePayload {
                    idempotency_key,
                    input: encap_input,
                },
            )
            .await
            .map(|_| ()),
        KemPortInput::Decapsulate(decap_input) => member
            .decapsulate(
                KemDecapsulateParams { plan_params },
                KemDecapsulatePayload {
                    idempotency_key,
                    input: decap_input,
                },
            )
            .await
            .map(|_| ()),
    };
    outcome.map_err(Box::new)
}

pub(super) fn extract_expected_unconsumed(input: KemPortInput) -> Option<KemUnconsumedInput> {
    match input {
        KemPortInput::Issue(i) => Some(KemUnconsumedInput::IssuanceSecret(i.issuance_secret)),
        KemPortInput::Reissue(i) => Some(KemUnconsumedInput::Credential(i.source_credential)),
        KemPortInput::Setup(_) | KemPortInput::Encapsulate(_) | KemPortInput::Decapsulate(_) => {
            None
        }
    }
}

pub(super) fn assert_refused_with_recovery(
    check: KemConsumerContractCheck,
    executed_operation: KemOperation,
    regression: &KemContractRegressionCase,
    outcome: DirectMemberInvokeReturn,
    expected_unconsumed: Option<KemUnconsumedInput>,
    admitted_err: KemConsumerContractError,
) -> ConsumerCaseReturn {
    match outcome {
        Ok(()) => Err(admitted_err),
        Err(boxed_err) => {
            let err = *boxed_err;
            let actual = err.disposition();
            if actual != KemDisposition::ValueRefusal {
                return Err(KemConsumerContractError::UnexpectedFailureDisposition {
                    check,
                    expected: KemDisposition::ValueRefusal,
                    actual,
                    minimized_regression: Box::new(regression.clone()),
                });
            }
            let recovered = err.into_unconsumed_single_use();
            if expected_unconsumed.is_some() && recovered != expected_unconsumed {
                return Err(
                    KemConsumerContractError::SingleUseInputNotRecoveredOnRefusal {
                        check,
                        operation: executed_operation,
                        minimized_regression: Box::new(regression.clone()),
                    },
                );
            }
            Ok(())
        }
    }
}

const fn max_issuance_encoded_bytes(form: CredentialForm) -> usize {
    match form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
        CredentialForm::AlternativeDDualEntitlement => {
            MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES
        }
    }
}

const fn max_credential_encoded_bytes(form: CredentialForm) -> usize {
    match form {
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            MAX_C12_MP_CREDENTIAL_ENCODED_BYTES
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement => BLS12_381_CREDENTIAL_ENCODED_BYTES,
        CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
            BN254_CREDENTIAL_ENCODED_BYTES
        }
        CredentialForm::AlternativeDDualEntitlement => MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES,
    }
}

fn build_extreme_issuance_secret(
    form: CredentialForm,
    digest: ParameterSetDigest,
    use_max_bound: bool,
) -> IssuanceSecretProduct {
    if !use_max_bound {
        return make_issuance_secret_for_form(form, digest, 0x6B);
    }
    let make_max_trapdoor = || {
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: MAX_C12_MP_TRAPDOOR_T0_BYTES,
            },
            secret_bytes: vec![0x6B_u8; MAX_C12_MP_TRAPDOOR_T0_BYTES],
        })
        .expect("max-bound trapdoor SecretWrapper constructs validly")
    };
    let view = match form {
        CredentialForm::C12MpCat5Asset => {
            IssuanceSecretView::C12MpCat5Asset(C12MpIssuanceSecretMaterialView {
                parameter_set_digest: digest,
                trapdoor_t0: make_max_trapdoor(),
            })
        }
        CredentialForm::C12MpCat3Asset => {
            IssuanceSecretView::C12MpCat3Asset(C12MpIssuanceSecretMaterialView {
                parameter_set_digest: digest,
                trapdoor_t0: make_max_trapdoor(),
            })
        }
        CredentialForm::AlternativeDDualEntitlement => {
            let master_scalar_alpha = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: PAIRING_SCALAR_BYTES,
                },
                secret_bytes: vec![0x7C_u8; PAIRING_SCALAR_BYTES],
            })
            .expect("32-byte scalar SecretWrapper constructs validly");
            IssuanceSecretView::AlternativeDDualEntitlement(
                AlternativeDIssuanceSecretMaterialView {
                    parameter_set_digest: digest,
                    trapdoor_t0: make_max_trapdoor(),
                    master_scalar_alpha,
                },
            )
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => {
            return make_issuance_secret_for_form(form, digest, 0x7C);
        }
    };
    IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
        form_descriptor: IssuanceSecretFormDescriptor::from_credential_form(form),
        view,
    })
    .expect("extreme-bound IssuanceSecretProduct encodes validly")
}

fn build_extreme_single_use_credential(
    form: CredentialForm,
    digest: ParameterSetDigest,
    use_max_bound: bool,
) -> SingleUseCredentialProduct {
    if !use_max_bound {
        return make_single_use_credential_for_form(form, digest, 0x8D);
    }
    let make_max_e_rest = || {
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            },
            secret_bytes: vec![0x8D_u8; MAX_C12_MP_CREDENTIAL_E_REST_BYTES],
        })
        .expect("max-bound e_rest SecretWrapper constructs validly")
    };
    let view = match form {
        CredentialForm::C12MpCat5Asset => {
            CredentialView::C12MpCat5Asset(C12MpCredentialMaterialView {
                parameter_set_digest: digest,
                e_rest: make_max_e_rest(),
            })
        }
        CredentialForm::C12MpCat3Asset => {
            CredentialView::C12MpCat3Asset(C12MpCredentialMaterialView {
                parameter_set_digest: digest,
                e_rest: make_max_e_rest(),
            })
        }
        CredentialForm::AlternativeDDualEntitlement => {
            let mut g1 = [0_u8; BLS12_381_EIP2537_G1_BYTES];
            for word in g1.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
                word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x52);
            }
            let mut g2 = [0_u8; BLS12_381_EIP2537_G2_BYTES];
            for word in g2.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
                word[EIP2537_FP_ZERO_PAD_BYTES..].fill(0x63);
            }
            let point_a_g1 = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: BLS12_381_EIP2537_G1_BYTES,
                },
                secret_bytes: g1.to_vec(),
            })
            .expect("canonical EIP-2537 G1 SecretWrapper constructs validly");
            let point_b_g2 = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: BLS12_381_EIP2537_G2_BYTES,
                },
                secret_bytes: g2.to_vec(),
            })
            .expect("canonical EIP-2537 G2 SecretWrapper constructs validly");
            CredentialView::AlternativeDDualEntitlement(AlternativeDCredentialMaterialView {
                parameter_set_digest: digest,
                e_rest: make_max_e_rest(),
                point_a_g1,
                point_b_g2,
            })
        }
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => {
            return make_single_use_credential_for_form(form, digest, 0x8E);
        }
    };
    SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
        form_descriptor: CredentialProductFormDescriptor::from_credential_form(form),
        view,
    })
    .expect("extreme-bound SingleUseCredentialProduct encodes validly")
}

fn verify_single_use_acceptance_bounds(
    declaration: &KemMemberDeclaration,
    plan_params: KemStagePlanParams,
    input_forms: KemInputSlotForms,
    scope: IdentityScope,
    max_bytes: usize,
    make_secret_form: fn(usize) -> SecretFormDescriptor,
) -> bool {
    for admitted_len in [MIN_SECRET_BYTE_LENGTH, max_bytes] {
        let su_form = scope.to_single_use_form_descriptor(make_secret_form(admitted_len));
        if accept_kem_forms(
            &KemAcceptanceDeps {},
            KemAcceptanceParams {
                declaration: declaration.clone(),
                plan_params,
                suite_expectations: None,
            },
            KemAcceptancePayload {
                input_forms,
                single_use_input_form: Some(su_form),
            },
        )
        .is_err()
        {
            return false;
        }
    }
    for out_of_bounds_len in [0_usize, max_bytes.saturating_add(1)] {
        let su_form = scope.to_single_use_form_descriptor(make_secret_form(out_of_bounds_len));
        if !matches!(
            accept_kem_forms(
                &KemAcceptanceDeps {},
                KemAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params,
                    suite_expectations: None,
                },
                KemAcceptancePayload {
                    input_forms,
                    single_use_input_form: Some(su_form),
                },
            ),
            Err(KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds { .. })
        ) {
            return false;
        }
    }
    true
}

pub(super) async fn check_byte_bound_extremes(
    member: &KemPortMember,
    declaration: &KemMemberDeclaration,
    regression: &KemContractRegressionCase,
) -> ConsumerStepOutcomeReturn {
    let check = KemConsumerContractCheck::DeclaredByteBoundsEnforcedAtAndOutsideExtremes;
    let identifier = declaration.identifier();
    let scope = if declaration.admits_identity_scope(regression.identity_scope) {
        regression.identity_scope
    } else {
        declaration.supported_scopes().as_slice()[0]
    };
    let form = identifier
        .resolve_credential_form(scope)
        .expect("supported scope resolves credential form");
    let sampled_binding = sample_strategy_at_step(
        arb_kem_identity_binding_for_member_scope(identifier, scope),
        regression.sample_seed,
        regression.shrink_step,
    );
    let advanced_all = sampled_binding.advanced_all;
    let binding = sampled_binding.value;
    let binding_form = super::mock_member_port::project_binding_form(&binding);
    let fail_bound = || ConsumerShrinkFailure {
        error: KemConsumerContractError::BoundExtremeViolation {
            check,
            minimized_regression: Box::new(regression.clone()),
        },
        advanced_all,
    };

    let issue_plan = KemStagePlanParams {
        operation: KemOperation::Issue,
        identity_scope: scope,
        delivery_purpose: Some(DeliveryPurpose::Mint),
    };
    let issue_forms = KemInputSlotForms::Issue {
        parameter_set_form: ParameterSetFormDescriptor::from_credential_form(form),
        issuance_secret_form: IssuanceSecretFormDescriptor::from_credential_form(form),
        identity_binding: binding_form,
    };
    if !verify_single_use_acceptance_bounds(
        declaration,
        issue_plan,
        issue_forms,
        scope,
        max_issuance_encoded_bytes(form),
        |declared_byte_length| SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
    ) {
        return Err(fail_bound());
    }

    let reissue_plan = KemStagePlanParams {
        operation: KemOperation::Reissue,
        identity_scope: scope,
        delivery_purpose: Some(DeliveryPurpose::Resale),
    };
    let reissue_forms = KemInputSlotForms::Reissue {
        parameter_set_form: ParameterSetFormDescriptor::from_credential_form(form),
        source_credential_form: CredentialProductFormDescriptor::from_credential_form(form),
        source_single_use_scope: scope.to_single_use_scope(),
        identity_binding: binding_form,
    };
    if !verify_single_use_acceptance_bounds(
        declaration,
        reissue_plan,
        reissue_forms,
        scope,
        max_credential_encoded_bytes(form),
        |declared_byte_length| SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
    ) {
        return Err(fail_bound());
    }

    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let digest = make_digest_from_tag(
        identifier.wire_code(),
        &regression.sample_seed.to_le_bytes(),
    );
    let parameter_set = make_parameter_set_for_form(form, digest.clone(), 0x4E);

    let min_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: MIN_SECRET_BYTE_LENGTH,
        },
        secret_bytes: vec![0x77_u8; MIN_SECRET_BYTE_LENGTH],
    })
    .expect("1-byte PublisherDerivationSeed constructs validly");
    let setup_plan = KemStagePlanParams {
        operation: KemOperation::Setup,
        identity_scope: scope,
        delivery_purpose: None,
    };
    if invoke_member_direct(
        member,
        setup_plan,
        idempotency_key,
        KemPortInput::Setup(KemSetupInput {
            seed_source: KemSetupSeedSource::PublisherDerived(KemPublisherSetupSeed {
                asset_derivation_seed: min_seed,
            }),
        }),
    )
    .await
    .is_err()
    {
        return Err(fail_bound());
    }

    let use_max = regression.sample_seed.checked_rem(2) == Some(1);
    let extreme_secret = build_extreme_issuance_secret(form, digest.clone(), use_max);
    if invoke_member_direct(
        member,
        issue_plan,
        idempotency_key,
        KemPortInput::Issue(KemIssueInput {
            parameter_set: parameter_set.clone(),
            issuance_secret: extreme_secret,
            identity_binding: binding.clone(),
        }),
    )
    .await
    .is_err()
    {
        return Err(fail_bound());
    }

    let extreme_cred = build_extreme_single_use_credential(form, digest, use_max);
    if invoke_member_direct(
        member,
        reissue_plan,
        idempotency_key,
        KemPortInput::Reissue(KemReissueInput {
            parameter_set: parameter_set.clone(),
            source_credential: extreme_cred,
            identity_binding: binding.clone(),
        }),
    )
    .await
    .is_err()
    {
        return Err(fail_bound());
    }

    if regression.operation == KemOperation::Reissue {
        let sampled_cred = sample_pair_at_step(
            arb_malformed_single_use_credential_product(
                CredentialProductFormDescriptor::from_credential_form(form),
            ),
            regression.sample_seed,
            regression.shrink_step,
        );
        let outcome = invoke_member_direct(
            member,
            reissue_plan,
            idempotency_key,
            KemPortInput::Reissue(KemReissueInput {
                parameter_set,
                source_credential: sampled_cred.first,
                identity_binding: binding,
            }),
        )
        .await;
        assert_refused_with_recovery(
            check,
            KemOperation::Reissue,
            regression,
            outcome,
            Some(KemUnconsumedInput::Credential(sampled_cred.second)),
            KemConsumerContractError::BoundExtremeViolation {
                check,
                minimized_regression: Box::new(regression.clone()),
            },
        )
        .map_err(|error| ConsumerShrinkFailure {
            error,
            advanced_all,
        })?;
    } else {
        let sampled_sec = sample_pair_at_step(
            arb_malformed_issuance_secret_product(
                IssuanceSecretFormDescriptor::from_credential_form(form),
            ),
            regression.sample_seed,
            regression.shrink_step,
        );
        let outcome = invoke_member_direct(
            member,
            issue_plan,
            idempotency_key,
            KemPortInput::Issue(KemIssueInput {
                parameter_set,
                issuance_secret: sampled_sec.first,
                identity_binding: binding,
            }),
        )
        .await;
        assert_refused_with_recovery(
            check,
            KemOperation::Issue,
            regression,
            outcome,
            Some(KemUnconsumedInput::IssuanceSecret(sampled_sec.second)),
            KemConsumerContractError::BoundExtremeViolation {
                check,
                minimized_regression: Box::new(regression.clone()),
            },
        )
        .map_err(|error| ConsumerShrinkFailure {
            error,
            advanced_all,
        })?;
    }
    Ok(advanced_all)
}
