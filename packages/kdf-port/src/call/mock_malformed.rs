//! Deterministic unaccepted-variant and exact/outside-boundary `KdfContractInvocationSample` fixture suites for [`super`].

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    build_deployment_id, build_parameter_set_digest,
};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexProductOverrides, build_group_index_product,
};

use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfContextKind, KdfCustomizationPolicy,
    KdfDomainProfile, KdfKeyInputFormDescriptor, KdfMemberDeclaration, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParams, KdfPlanParamsConstructorParamsOverrides, MAX_KDF_CONTEXT_BYTES,
    MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_OUTPUT_BYTES, MIN_KDF_CUSTOMIZATION_BYTES,
    MIN_KDF_OUTPUT_BYTES, build_kdf_plan_params,
};
use crate::port::{
    BoundedPublicTranscriptContext, DeploymentPieceGroupContext, KdfContextInput,
    PairwiseSessionTranscriptContext, SidecarParameterSetGroupContext,
};

use super::interface::{
    InternalBoundarySampleSuite, KdfContractEnvelopeSample, KdfContractFreshSample,
    KdfContractInvocationSample, KdfContractKeySample, KdfPublicSingleUseKeySample,
    KdfSecretKeySample,
};
use super::mock_proptest_profiles::{make_custom_label_of_length, width_descriptor_for_bytes};

pub(super) fn base_single_key_plan(declaration: &KdfMemberDeclaration) -> KdfPlanParams {
    let min_out = declaration.min_output_bytes();
    let max_out = declaration.max_output_bytes();
    for &profile in declaration.accepted_domain_profiles() {
        if profile.operation_mode() != KdfOperationMode::DomainSeparatedDerivation {
            continue;
        }
        let target_bytes = profile
            .required_fixed_output_bytes()
            .unwrap_or(min_out)
            .clamp(min_out, max_out);
        let Some(output_width) = width_descriptor_for_bytes(target_bytes) else {
            continue;
        };
        let policy = if profile.fixed_customization_label().is_some() {
            KdfCustomizationPolicy::ProtocolDefault
        } else if let Some(label) =
            make_custom_label_of_length(declaration.min_customization_bytes(), 'c')
        {
            KdfCustomizationPolicy::Custom(label)
        } else {
            continue;
        };
        let target_output_form = if profile == KdfDomainProfile::PublisherPieceGroupKey {
            KdfOutputFormDescriptor::MultiUsePieceGroupKey {
                piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            }
        } else {
            KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: target_bytes,
                },
            }
        };
        if let Ok(plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
            operation_mode: KdfOperationMode::DomainSeparatedDerivation,
            domain_profile: profile,
            customization_policy: policy,
            output_width,
            target_output_form,
        }) {
            return plan;
        }
    }
    build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default())
}

pub(super) fn make_secret_key_sample(
    secret_form: SecretFormDescriptor,
    single_use: bool,
) -> KdfContractKeySample {
    let key_material = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: None,
    });
    let form_descriptor = if single_use {
        KdfKeyInputFormDescriptor::SingleUseSecret {
            single_use_form: SingleUseFormDescriptor::AssetScoped { secret_form },
        }
    } else {
        KdfKeyInputFormDescriptor::MultiUseSecret { secret_form }
    };
    KdfContractKeySample::SecretMaterial(KdfSecretKeySample {
        form_descriptor,
        parameter_set_digest: None,
        key_material,
    })
}

fn default_context_for_profile(profile: KdfDomainProfile) -> KdfContextInput {
    match profile.required_context_kind() {
        Some(KdfContextKind::DeploymentPieceGroup) => {
            KdfContextInput::DeploymentPieceGroup(DeploymentPieceGroupContext {
                deployment_id: build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                ),
                group_index: build_group_index_product(GroupIndexProductOverrides::default()),
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            })
        }
        Some(KdfContextKind::SidecarParameterSetGroup) => {
            KdfContextInput::SidecarParameterSetGroup(SidecarParameterSetGroupContext {
                deployment_id: build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                ),
                parameter_set_digest: build_parameter_set_digest(
                    ParameterSetDigestConstructorParamsOverrides::default(),
                ),
                group_index: build_group_index_product(GroupIndexProductOverrides::default()),
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            })
        }
        Some(KdfContextKind::PairwiseSessionTranscript) => {
            KdfContextInput::PairwiseSessionTranscript(PairwiseSessionTranscriptContext {
                transcript_bytes: b"pairwise-session".to_vec(),
            })
        }
        Some(
            KdfContextKind::BoundedPublicTranscript | KdfContextKind::DualKemCapsuleTranscript,
        )
        | None => KdfContextInput::BoundedPublicTranscript(BoundedPublicTranscriptContext {
            transcript_bytes: b"public-transcript".to_vec(),
        }),
    }
}

pub(super) fn wrap_fresh_invocation(
    plan_params: KdfPlanParams,
    stage_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    primary_key: KdfContractKeySample,
    secondary_key: Option<KdfContractKeySample>,
    derivation_context: KdfContextInput,
) -> KdfContractInvocationSample {
    KdfContractInvocationSample {
        plan_params,
        stage_key,
        envelope: KdfContractEnvelopeSample::Fresh(Box::new(KdfContractFreshSample {
            primary_key,
            secondary_key,
            derivation_context,
        })),
    }
}

pub(super) fn unaccepted_variant_samples_for_declaration(
    declaration: &KdfMemberDeclaration,
) -> Vec<KdfContractInvocationSample> {
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let base_plan = base_single_key_plan(declaration);
    let base_ctx = default_context_for_profile(base_plan.domain_profile());
    let valid_key_len = declaration
        .min_key_bytes()
        .max(KDF_OUTPUT_256_BYTES)
        .min(declaration.max_key_bytes());
    let valid_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: valid_key_len,
    };
    let single_use_primary = make_secret_key_sample(valid_secret_form, true);
    let single_use_secondary = make_secret_key_sample(valid_secret_form, true);

    let mut samples = vec![
        KdfContractInvocationSample {
            plan_params: base_plan.clone(),
            stage_key,
            envelope: KdfContractEnvelopeSample::ResumeByKey,
        },
        wrap_fresh_invocation(
            base_plan.clone(),
            stage_key,
            single_use_primary.clone(),
            Some(single_use_secondary),
            base_ctx.clone(),
        ),
        wrap_fresh_invocation(
            base_plan.clone(),
            stage_key,
            KdfContractKeySample::PublicSingleUse(KdfPublicSingleUseKeySample {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                public_bytes: vec![0x5A_u8; valid_key_len],
            }),
            None,
            base_ctx.clone(),
        ),
        wrap_fresh_invocation(
            base_plan.clone(),
            stage_key,
            make_secret_key_sample(
                SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: valid_key_len,
                },
                true,
            ),
            None,
            base_ctx.clone(),
        ),
    ];

    if let Ok(dual_plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DualPrfCombine,
        domain_profile: KdfDomainProfile::Q17gHybridKem,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits256,
        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        },
    }) {
        samples.push(wrap_fresh_invocation(
            dual_plan,
            stage_key,
            single_use_primary.clone(),
            None,
            KdfContextInput::PairwiseSessionTranscript(PairwiseSessionTranscriptContext {
                transcript_bytes: b"q17g-missing-secondary".to_vec(),
            }),
        ));
    }

    if !declaration.member().is_post_quantum_capable()
        && let Ok(pq_plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
            operation_mode: KdfOperationMode::DomainSeparatedDerivation,
            domain_profile: KdfDomainProfile::HolderCustodySubkey,
            customization_policy: KdfCustomizationPolicy::ProtocolDefault,
            output_width: KdfOutputWidthDescriptor::Bits256,
            target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                },
            },
        })
    {
        samples.push(wrap_fresh_invocation(
            pq_plan,
            stage_key,
            single_use_primary.clone(),
            None,
            base_ctx,
        ));
    }

    let wrong_wrap_suite = match declaration.member().to_sidecar_wrap_suite() {
        SidecarWrapSuiteIdentifier::Kmac256OptionH1 => {
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical
        }
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical => {
            SidecarWrapSuiteIdentifier::Kmac256OptionH1
        }
    };
    samples.push(wrap_fresh_invocation(
        base_plan,
        stage_key,
        single_use_primary,
        None,
        KdfContextInput::SidecarParameterSetGroup(SidecarParameterSetGroupContext {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            parameter_set_digest: build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ),
            group_index: build_group_index_product(GroupIndexProductOverrides::default()),
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            wrap_suite: wrong_wrap_suite,
        }),
    ));

    samples
}

pub(super) fn boundary_samples_for_declaration(
    declaration: &KdfMemberDeclaration,
) -> InternalBoundarySampleSuite {
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let base_plan = base_single_key_plan(declaration);
    let base_ctx = default_context_for_profile(base_plan.domain_profile());
    let min_k = declaration.min_key_bytes();
    let max_k = declaration.max_key_bytes();
    let min_c = declaration.min_customization_bytes();
    let max_c = declaration.max_customization_bytes();
    let max_ctx = declaration.max_context_bytes();
    let min_out = declaration.min_output_bytes();
    let max_out = declaration.max_output_bytes();

    let mut exact_bound_accepted = Vec::new();
    let mut outside_bound_refused = Vec::new();

    if base_plan.domain_profile() != KdfDomainProfile::KemEncapsulatedKey
        && base_plan.domain_profile() != KdfDomainProfile::SidecarWrappingMask
    {
        for bound_key_len in [min_k, max_k] {
            exact_bound_accepted.push(wrap_fresh_invocation(
                base_plan.clone(),
                stage_key,
                make_secret_key_sample(
                    SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: bound_key_len,
                    },
                    false,
                ),
                None,
                base_ctx.clone(),
            ));
        }
    }

    if let Some(below_min_k) = min_k.checked_sub(1_usize)
        && below_min_k >= MIN_SECRET_BYTE_LENGTH
    {
        outside_bound_refused.push(wrap_fresh_invocation(
            base_plan.clone(),
            stage_key,
            make_secret_key_sample(
                SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: below_min_k,
                },
                true,
            ),
            None,
            base_ctx.clone(),
        ));
    }
    if let Some(above_max_k) = max_k.checked_add(1_usize)
        && above_max_k <= MAX_SECRET_BYTE_LENGTH
    {
        outside_bound_refused.push(wrap_fresh_invocation(
            base_plan.clone(),
            stage_key,
            make_secret_key_sample(
                SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: above_max_k,
                },
                true,
            ),
            None,
            base_ctx.clone(),
        ));
    }

    let valid_key_sample = make_secret_key_sample(
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: min_k.max(KDF_OUTPUT_256_BYTES).min(max_k),
        },
        true,
    );

    if declaration
        .accepted_context_kinds()
        .contains(&KdfContextKind::BoundedPublicTranscript)
        && base_plan.domain_profile().required_context_kind().is_none()
    {
        for ctx_len in [0_usize, max_ctx] {
            exact_bound_accepted.push(wrap_fresh_invocation(
                base_plan.clone(),
                stage_key,
                valid_key_sample.clone(),
                None,
                KdfContextInput::BoundedPublicTranscript(BoundedPublicTranscriptContext {
                    transcript_bytes: vec![0x42_u8; ctx_len],
                }),
            ));
        }
        if let Some(above_max_ctx) = max_ctx.checked_add(1_usize) {
            outside_bound_refused.push(wrap_fresh_invocation(
                base_plan.clone(),
                stage_key,
                valid_key_sample.clone(),
                None,
                KdfContextInput::BoundedPublicTranscript(BoundedPublicTranscriptContext {
                    transcript_bytes: vec![0x42_u8; above_max_ctx],
                }),
            ));
        }
    }

    if declaration
        .accepted_context_kinds()
        .contains(&KdfContextKind::PairwiseSessionTranscript)
        && base_plan.domain_profile().required_context_kind().is_none()
    {
        outside_bound_refused.push(wrap_fresh_invocation(
            base_plan.clone(),
            stage_key,
            valid_key_sample.clone(),
            None,
            KdfContextInput::PairwiseSessionTranscript(PairwiseSessionTranscriptContext {
                transcript_bytes: Vec::new(),
            }),
        ));
    }

    if declaration
        .accepted_domain_profiles()
        .contains(&KdfDomainProfile::CustomDerivationLabel)
    {
        for cust_len in [min_c, max_c] {
            if let Some(label) = make_custom_label_of_length(cust_len, 'b')
                && let Some(width_desc) = width_descriptor_for_bytes(min_out)
                && let Ok(plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
                    operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                    domain_profile: KdfDomainProfile::CustomDerivationLabel,
                    customization_policy: KdfCustomizationPolicy::Custom(label),
                    output_width: width_desc,
                    target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: min_out,
                        },
                    },
                })
            {
                exact_bound_accepted.push(wrap_fresh_invocation(
                    plan,
                    stage_key,
                    valid_key_sample.clone(),
                    None,
                    base_ctx.clone(),
                ));
            }
        }
        for bad_cust_len in [min_c.checked_sub(1_usize), max_c.checked_add(1_usize)]
            .into_iter()
            .flatten()
        {
            if (MIN_KDF_CUSTOMIZATION_BYTES..=MAX_KDF_CUSTOMIZATION_BYTES).contains(&bad_cust_len)
                && let Some(label) = make_custom_label_of_length(bad_cust_len, 'x')
                && let Some(width_desc) = width_descriptor_for_bytes(min_out)
                && let Ok(plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
                    operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                    domain_profile: KdfDomainProfile::CustomDerivationLabel,
                    customization_policy: KdfCustomizationPolicy::Custom(label),
                    output_width: width_desc,
                    target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: min_out,
                        },
                    },
                })
            {
                outside_bound_refused.push(wrap_fresh_invocation(
                    plan,
                    stage_key,
                    valid_key_sample.clone(),
                    None,
                    base_ctx.clone(),
                ));
            }
        }

        if let Some(label) = make_custom_label_of_length(min_c, 'w') {
            for out_len in [min_out, max_out] {
                if let Some(width_desc) = width_descriptor_for_bytes(out_len)
                    && let Ok(plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
                        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                        domain_profile: KdfDomainProfile::CustomDerivationLabel,
                        customization_policy: KdfCustomizationPolicy::Custom(label.clone()),
                        output_width: width_desc,
                        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: out_len,
                            },
                        },
                    })
                {
                    exact_bound_accepted.push(wrap_fresh_invocation(
                        plan,
                        stage_key,
                        valid_key_sample.clone(),
                        None,
                        base_ctx.clone(),
                    ));
                }
            }
            for bad_out_len in [min_out.checked_sub(1_usize), max_out.checked_add(1_usize)]
                .into_iter()
                .flatten()
            {
                if (MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES).contains(&bad_out_len)
                    && let Some(width_desc) = width_descriptor_for_bytes(bad_out_len)
                    && let Ok(plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
                        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                        domain_profile: KdfDomainProfile::CustomDerivationLabel,
                        customization_policy: KdfCustomizationPolicy::Custom(label.clone()),
                        output_width: width_desc,
                        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
                            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: bad_out_len,
                            },
                        },
                    })
                {
                    outside_bound_refused.push(wrap_fresh_invocation(
                        plan,
                        stage_key,
                        valid_key_sample.clone(),
                        None,
                        base_ctx.clone(),
                    ));
                }
            }
        }
    }

    let _ = MAX_KDF_CONTEXT_BYTES;
    let _ = KDF_OUTPUT_512_BYTES;
    InternalBoundarySampleSuite {
        exact_bound_accepted,
        outside_bound_refused,
    }
}
