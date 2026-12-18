//! Per-profile accepted `KdfContractInvocationSample` strategy builders verifying every candidate blueprint against `accept_kdf` from [`crate::acceptance`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::strategy::Union;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProductReceiptParams, EncapsulatedKeyFormDescriptor,
    PieceGroupKeyFormDescriptor, arb_capsule_product_for_form,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestFormDescriptor, arb_deployment_id, arb_parameter_set_digest,
    build_parameter_set_digest,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm, arb_group_index_product};

use crate::acceptance::{KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, accept_kdf};
use crate::declaration::{
    BoundedStreamWidth, BoundedStreamWidthConstructorParams, CustomDomainLabel,
    CustomDomainLabelConstructorParams, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES,
    KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor, KdfCustomizationPolicy, KdfDomainProfile,
    KdfKeyInputFormDescriptor, KdfMemberDeclaration, KdfOutputFormDescriptor,
    KdfOutputWidthDescriptor, KdfPlanParams, KdfPlanParamsConstructorParams, KdfSlotForms,
};
use crate::port::{
    BoundedPublicTranscriptContext, DeploymentPieceGroupContext, DualKemCapsuleTranscriptContext,
    KdfContextInput, PairwiseSessionTranscriptContext, SidecarParameterSetGroupContext,
};

use super::interface::{
    InternalContextWithDigest, InternalContextWithDigestStrategy, KdfContractEnvelopeSample,
    KdfContractFreshSample, KdfContractInvocationSample, KdfContractKeySample,
    KdfInvocationSampleStrategy, KdfSecretKeySample,
};
use super::mock::{KdfContractInvocationSampleOverrides, build_kdf_contract_invocation_sample};
use super::mock_proptest::{arb_bounded_transcript_bytes, arb_non_zero_secret_bytes};

#[derive(Clone, Debug)]
struct AcceptedBlueprint {
    plan_params: KdfPlanParams,
    slot_forms: KdfSlotForms,
}

pub(super) fn arb_stage_idempotency_key() -> BoxedStrategy<StageIdempotencyKey> {
    (any::<u8>(), any::<u8>(), 0_usize..2_usize)
        .prop_map(|(corr_seed, stage_seed, scope_idx)| {
            let corr_fill = if corr_seed == 0_u8 {
                0x11_u8
            } else {
                corr_seed
            };
            let stage_fill = if stage_seed == 0_u8 {
                0x22_u8
            } else {
                stage_seed
            };
            let scope_kind = if scope_idx == 0_usize {
                IdempotencyScopeKind::StageExecution
            } else {
                IdempotencyScopeKind::InnerFamilyCall
            };
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(scope_kind),
                correlation_id: Some([corr_fill; 32]),
                stage_identity_digest: Some([stage_fill; 64]),
                issued_at_unix_millis: None,
            })
        })
        .boxed()
}

pub(super) fn make_custom_label_of_length(
    byte_len: usize,
    variant_char: char,
) -> Option<CustomDomainLabel> {
    let mut text = String::with_capacity(byte_len);
    for _ in 0_usize..byte_len {
        text.push(variant_char);
    }
    CustomDomainLabel::try_new(CustomDomainLabelConstructorParams { label: text }).ok()
}

pub(super) fn width_descriptor_for_bytes(byte_len: usize) -> Option<KdfOutputWidthDescriptor> {
    match byte_len {
        KDF_OUTPUT_256_BYTES => Some(KdfOutputWidthDescriptor::Bits256),
        KDF_OUTPUT_384_BYTES => Some(KdfOutputWidthDescriptor::Bits384),
        KDF_OUTPUT_512_BYTES => Some(KdfOutputWidthDescriptor::Bits512),
        other => {
            BoundedStreamWidth::try_new(BoundedStreamWidthConstructorParams { byte_length: other })
                .ok()
                .map(KdfOutputWidthDescriptor::BoundedStream)
        }
    }
}

fn candidate_customization_policies(
    declaration: &KdfMemberDeclaration,
    profile: KdfDomainProfile,
) -> Vec<KdfCustomizationPolicy> {
    if profile.fixed_customization_label().is_some() {
        return vec![KdfCustomizationPolicy::ProtocolDefault];
    }
    let min_len = declaration.min_customization_bytes();
    let max_len = declaration.max_customization_bytes();
    let mid_len = min_len.saturating_add(16_usize).min(max_len);
    let mut policies = Vec::new();
    for (len, ch) in [(min_len, 'a'), (mid_len, 'm'), (max_len, 'z')] {
        if let Some(label) = make_custom_label_of_length(len, ch) {
            let policy = KdfCustomizationPolicy::Custom(label);
            if !policies.contains(&policy) {
                policies.push(policy);
            }
        }
    }
    policies
}

fn candidate_plan_params_for_profile(
    declaration: &KdfMemberDeclaration,
    profile: KdfDomainProfile,
) -> Vec<KdfPlanParams> {
    let mode = profile.operation_mode();
    let policies = candidate_customization_policies(declaration, profile);
    let min_out = declaration.min_output_bytes();
    let max_out = declaration.max_output_bytes();
    let raw_widths = match profile.required_fixed_output_bytes() {
        Some(fixed) => vec![fixed],
        None => vec![
            min_out,
            KDF_OUTPUT_256_BYTES,
            KDF_OUTPUT_384_BYTES,
            KDF_OUTPUT_512_BYTES,
            max_out.min(256_usize).max(min_out),
        ],
    };
    let mut plans = Vec::new();
    for width_bytes in raw_widths {
        if !(min_out..=max_out).contains(&width_bytes) {
            continue;
        }
        let Some(output_width) = width_descriptor_for_bytes(width_bytes) else {
            continue;
        };
        let mut out_forms = vec![
            KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: width_bytes,
                },
            },
            KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: width_bytes,
                },
            },
            KdfOutputFormDescriptor::SingleUseSecret {
                single_use_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: width_bytes,
                    },
                },
            },
            KdfOutputFormDescriptor::SingleUseSecret {
                single_use_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: width_bytes,
                    },
                },
            },
        ];
        if width_bytes == KDF_OUTPUT_256_BYTES {
            out_forms.push(KdfOutputFormDescriptor::MultiUsePieceGroupKey {
                piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            });
            out_forms.push(KdfOutputFormDescriptor::SingleUsePieceGroupKey {
                piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            });
        }
        if width_bytes == KDF_OUTPUT_512_BYTES {
            for ek_form in [
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
                EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
            ] {
                out_forms.push(KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                    encapsulated_key_form: ek_form,
                });
                out_forms.push(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form: ek_form,
                });
            }
        }
        for policy in &policies {
            for target_output_form in &out_forms {
                if let Ok(plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
                    operation_mode: mode,
                    domain_profile: profile,
                    customization_policy: policy.clone(),
                    output_width,
                    target_output_form: *target_output_form,
                }) && !plans.contains(&plan)
                {
                    plans.push(plan);
                }
            }
        }
    }
    plans
}

fn candidate_key_forms(declaration: &KdfMemberDeclaration) -> Vec<KdfKeyInputFormDescriptor> {
    let min_k = declaration.min_key_bytes();
    let max_k = declaration.max_key_bytes();
    let mut forms = Vec::new();
    for len in [
        min_k,
        KDF_OUTPUT_256_BYTES,
        KDF_OUTPUT_384_BYTES,
        KDF_OUTPUT_512_BYTES,
        max_k.min(128_usize).max(min_k),
    ] {
        if !(min_k..=max_k).contains(&len) {
            continue;
        }
        let derived_form = SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: len,
        };
        let seed_form = SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: len,
        };
        for candidate in [
            KdfKeyInputFormDescriptor::MultiUseSecret {
                secret_form: derived_form,
            },
            KdfKeyInputFormDescriptor::MultiUseSecret {
                secret_form: seed_form,
            },
            KdfKeyInputFormDescriptor::SingleUseSecret {
                single_use_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: derived_form,
                },
            },
            KdfKeyInputFormDescriptor::SingleUseSecret {
                single_use_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: derived_form,
                },
            },
        ] {
            if !forms.contains(&candidate) {
                forms.push(candidate);
            }
        }
    }
    for ek_form in [
        EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
    ] {
        if (min_k..=max_k).contains(&ek_form.key_byte_length()) {
            forms.push(KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
                encapsulated_key_form: ek_form,
            });
            forms.push(KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: ek_form,
            });
        }
    }
    forms
}

fn candidate_context_forms(declaration: &KdfMemberDeclaration) -> Vec<KdfContextFormDescriptor> {
    let wrap_suite = declaration.member().to_sidecar_wrap_suite();
    let mut contexts = vec![
        KdfContextFormDescriptor::BoundedPublicTranscript,
        KdfContextFormDescriptor::PairwiseSessionTranscript,
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::FieldFrame,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        },
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::EvmAbi,
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        },
        KdfContextFormDescriptor::DualKemCapsuleTranscript {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::EvmAbi,
            capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
        },
    ];
    for cred_form in [
        CredentialForm::C12MpCat5Asset,
        CredentialForm::BonehBoyenBls12_381Asset,
    ] {
        if wrap_suite.admits_credential_form(cred_form) {
            contexts.push(KdfContextFormDescriptor::SidecarParameterSetGroup {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                group_index_form: GroupIndexForm::EvmAbi,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                credential_form: cred_form,
                wrap_suite,
            });
        }
    }
    contexts
}

fn arb_key_sample_for_form(
    form: KdfKeyInputFormDescriptor,
    shared_digest: Option<ParameterSetDigest>,
) -> BoxedStrategy<KdfContractKeySample> {
    let key_len = form.declared_key_byte_length();
    let secret_form = match form {
        KdfKeyInputFormDescriptor::MultiUseSecret { secret_form } => secret_form,
        KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form } => single_use_form
            .secret_form()
            .unwrap_or(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: key_len,
            }),
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey { .. }
        | KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey { .. } => {
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: key_len,
            }
        }
    };
    let digest_for_key = match form {
        KdfKeyInputFormDescriptor::MultiUseSecret { .. }
        | KdfKeyInputFormDescriptor::SingleUseSecret { .. } => None,
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey { .. }
        | KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey { .. } => {
            Some(shared_digest.unwrap_or_else(|| {
                build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
            }))
        }
    };
    arb_non_zero_secret_bytes(key_len)
        .prop_map(move |bytes| {
            let key_material = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(bytes),
            });
            KdfContractKeySample::SecretMaterial(KdfSecretKeySample {
                form_descriptor: form,
                parameter_set_digest: digest_for_key.clone(),
                key_material,
            })
        })
        .boxed()
}

fn arb_context_with_digest(
    context_form: KdfContextFormDescriptor,
    max_context_bytes: usize,
) -> InternalContextWithDigestStrategy {
    let capped_max = max_context_bytes.min(256_usize);
    match context_form {
        KdfContextFormDescriptor::BoundedPublicTranscript => {
            arb_bounded_transcript_bytes(0_usize, capped_max)
                .prop_map(|transcript_bytes| InternalContextWithDigest {
                    derivation_context: KdfContextInput::BoundedPublicTranscript(
                        BoundedPublicTranscriptContext { transcript_bytes },
                    ),
                    shared_digest: None,
                })
                .boxed()
        }
        KdfContextFormDescriptor::PairwiseSessionTranscript => {
            arb_bounded_transcript_bytes(1_usize, capped_max.max(1_usize))
                .prop_map(|transcript_bytes| InternalContextWithDigest {
                    derivation_context: KdfContextInput::PairwiseSessionTranscript(
                        PairwiseSessionTranscriptContext { transcript_bytes },
                    ),
                    shared_digest: None,
                })
                .boxed()
        }
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form: _,
            group_index_form,
            counter_layout,
        } => (
            arb_deployment_id(),
            arb_group_index_product(group_index_form),
        )
            .prop_map(
                move |(deployment_id, group_index)| InternalContextWithDigest {
                    derivation_context: KdfContextInput::DeploymentPieceGroup(
                        DeploymentPieceGroupContext {
                            deployment_id,
                            group_index,
                            counter_layout,
                        },
                    ),
                    shared_digest: None,
                },
            )
            .boxed(),
        KdfContextFormDescriptor::SidecarParameterSetGroup {
            deployment_id_form: _,
            parameter_set_digest_form: _,
            group_index_form,
            counter_layout,
            credential_form,
            wrap_suite,
        } => (
            arb_deployment_id(),
            arb_parameter_set_digest(),
            arb_group_index_product(group_index_form),
        )
            .prop_map(move |(deployment_id, parameter_set_digest, group_index)| {
                let shared = parameter_set_digest.clone();
                InternalContextWithDigest {
                    derivation_context: KdfContextInput::SidecarParameterSetGroup(
                        SidecarParameterSetGroupContext {
                            deployment_id,
                            parameter_set_digest,
                            group_index,
                            counter_layout,
                            credential_form,
                            wrap_suite,
                        },
                    ),
                    shared_digest: Some(shared),
                }
            })
            .boxed(),
        KdfContextFormDescriptor::DualKemCapsuleTranscript {
            deployment_id_form: _,
            parameter_set_digest_form: _,
            group_index_form,
            capsule_form,
        } => (
            arb_deployment_id(),
            arb_group_index_product(group_index_form),
            arb_capsule_product_for_form(capsule_form),
        )
            .prop_map(move |(deployment_id, group_index, capsule)| {
                let parameter_set_digest = capsule
                    .decode_receipt(CapsuleProductReceiptParams {
                        accepted_form: capsule_form,
                    })
                    .map_or_else(
                        |_| {
                            build_parameter_set_digest(
                                ParameterSetDigestConstructorParamsOverrides::default(),
                            )
                        },
                        |view| view.parameter_set_digest().clone(),
                    );
                let shared = parameter_set_digest.clone();
                InternalContextWithDigest {
                    derivation_context: KdfContextInput::DualKemCapsuleTranscript(
                        DualKemCapsuleTranscriptContext {
                            deployment_id,
                            parameter_set_digest,
                            group_index,
                            capsule,
                        },
                    ),
                    shared_digest: Some(shared),
                }
            })
            .boxed(),
    }
}

fn strategy_for_blueprint(
    blueprint: AcceptedBlueprint,
    max_context_bytes: usize,
) -> KdfInvocationSampleStrategy {
    let plan_params = blueprint.plan_params;
    let primary_form = blueprint.slot_forms.primary_key;
    let secondary_form = blueprint.slot_forms.secondary_key;
    let context_form = blueprint.slot_forms.derivation_context;
    (
        arb_stage_idempotency_key(),
        arb_context_with_digest(context_form, max_context_bytes),
    )
        .prop_flat_map(move |(stage_key, ctx_bundle)| {
            let plan = plan_params.clone();
            let derivation_context = ctx_bundle.derivation_context;
            let shared_digest = ctx_bundle.shared_digest;
            let primary_strat = arb_key_sample_for_form(primary_form, shared_digest.clone());
            let secondary_strat: BoxedStrategy<Option<KdfContractKeySample>> = match secondary_form
            {
                Some(sec_form) => arb_key_sample_for_form(sec_form, shared_digest)
                    .prop_map(Some)
                    .boxed(),
                None => Just(None).boxed(),
            };
            (primary_strat, secondary_strat).prop_map(move |(primary_key, secondary_key)| {
                KdfContractInvocationSample {
                    plan_params: plan.clone(),
                    stage_key,
                    envelope: KdfContractEnvelopeSample::Fresh(Box::new(KdfContractFreshSample {
                        primary_key,
                        secondary_key,
                        derivation_context: derivation_context.clone(),
                    })),
                }
            })
        })
        .boxed()
}

fn is_blueprint_accepted(
    declaration: &KdfMemberDeclaration,
    plan_params: &KdfPlanParams,
    slot_forms: KdfSlotForms,
) -> bool {
    accept_kdf(
        &KdfAcceptanceDeps,
        KdfAcceptanceParams {
            declaration: declaration.clone(),
            plan_params: plan_params.clone(),
            suite_posture: None,
        },
        KdfAcceptancePayload { slot_forms },
    )
    .is_ok()
}

pub(super) fn accepted_strategies_for_profile(
    declaration: &KdfMemberDeclaration,
    profile: KdfDomainProfile,
) -> Vec<KdfInvocationSampleStrategy> {
    let plans = candidate_plan_params_for_profile(declaration, profile);
    let key_forms = candidate_key_forms(declaration);
    let context_forms = candidate_context_forms(declaration);
    let secondary_candidates: Vec<Option<KdfKeyInputFormDescriptor>> =
        if profile.operation_mode().requires_secondary_key() {
            key_forms.iter().copied().map(Some).collect()
        } else {
            vec![None]
        };
    let max_blueprints_per_profile = 8_usize;
    let mut blueprints = Vec::new();

    'plan_loop: for plan_params in &plans {
        for &derivation_context in &context_forms {
            for &primary_key in &key_forms {
                for &secondary_key in &secondary_candidates {
                    let slot_forms = KdfSlotForms {
                        primary_key,
                        secondary_key,
                        derivation_context,
                    };
                    if is_blueprint_accepted(declaration, plan_params, slot_forms) {
                        blueprints.push(AcceptedBlueprint {
                            plan_params: plan_params.clone(),
                            slot_forms,
                        });
                        if blueprints.len() >= max_blueprints_per_profile {
                            break 'plan_loop;
                        }
                        break;
                    }
                }
            }
        }
    }

    let max_ctx = declaration.max_context_bytes();
    blueprints
        .into_iter()
        .map(|bp| strategy_for_blueprint(bp, max_ctx))
        .collect()
}

pub(super) fn build_accepted_strategies_for_declaration(
    declaration: KdfMemberDeclaration,
) -> KdfInvocationSampleStrategy {
    let mut arms = Vec::new();
    for &profile in declaration.accepted_domain_profiles() {
        arms.extend(accepted_strategies_for_profile(&declaration, profile));
    }
    if arms.is_empty() {
        return Just(build_kdf_contract_invocation_sample(
            KdfContractInvocationSampleOverrides::default(),
        ))
        .boxed();
    }
    Union::new(arms).boxed()
}
