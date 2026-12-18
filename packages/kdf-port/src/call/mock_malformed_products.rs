//! Shrinking malformed product-encoding strategies (`malformed_product_strategy_for_declaration` and `arb_malformed_kdf_invocation_for_declaration`) for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    arb_malformed_capsule_product,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestFormDescriptor,
    arb_malformed_deployment_id, arb_malformed_parameter_set_digest, build_deployment_id,
    build_parameter_set_digest,
};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexForm, GroupIndexProductOverrides, MalformedGroupIndexStrategyParams,
    arb_malformed_group_index_product, build_group_index_product,
};

use crate::acceptance::KdfCompositionRefusal;
use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KdfContextKind, KdfCustomizationPolicy, KdfDeclarationError,
    KdfDomainProfile, KdfKeyInputFormDescriptor, KdfMemberDeclaration, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParams,
};
use crate::port::{
    DeploymentPieceGroupContext, DualKemCapsuleTranscriptContext, KdfContextInput,
    SidecarParameterSetGroupContext,
};

use super::interface::{
    KdfContractKeySample, KdfInvocationSampleStrategy, KdfSecretKeySample,
    KdfSeededMalformedKeySample,
};
use super::mock_malformed::{
    base_single_key_plan, boundary_samples_for_declaration, make_secret_key_sample,
    unaccepted_variant_samples_for_declaration, wrap_fresh_invocation,
};
use super::mock_proptest_profiles::arb_stage_idempotency_key;

pub(super) fn malformed_product_strategy_for_declaration(
    declaration: &KdfMemberDeclaration,
) -> KdfInvocationSampleStrategy {
    let base_plan = base_single_key_plan(declaration);
    let min_k = declaration.min_key_bytes();
    let max_k = declaration.max_key_bytes();
    let valid_key_len = min_k.max(KDF_OUTPUT_256_BYTES).min(max_k);
    let valid_single_use_key = make_secret_key_sample(
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: valid_key_len,
        },
        true,
    );
    let wrap_suite = declaration.member().to_sidecar_wrap_suite();
    let sidecar_cred = if declaration.member().is_post_quantum_capable() {
        CredentialForm::C12MpCat5Asset
    } else {
        CredentialForm::BonehBoyenBls12_381Asset
    };
    let ek_form = if declaration.member().is_post_quantum_capable() {
        EncapsulatedKeyFormDescriptor::C12MpCat5Asset
    } else {
        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
    };

    let mut arms: Vec<KdfInvocationSampleStrategy> = Vec::new();

    if let Ok(pg_plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits256,
        target_output_form: KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
    }) && declaration
        .accepted_domain_profiles()
        .contains(&KdfDomainProfile::PublisherPieceGroupKey)
        && declaration
            .accepted_context_kinds()
            .contains(&KdfContextKind::DeploymentPieceGroup)
    {
        let plan_for_dep = pg_plan.clone();
        let key_for_dep = valid_single_use_key.clone();
        arms.push(
            (
                arb_stage_idempotency_key(),
                arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
            )
                .prop_map(move |(stage_key, bad_deployment)| {
                    wrap_fresh_invocation(
                        plan_for_dep.clone(),
                        stage_key,
                        key_for_dep.clone(),
                        None,
                        KdfContextInput::DeploymentPieceGroup(DeploymentPieceGroupContext {
                            deployment_id: bad_deployment,
                            group_index: build_group_index_product(
                                GroupIndexProductOverrides::default(),
                            ),
                            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        }),
                    )
                })
                .boxed(),
        );

        let plan_for_grp = pg_plan;
        let key_for_grp = valid_single_use_key.clone();
        let bad_group_strat = prop_oneof![
            arb_malformed_group_index_product(MalformedGroupIndexStrategyParams {
                form: GroupIndexForm::FieldFrame,
            }),
            arb_malformed_group_index_product(MalformedGroupIndexStrategyParams {
                form: GroupIndexForm::EvmAbi,
            }),
        ];
        arms.push(
            (arb_stage_idempotency_key(), bad_group_strat)
                .prop_map(move |(stage_key, bad_group)| {
                    wrap_fresh_invocation(
                        plan_for_grp.clone(),
                        stage_key,
                        key_for_grp.clone(),
                        None,
                        KdfContextInput::DeploymentPieceGroup(DeploymentPieceGroupContext {
                            deployment_id: build_deployment_id(
                                DeploymentIdConstructorParamsOverrides::default(),
                            ),
                            group_index: bad_group,
                            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        }),
                    )
                })
                .boxed(),
        );
    }

    if let Ok(sidecar_plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::SidecarWrappingMask,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits256,
        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        },
    }) && declaration
        .accepted_domain_profiles()
        .contains(&KdfDomainProfile::SidecarWrappingMask)
        && declaration
            .accepted_context_kinds()
            .contains(&KdfContextKind::SidecarParameterSetGroup)
        && (min_k..=max_k).contains(&ek_form.key_byte_length())
    {
        let valid_ek_key = KdfContractKeySample::SecretMaterial(KdfSecretKeySample {
            form_descriptor: KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: ek_form,
            },
            parameter_set_digest: Some(build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            )),
            key_material: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: ek_form.key_byte_length(),
                }),
                secret_bytes: None,
            }),
        });
        let plan_for_digest = sidecar_plan.clone();
        arms.push(
            (
                arb_stage_idempotency_key(),
                arb_malformed_parameter_set_digest(
                    ParameterSetDigestFormDescriptor::CanonicalBytes64,
                ),
            )
                .prop_map(move |(stage_key, bad_digest)| {
                    wrap_fresh_invocation(
                        plan_for_digest.clone(),
                        stage_key,
                        valid_ek_key.clone(),
                        None,
                        KdfContextInput::SidecarParameterSetGroup(
                            SidecarParameterSetGroupContext {
                                deployment_id: build_deployment_id(
                                    DeploymentIdConstructorParamsOverrides::default(),
                                ),
                                parameter_set_digest: bad_digest,
                                group_index: build_group_index_product(
                                    GroupIndexProductOverrides::default(),
                                ),
                                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                                credential_form: sidecar_cred,
                                wrap_suite,
                            },
                        ),
                    )
                })
                .boxed(),
        );

        let valid_sidecar_ctx =
            KdfContextInput::SidecarParameterSetGroup(SidecarParameterSetGroupContext {
                deployment_id: build_deployment_id(
                    DeploymentIdConstructorParamsOverrides::default(),
                ),
                parameter_set_digest: build_parameter_set_digest(
                    ParameterSetDigestConstructorParamsOverrides::default(),
                ),
                group_index: build_group_index_product(GroupIndexProductOverrides::default()),
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                credential_form: sidecar_cred,
                wrap_suite,
            });
        let plan_for_ek = sidecar_plan;
        arms.push(
            (
                arb_stage_idempotency_key(),
                any::<bool>(),
                any::<[u8; 32]>(),
                0_u32..=8_u32,
            )
                .prop_map(
                    move |(stage_key, single_use, generator_seed, shrink_steps)| {
                        wrap_fresh_invocation(
                            plan_for_ek.clone(),
                            stage_key,
                            KdfContractKeySample::SeededMalformedEncapsulatedKey(
                                KdfSeededMalformedKeySample {
                                    single_use,
                                    accepted_form: ek_form,
                                    generator_seed,
                                    shrink_steps,
                                },
                            ),
                            None,
                            valid_sidecar_ctx.clone(),
                        )
                    },
                )
                .boxed(),
        );
    }

    if declaration.member().is_post_quantum_capable()
        && declaration
            .accepted_domain_profiles()
            .contains(&KdfDomainProfile::AlternativeDDualKem)
        && declaration
            .accepted_context_kinds()
            .contains(&KdfContextKind::DualKemCapsuleTranscript)
        && (min_k..=max_k).contains(
            &EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement.key_byte_length(),
        )
        && let Ok(dual_plan) = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
            operation_mode: KdfOperationMode::DualPrfCombine,
            domain_profile: KdfDomainProfile::AlternativeDDualKem,
            customization_policy: KdfCustomizationPolicy::ProtocolDefault,
            output_width: KdfOutputWidthDescriptor::Bits512,
            target_output_form: KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
            },
        })
    {
        let shared_digest =
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
        let primary_c12 = KdfContractKeySample::SecretMaterial(KdfSecretKeySample {
            form_descriptor: KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            },
            parameter_set_digest: Some(shared_digest.clone()),
            key_material: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: EncapsulatedKeyFormDescriptor::C12MpCat5Asset
                        .key_byte_length(),
                }),
                secret_bytes: None,
            }),
        });
        let secondary_bls = KdfContractKeySample::SecretMaterial(KdfSecretKeySample {
            form_descriptor: KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form:
                    EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
            },
            parameter_set_digest: Some(shared_digest.clone()),
            key_material: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length:
                        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement
                            .key_byte_length(),
                }),
                secret_bytes: None,
            }),
        });
        arms.push(
            (
                arb_stage_idempotency_key(),
                arb_malformed_capsule_product(CapsuleFormDescriptor::AlternativeDDualEntitlement),
            )
                .prop_map(move |(stage_key, bad_capsule)| {
                    wrap_fresh_invocation(
                        dual_plan.clone(),
                        stage_key,
                        primary_c12.clone(),
                        Some(secondary_bls.clone()),
                        KdfContextInput::DualKemCapsuleTranscript(
                            DualKemCapsuleTranscriptContext {
                                deployment_id: build_deployment_id(
                                    DeploymentIdConstructorParamsOverrides::default(),
                                ),
                                parameter_set_digest: shared_digest.clone(),
                                group_index: build_group_index_product(
                                    GroupIndexProductOverrides::default(),
                                ),
                                capsule: bad_capsule,
                            },
                        ),
                    )
                })
                .boxed(),
        );
    }

    if arms.is_empty() {
        arms.push(
            (
                arb_stage_idempotency_key(),
                arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
            )
                .prop_map(move |(stage_key, bad_deployment)| {
                    wrap_fresh_invocation(
                        base_plan.clone(),
                        stage_key,
                        valid_single_use_key.clone(),
                        None,
                        KdfContextInput::DeploymentPieceGroup(DeploymentPieceGroupContext {
                            deployment_id: bad_deployment,
                            group_index: build_group_index_product(
                                GroupIndexProductOverrides::default(),
                            ),
                            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                        }),
                    )
                })
                .boxed(),
        );
    }

    Union::new(arms).boxed()
}

/// Composes a shrinking `proptest` strategy emitting secret-safe `ResumeByKey`, unaccepted descriptor/relation, `PublicSingleUse`, `DecryptedCredential`, outside-bound, and malformed-encoding [`super::KdfContractInvocationSample`] instances that every conforming `IKdfPort` refuses with `KdfDisposition::ValueRefusal`.
pub fn arb_malformed_kdf_invocation_for_declaration(
    declaration: KdfMemberDeclaration,
) -> KdfInvocationSampleStrategy {
    let mut arms: Vec<KdfInvocationSampleStrategy> = Vec::new();
    for sample in unaccepted_variant_samples_for_declaration(&declaration) {
        arms.push(Just(sample).boxed());
    }
    for sample in boundary_samples_for_declaration(&declaration).outside_bound_refused {
        arms.push(Just(sample).boxed());
    }
    arms.push(malformed_product_strategy_for_declaration(&declaration));
    Union::new(arms).boxed()
}

pub(super) const fn key_sample_is_seeded_malformed(sample: &KdfContractKeySample) -> bool {
    match sample {
        KdfContractKeySample::SeededMalformedEncapsulatedKey(_) => true,
        KdfContractKeySample::SecretMaterial(_) | KdfContractKeySample::PublicSingleUse(_) => false,
    }
}

pub(super) const fn optional_key_sample_is_seeded_malformed(
    sample: Option<&KdfContractKeySample>,
) -> bool {
    match sample {
        Some(inner) => key_sample_is_seeded_malformed(inner),
        None => false,
    }
}

const fn is_declaration_bound_refusal(error: &KdfDeclarationError) -> bool {
    match error {
        KdfDeclarationError::EmptyCustomDomainLabel
        | KdfDeclarationError::CustomDomainLabelExceedsMaximum { .. }
        | KdfDeclarationError::OutputWidthBelowMinimum { .. }
        | KdfDeclarationError::OutputWidthExceedsMaximum { .. }
        | KdfDeclarationError::OutputBitLengthOverflow { .. }
        | KdfDeclarationError::KeyLengthOutOfBounds { .. }
        | KdfDeclarationError::OutputFormByteLengthOutOfBounds { .. }
        | KdfDeclarationError::InvalidDeclarationByteBounds { .. } => true,
        KdfDeclarationError::UnknownIdentifierName { .. }
        | KdfDeclarationError::UnknownWireCode { .. }
        | KdfDeclarationError::InvalidCustomDomainLabelAscii
        | KdfDeclarationError::ReservedProtocolDomainLabel { .. }
        | KdfDeclarationError::PublicSingleUseKeyMaterialForbidden { .. }
        | KdfDeclarationError::InvalidDualKemCapsuleForm { .. }
        | KdfDeclarationError::IncompatibleSidecarWrapSuite { .. }
        | KdfDeclarationError::PublicSingleUseOutputForbidden
        | KdfDeclarationError::DecryptedCredentialOutputForbidden
        | KdfDeclarationError::OperationModeProfileMismatch { .. }
        | KdfDeclarationError::CustomizationPolicyProfileMismatch { .. }
        | KdfDeclarationError::OutputWidthFormLengthMismatch { .. }
        | KdfDeclarationError::ProfileOutputFormIncompatible { .. }
        | KdfDeclarationError::EmptyDeclarationCapabilitySet { .. }
        | KdfDeclarationError::UnsupportedMemberOperationMode { .. }
        | KdfDeclarationError::SecondaryKeySetInconsistentWithMode { .. }
        | KdfDeclarationError::UnsupportedMemberDomainProfile { .. }
        | KdfDeclarationError::IrreversibleEffectForbiddenOnKdfPort { .. }
        | KdfDeclarationError::InvalidCrashRepetitionForPureKdf { .. }
        | KdfDeclarationError::InvalidPostAdmissionRefusalFlags { .. } => false,
    }
}

pub(super) const fn is_bound_refusal(refusal: &KdfCompositionRefusal) -> bool {
    match refusal {
        KdfCompositionRefusal::Declaration(error) => is_declaration_bound_refusal(error),
        KdfCompositionRefusal::CustomizationLengthOutOfMemberBounds { .. }
        | KdfCompositionRefusal::OutputWidthOutOfMemberBounds { .. }
        | KdfCompositionRefusal::KeyLengthOutOfMemberBounds { .. }
        | KdfCompositionRefusal::ContextFormExceedsMemberCeiling { .. } => true,
        KdfCompositionRefusal::DecryptedCredentialKeyInputForbidden { .. }
        | KdfCompositionRefusal::OperationModeNotAdmitted { .. }
        | KdfCompositionRefusal::DomainProfileNotAdmitted { .. }
        | KdfCompositionRefusal::SecondaryKeyPresenceMismatch { .. }
        | KdfCompositionRefusal::KeyKindNotAdmitted { .. }
        | KdfCompositionRefusal::ContextKindNotAdmitted { .. }
        | KdfCompositionRefusal::ProfileContextKindMismatch { .. }
        | KdfCompositionRefusal::OutputKindDisallowedForProfile { .. }
        | KdfCompositionRefusal::CustodyProtectedOutputForbiddenForProfile { .. }
        | KdfCompositionRefusal::EncapsulatedKeyInputDisallowedForProfile { .. }
        | KdfCompositionRefusal::ClassicalMemberPostQuantumCapabilityRefused { .. }
        | KdfCompositionRefusal::SidecarWrapSuiteMismatch { .. }
        | KdfCompositionRefusal::SidecarCredentialFormMismatch { .. }
        | KdfCompositionRefusal::PieceGroupLayoutBindingViolation { .. }
        | KdfCompositionRefusal::KemEncapsulatedLatticeRelationViolation { .. }
        | KdfCompositionRefusal::DualKemHalvesRelationViolation { .. }
        | KdfCompositionRefusal::Q17gHybridHalvesRelationViolation { .. }
        | KdfCompositionRefusal::SingleUseScopeInheritanceMismatch { .. }
        | KdfCompositionRefusal::CustomDualPrfScopeConflict { .. }
        | KdfCompositionRefusal::IncoherentSuitePosture { .. }
        | KdfCompositionRefusal::SuiteKdfMemberMismatch { .. }
        | KdfCompositionRefusal::PairwiseProfileDisallowedInDeploymentSuite { .. }
        | KdfCompositionRefusal::FirstFinderEscrowPolicyViolation { .. }
        | KdfCompositionRefusal::SuiteSlotBindingMismatch { .. } => false,
    }
}
