//! Unit tests for `arb_kdf_*` `proptest` form, accepted-invocation, and malformed-invocation generators.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::acceptance::{KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, accept_kdf};
use crate::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfContextFormDescriptor, KdfDeclarationError,
    KdfIdentifier, KdfKeyInputFormDescriptor, KdfKeyInputKind,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOutputFormDescriptor, MAX_KDF_CONTEXT_BYTES,
    MAX_KDF_KEY_BYTES, MAX_KDF_OUTPUT_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
    build_kdf_member_declaration,
};
use crate::error::{
    KdfError, KdfPreEffectMemberErrorParamsOverrides, KdfPreEffectProtocolRefusalKind,
    KdfPreEffectProtocolRefusalParamsOverrides, KdfUnconsumedInputs, SyntheticKdfMemberError,
    SyntheticKdfMemberErrorOverrides, build_kdf_pre_effect_member_error_params,
    build_kdf_pre_effect_protocol_refusal_params, build_synthetic_kdf_member_error,
};

use super::mock_samples::{reconstruct_consumer_payload, reconstruct_producer_payload};
use super::test::ReferenceTestKdfPort;
use super::{
    KdfCallDepsOverrides, KdfCallParamsOverrides, KdfContractEnvelopeSample,
    arb_accepted_kdf_invocation_for_declaration, arb_kdf_context_input_for_form,
    arb_kdf_key_input_for_form, arb_kdf_output_for_form,
    arb_malformed_kdf_invocation_for_declaration, build_kdf_call_deps, build_kdf_call_params,
    call_kdf,
};

/// Covers: CR-05@v3, CR-11@v3, BRANCH-PROPTEST-FORM-AND-ACCEPTED-INVOCATION-GENERATORS
/// Contract: arb_kdf_key_input_for_form, arb_kdf_context_input_for_form, and arb_kdf_output_for_form refuse invalid descriptors or inverted transcript bounds with KdfDeclarationError and emit valid wrappers/products matching every accepted form kind.
/// Arrange: invalid PublicUnscoped, out-of-bound key/output, DualKem non-dual capsule, incompatible sidecar wrap suite, and inverted transcript bounds alongside valid MultiUse/SingleUse key, 5 context, and 6 output descriptors.
/// Act: invoke arb_kdf_key_input_for_form, arb_kdf_context_input_for_form, and arb_kdf_output_for_form across invalid and valid descriptors and sample seeded trees.
/// Assert: invalid descriptors match whole expected KdfDeclarationError values without panicking, and valid strategies emit values whose form_descriptor() equals the requested descriptor.
#[test]
fn proptest_form_generators_reject_invalid_descriptors_and_emit_valid_key_context_and_output_values()
 {
    // Arrange
    let public_key_form = KdfKeyInputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
    };
    let short_key_form = KdfKeyInputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 15,
        },
    };
    let bad_capsule_ctx = KdfContextFormDescriptor::DualKemCapsuleTranscript {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
    };
    let bad_sidecar_ctx = KdfContextFormDescriptor::SidecarParameterSetGroup {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        group_index_form: GroupIndexForm::EvmAbi,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
    };
    let public_out_form = KdfOutputFormDescriptor::SingleUseSecret {
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
    };
    let credential_out_form = KdfOutputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
    };
    let short_out_form = KdfOutputFormDescriptor::MultiUseSecret {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 16,
        },
    };

    // Act
    let public_key_err = arb_kdf_key_input_for_form(public_key_form).err();
    let short_key_err = arb_kdf_key_input_for_form(short_key_form).err();
    let bad_capsule_err = arb_kdf_context_input_for_form(bad_capsule_ctx, 1_024).err();
    let bad_sidecar_err = arb_kdf_context_input_for_form(bad_sidecar_ctx, 1_024).err();
    let empty_pairwise_err =
        arb_kdf_context_input_for_form(KdfContextFormDescriptor::PairwiseSessionTranscript, 0)
            .err();
    let over_ceiling_ctx_err = arb_kdf_context_input_for_form(
        KdfContextFormDescriptor::BoundedPublicTranscript,
        MAX_KDF_CONTEXT_BYTES.saturating_add(1),
    )
    .err();
    let public_out_err = arb_kdf_output_for_form(public_out_form).err();
    let credential_out_err = arb_kdf_output_for_form(credential_out_form).err();
    let short_out_err = arb_kdf_output_for_form(short_out_form).err();

    // Assert
    assert_eq!(
        public_key_err,
        Some(KdfDeclarationError::PublicSingleUseKeyMaterialForbidden {
            slot_kind: KdfKeyInputKind::SingleUseSecret,
        })
    );
    assert_eq!(
        short_key_err,
        Some(KdfDeclarationError::KeyLengthOutOfBounds {
            actual_bytes: 15,
            min_bytes: MIN_KDF_KEY_BYTES,
            max_bytes: MAX_KDF_KEY_BYTES,
        })
    );
    assert_eq!(
        bad_capsule_err,
        Some(KdfDeclarationError::InvalidDualKemCapsuleForm {
            actual_form: CapsuleFormDescriptor::C12MpCat5Asset,
        })
    );
    assert_eq!(
        bad_sidecar_err,
        Some(KdfDeclarationError::IncompatibleSidecarWrapSuite {
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        })
    );
    assert_eq!(
        empty_pairwise_err,
        Some(KdfDeclarationError::InvalidDeclarationByteBounds {
            min_bytes: 1,
            max_bytes: 0,
            ceiling_bytes: MAX_KDF_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        over_ceiling_ctx_err,
        Some(KdfDeclarationError::InvalidDeclarationByteBounds {
            min_bytes: 0,
            max_bytes: MAX_KDF_CONTEXT_BYTES.saturating_add(1),
            ceiling_bytes: MAX_KDF_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        public_out_err,
        Some(KdfDeclarationError::PublicSingleUseOutputForbidden)
    );
    assert_eq!(
        credential_out_err,
        Some(KdfDeclarationError::DecryptedCredentialOutputForbidden)
    );
    assert_eq!(
        short_out_err,
        Some(KdfDeclarationError::OutputFormByteLengthOutOfBounds {
            actual_bytes: 16,
            min_bytes: MIN_KDF_OUTPUT_BYTES,
            max_bytes: MAX_KDF_OUTPUT_BYTES,
        })
    );

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x21_u8; 32]),
    );
    for key_form in [
        KdfKeyInputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        },
        KdfKeyInputFormDescriptor::SingleUseSecret {
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                },
            },
        },
        KdfKeyInputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        },
        KdfKeyInputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        },
    ] {
        let strat = arb_kdf_key_input_for_form(key_form);
        assert!(strat.is_ok());
        if let Ok(strategy) = strat
            && let Ok(tree) = strategy.new_tree(&mut runner)
        {
            assert_eq!(tree.current().form_descriptor(), key_form);
        }
    }

    for ctx_form in [
        KdfContextFormDescriptor::BoundedPublicTranscript,
        KdfContextFormDescriptor::PairwiseSessionTranscript,
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::FieldFrame,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        },
        KdfContextFormDescriptor::SidecarParameterSetGroup {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::EvmAbi,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        },
        KdfContextFormDescriptor::DualKemCapsuleTranscript {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            group_index_form: GroupIndexForm::EvmAbi,
            capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
        },
    ] {
        let strat = arb_kdf_context_input_for_form(ctx_form, 64);
        assert!(strat.is_ok());
        if let Ok(strategy) = strat
            && let Ok(tree) = strategy.new_tree(&mut runner)
        {
            assert_eq!(tree.current().form_descriptor(), ctx_form);
        }
    }

    for out_form in [
        KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        },
        KdfOutputFormDescriptor::SingleUseSecret {
            single_use_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: KDF_OUTPUT_256_BYTES,
                },
            },
        },
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
        },
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        },
        KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        },
    ] {
        let strat = arb_kdf_output_for_form(out_form);
        assert!(strat.is_ok());
        if let Ok(strategy) = strat
            && let Ok(tree) = strategy.new_tree(&mut runner)
        {
            assert_eq!(tree.current().form_descriptor(), out_form);
        }
    }
} // proptest_form_generators_reject_invalid_descriptors_and_emit_valid_key_context_and_output_values

/// Covers: CR-05@v3, CR-11@v3, BRANCH-PROPTEST-FORM-AND-ACCEPTED-INVOCATION-GENERATORS
/// Contract: arb_accepted_kdf_invocation_for_declaration emits Fresh KdfContractInvocationSample instances passing accept_kdf across both canonical Kmac256 and classical Blake3Keyed declarations.
/// Arrange: canonical Kmac256 and Blake3Keyed declarations and a deterministic ChaCha TestRunner.
/// Act: sample 16 invocation samples from arb_accepted_kdf_invocation_for_declaration for each member and validate each through reconstruct_producer_payload and accept_kdf.
/// Assert: every sampled instance reconstructs a Fresh KdfPayload whose slot_forms pass accept_kdf for its member declaration.
#[test]
fn accepted_invocation_generator_emits_samples_admitted_by_accept_kdf_for_kmac256_and_blake3() {
    // Arrange
    let kmac_decl =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides::default());
    let blake3_decl =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            ..KdfMemberDeclarationConstructorParamsOverrides::default()
        });
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x44_u8; 32]),
    );

    // Act
    let kmac_strategy = arb_accepted_kdf_invocation_for_declaration(kmac_decl.clone());
    let blake3_strategy = arb_accepted_kdf_invocation_for_declaration(blake3_decl.clone());

    // Assert
    for (decl, strategy) in [
        (&kmac_decl, &kmac_strategy),
        (&blake3_decl, &blake3_strategy),
    ] {
        for _ in 0_usize..16_usize {
            let tree = strategy.new_tree(&mut runner);
            assert!(tree.is_ok());
            if let Ok(val_tree) = tree {
                let sample = val_tree.current();
                let payload_opt = reconstruct_producer_payload(&sample);
                assert!(payload_opt.is_some());
                if let Some(payload) = payload_opt {
                    let slot_forms = payload.slot_forms();
                    assert!(slot_forms.is_some());
                    if let Some(forms) = slot_forms {
                        let accepted = accept_kdf(
                            &KdfAcceptanceDeps,
                            KdfAcceptanceParams {
                                declaration: decl.clone(),
                                plan_params: sample.plan_params,
                                suite_posture: None,
                            },
                            KdfAcceptancePayload { slot_forms: forms },
                        );
                        assert!(accepted.is_ok());
                    }
                }
            }
        }
    }
} // accepted_invocation_generator_emits_samples_admitted_by_accept_kdf_for_kmac256_and_blake3

/// Covers: CR-05@v3, CR-11@v3, BRANCH-PROPTEST-MALFORMED-AND-BOUNDARY-INVOCATION-GENERATORS
/// Contract: arb_malformed_kdf_invocation_for_declaration emits secret-safe invocation samples that every conforming IKdfPort refuses with KdfDisposition::ValueRefusal while recovering all unconsumed single-use inputs.
/// Arrange: canonical Kmac256 and Blake3Keyed declarations, ReferenceTestKdfPort member map, and a deterministic ChaCha TestRunner.
/// Act: sample 24 malformed/boundary/unaccepted cases per member, format Debug, invoke call_kdf, and compare whole outer KdfError, reference-downcast member source, and recovered KdfUnconsumedInputs against reference inputs.
/// Assert: every sampled case formats non-empty Debug text, matches whole expected KdfDisposition::ValueRefusal outer KdfError, downcasts SyntheticKdfMemberError on Fresh refusals, and recovers identical unconsumed single-use inputs by move.
#[test]
fn malformed_invocation_generator_emits_secret_safe_samples_refused_with_value_refusal() {
    // Arrange
    let kmac_decl =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides::default());
    let blake3_decl =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            ..KdfMemberDeclarationConstructorParamsOverrides::default()
        });
    let mut members: super::KdfMemberMap = BTreeMap::new();
    members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(ReferenceTestKdfPort::new(kmac_decl.clone())),
    );
    members.insert(
        KdfIdentifier::Blake3Keyed,
        Arc::new(ReferenceTestKdfPort::new(blake3_decl.clone())),
    );
    let call_deps = build_kdf_call_deps(members, KdfCallDepsOverrides);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x66_u8; 32]),
    );

    // Act
    let kmac_malformed = arb_malformed_kdf_invocation_for_declaration(kmac_decl);
    let blake3_malformed = arb_malformed_kdf_invocation_for_declaration(blake3_decl);

    // Assert
    for (member, strategy) in [
        (KdfIdentifier::Kmac256, &kmac_malformed),
        (KdfIdentifier::Blake3Keyed, &blake3_malformed),
    ] {
        for _ in 0_usize..24_usize {
            let tree = strategy.new_tree(&mut runner);
            assert!(tree.is_ok());
            if let Ok(val_tree) = tree {
                let sample = val_tree.current();
                let debug_text = format!("{sample:?}");
                assert!(!debug_text.is_empty());
                let payload_opt = reconstruct_consumer_payload(&sample);
                let ref_opt = reconstruct_consumer_payload(&sample);
                let outer_ref_opt = reconstruct_consumer_payload(&sample);
                assert!(payload_opt.is_some());
                assert!(ref_opt.is_some());
                assert!(outer_ref_opt.is_some());
                if let (Some(payload), Some(ref_payload), Some(outer_ref_payload)) =
                    (payload_opt, ref_opt, outer_ref_opt)
                {
                    let expected_unconsumed: KdfUnconsumedInputs =
                        ref_payload.into_unconsumed_inputs();
                    let expected_outer_unconsumed: KdfUnconsumedInputs =
                        outer_ref_payload.into_unconsumed_inputs();
                    let is_resume = match &sample.envelope {
                        KdfContractEnvelopeSample::ResumeByKey => true,
                        KdfContractEnvelopeSample::Fresh(_) => false,
                    };
                    let expected_outer_err = if is_resume {
                        KdfError::pre_effect_protocol_refusal(
                            build_kdf_pre_effect_protocol_refusal_params(
                                KdfPreEffectProtocolRefusalParamsOverrides {
                                    member: Some(Some(member)),
                                    domain_profile: Some(Some(sample.plan_params.domain_profile())),
                                    stage_key: Some(Some(sample.stage_key)),
                                    refusal_kind: Some(
                                        KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
                                    ),
                                    unconsumed_inputs: Some(expected_outer_unconsumed),
                                    ..KdfPreEffectProtocolRefusalParamsOverrides::default()
                                },
                            ),
                        )
                    } else {
                        KdfError::pre_effect_member_source(
                            build_kdf_pre_effect_member_error_params(
                                KdfPreEffectMemberErrorParamsOverrides {
                                    member: Some(member),
                                    domain_profile: Some(Some(sample.plan_params.domain_profile())),
                                    stage_key: Some(Some(sample.stage_key)),
                                    unconsumed_inputs: Some(expected_outer_unconsumed),
                                    ..KdfPreEffectMemberErrorParamsOverrides::default()
                                },
                            ),
                        )
                    };
                    let outcome = call_kdf(
                        &call_deps,
                        build_kdf_call_params(KdfCallParamsOverrides {
                            identifier: Some(member),
                            plan_params: Some(sample.plan_params),
                        }),
                        payload,
                    );
                    assert_eq!(outcome, Err(expected_outer_err));
                    if let Err(err) = outcome {
                        if is_resume {
                            assert!(
                                err.downcast_member_source::<SyntheticKdfMemberError>()
                                    .is_none()
                            );
                        } else {
                            let member_source =
                                err.downcast_member_source::<SyntheticKdfMemberError>();
                            assert!(member_source.is_some());
                            if let Some(actual_source) = member_source {
                                assert!(
                                    (2_001_u16..=2_004_u16).contains(&actual_source.detail_code)
                                );
                                let expected_source = build_synthetic_kdf_member_error(
                                    SyntheticKdfMemberErrorOverrides {
                                        member: Some(member),
                                        detail_code: Some(actual_source.detail_code),
                                    },
                                );
                                assert_eq!(actual_source, &expected_source);
                            }
                        }
                        assert_eq!(err.into_unconsumed_inputs(), expected_unconsumed);
                    }
                }
            }
        }
    }
} // malformed_invocation_generator_emits_secret_safe_samples_refused_with_value_refusal
