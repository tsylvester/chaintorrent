//! Unit tests for `KdfOperationMode::DualPrfCombine` (`AlternativeDDualKem`, `Q17gHybridKem`, and `CustomDualPrfLabel`) and swapped-half / customization domain separation on [`super::Kmac256Kdf`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_commit_params,
    build_single_use_wrapper,
};
use kdf_port::call::{
    KdfCallDepsOverrides, KdfCallParamsOverrides, build_kdf_call_deps, build_kdf_call_params,
    call_kdf,
};
use kdf_port::declaration::{
    CustomDomainLabelConstructorParamsOverrides, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES,
    KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides,
    build_custom_domain_label, build_kdf_plan_params,
};
use kdf_port::port::{
    DualKemCapsuleTranscriptContextOverrides, KdfContextInput, KdfInputOverrides,
    KdfInvocationEnvelope, KdfKeyInput, KdfOutput, KdfPayloadOverrides,
    PairwiseSessionTranscriptContextOverrides, build_dual_kem_capsule_transcript_context,
    build_kdf_input, build_kdf_payload, build_pairwise_session_transcript_context,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProductReceiptParams, build_single_use_encapsulated_key_product,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestConstructorParamsOverrides, build_parameter_set_digest,
};

use super::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};

/// Covers: CR-05@v2, CR-11, E93, BRANCH-DERIVE-DUAL-PRF-COMBINE-SUCCESS@v2
/// Contract: Kmac256Kdf executes DualPrfCombine for AlternativeDDualKem, Q17gHybridKem, and CustomDualPrfLabel, inheriting bound ParameterSetDigest on AlternativeDDualEntitlement outputs, committing single-use inputs under OutputEmission, and separating swapped (PrimaryKey, SecondaryKey) halves and distinct customizations.
/// Arrange: real Kmac256Kdf in KdfCallDeps, AlternativeDDualKem single-use halves over DualKemCapsuleTranscript, Q17gHybridKem (32B ML-KEM-1024, 48B P-384) over PairwiseSessionTranscript, and CustomDualPrfLabel with forward vs swapped halves and distinct customizations.
/// Act: invoke call_kdf across AlternativeDDualKem, Q17gHybridKem, and CustomDualPrfLabel (forward, swapped, and alternate customization).
/// Assert: AlternativeDDualKem inherits ParameterSetDigest and commits cleanly, Q17gHybridKem emits 32-byte derived key, and swapped halves and distinct customizations yield distinct derived outputs.
#[test]
fn derive_dual_prf_alternative_d_q17g_and_swapped_half_separation() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let mut members = BTreeMap::new();
    members.insert(KdfIdentifier::Kmac256, kdf.into_port_handle());
    let deps = build_kdf_call_deps(members, KdfCallDepsOverrides);
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let param_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let alt_d_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        }),
        ..Default::default()
    });
    let q17g_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..Default::default()
    });
    let label_a = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
        label: Some("dual-prf-order-check-a".to_owned()),
    });
    let label_b = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
        label: Some("dual-prf-order-check-b".to_owned()),
    });
    let custom_plan_a = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::CustomDualPrfLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(label_a)),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
    });
    let custom_plan_b = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::CustomDualPrfLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(label_b)),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
    });
    let half_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x11_u8; 32]),
    });
    let half_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x22_u8; 32]),
    });
    let q17g_p = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 32,
            },
        }),
        material: Some(SingleUseMaterial::Secret(half_a.clone())),
    });
    let q17g_s = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 48,
            },
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: 48,
                }),
                secret_bytes: Some(vec![0x44_u8; 48]),
            },
        ))),
    });

    // Act
    let alt_d_out = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Kmac256),
            plan_params: Some(alt_d_plan),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::SingleUseEncapsulatedKey(
                        build_single_use_encapsulated_key_product(
                            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                                ),
                                view: None,
                            },
                        ),
                    )),
                    secondary_key: Some(Some(KdfKeyInput::SingleUseEncapsulatedKey(
                        build_single_use_encapsulated_key_product(
                            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                                ),
                                view: None,
                            },
                        ),
                    ))),
                    derivation_context: Some(KdfContextInput::DualKemCapsuleTranscript(
                        build_dual_kem_capsule_transcript_context(
                            DualKemCapsuleTranscriptContextOverrides {
                                parameter_set_digest: Some(param_digest.clone()),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("AlternativeDDualKem succeeds");
    let q17g_out = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Kmac256),
            plan_params: Some(q17g_plan),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::SingleUseSecret(q17g_p)),
                    secondary_key: Some(Some(KdfKeyInput::SingleUseSecret(q17g_s))),
                    derivation_context: Some(KdfContextInput::PairwiseSessionTranscript(
                        build_pairwise_session_transcript_context(
                            PairwiseSessionTranscriptContextOverrides {
                                transcript_bytes: Some(b"q17g-reader-pairing-transcript".to_vec()),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("Q17gHybridKem succeeds");
    let forward = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Kmac256),
            plan_params: Some(custom_plan_a.clone()),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(half_a.clone())),
                    secondary_key: Some(Some(KdfKeyInput::MultiUseSecret(half_b.clone()))),
                    derivation_context: Some(KdfContextInput::PairwiseSessionTranscript(
                        build_pairwise_session_transcript_context(
                            PairwiseSessionTranscriptContextOverrides {
                                transcript_bytes: Some(b"shared-session".to_vec()),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("forward CustomDualPrfLabel succeeds");
    let swapped = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Kmac256),
            plan_params: Some(custom_plan_a),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(half_b.clone())),
                    secondary_key: Some(Some(KdfKeyInput::MultiUseSecret(half_a.clone()))),
                    derivation_context: Some(KdfContextInput::PairwiseSessionTranscript(
                        build_pairwise_session_transcript_context(
                            PairwiseSessionTranscriptContextOverrides {
                                transcript_bytes: Some(b"shared-session".to_vec()),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("swapped CustomDualPrfLabel succeeds");
    let alt_custom = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Kmac256),
            plan_params: Some(custom_plan_b),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(half_a)),
                    secondary_key: Some(Some(KdfKeyInput::MultiUseSecret(half_b))),
                    derivation_context: Some(KdfContextInput::PairwiseSessionTranscript(
                        build_pairwise_session_transcript_context(
                            PairwiseSessionTranscriptContextOverrides {
                                transcript_bytes: Some(b"shared-session".to_vec()),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("alternate customization CustomDualPrfLabel succeeds");

    // Assert
    let KdfOutput::SingleUseEncapsulatedKey(alt_d_prod) = alt_d_out else {
        unreachable!("expected SingleUseEncapsulatedKey");
    };
    let alt_d_view = alt_d_prod
        .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
            accepted_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        })
        .expect("AlternativeDDualEntitlement passes receipt decode");
    assert_eq!(alt_d_view.parameter_set_digest, param_digest);
    assert_eq!(
        alt_d_view.key_material.expose_secret_bytes().len(),
        KDF_OUTPUT_512_BYTES
    );
    let receipt = alt_d_prod
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("single-use AlternativeDDualEntitlement commits under OutputEmission");
    assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);

    assert_eq!(q17g_out.declared_output_byte_length(), KDF_OUTPUT_256_BYTES);

    let KdfOutput::MultiUseSecret(fwd_secret) = forward else {
        unreachable!("expected MultiUseSecret");
    };
    let KdfOutput::MultiUseSecret(swp_secret) = swapped else {
        unreachable!("expected MultiUseSecret");
    };
    let KdfOutput::MultiUseSecret(alt_secret) = alt_custom else {
        unreachable!("expected MultiUseSecret");
    };
    assert_ne!(
        fwd_secret.expose_secret_bytes(),
        swp_secret.expose_secret_bytes()
    );
    assert_ne!(
        fwd_secret.expose_secret_bytes(),
        alt_secret.expose_secret_bytes()
    );
} // derive_dual_prf_alternative_d_q17g_and_swapped_half_separation
