//! Unit tests for [`super::Kmac256Kdf`] construction, metadata accessors, `Debug`, `KdfPortHandle` conversion, `ResumeByKey` refusal, and pre-decode `accept_kdf` refusal mapping with constant-time by-move `KdfUnconsumedInputs` recovery.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfKeyInputFormDescriptor,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, build_kdf_plan_params,
};
use kdf_port::error::{
    KdfDisposition, KdfError, KdfPreEffectDisposition, KdfPreEffectProtocolRefusalKind,
    KdfPreEffectProtocolRefusalParamsOverrides, KdfReceiptFormMismatch,
    KdfReceiptFormRefusalErrorParamsOverrides, KdfRefusalDetail, KdfUnconsumedInputs,
    KdfUnconsumedInputsOverrides, KdfUnconsumedKeyInput,
    build_kdf_pre_effect_protocol_refusal_params, build_kdf_receipt_form_refusal_error_params,
    build_kdf_unconsumed_inputs,
};
use kdf_port::port::{
    BoundedPublicTranscriptContextOverrides, IKdfPort, KdfContextInput, KdfInputOverrides,
    KdfInvocationEnvelope, KdfKeyInput, KdfPayloadOverrides, KdfPortParamsOverrides,
    SidecarParameterSetGroupContextOverrides, build_bounded_public_transcript_context,
    build_kdf_input, build_kdf_payload, build_kdf_port_params,
    build_sidecar_parameter_set_group_context,
};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::credential_forms::CredentialForm;

use crate::declaration::Kmac256DeclarationError;
use crate::error::Kmac256Error;
use crate::settings::{Kmac256SettingsConstructorParamsOverrides, build_kmac256_settings};

use super::{
    Kmac256Kdf, Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf,
    build_kmac256_kdf_constructor_params,
};

/// Covers: CR-05@v2, CR-11, BRANCH-CONSTRUCTOR-MEMBER-MISMATCH@v2
/// Contract: Kmac256Kdf::try_new refuses KdfIdentifier::Blake3Keyed by delegating to kmac256_declaration and returning Kmac256Error::Declaration(MemberMismatch).
/// Arrange: Kmac256KdfConstructorParams overriding member to KdfIdentifier::Blake3Keyed paired with admitted Kmac256Settings.
/// Act: invoke Kmac256Kdf::try_new on the mismatched constructor parameters.
/// Assert: result equals Err(Kmac256Error::Declaration(Kmac256DeclarationError::MemberMismatch { expected_member: Kmac256, actual_member: Blake3Keyed })).
#[test]
fn constructor_refuses_non_kmac256_member() {
    // Arrange
    let params = build_kmac256_kdf_constructor_params(Kmac256KdfConstructorParamsOverrides {
        member: Some(KdfIdentifier::Blake3Keyed),
        settings: None,
    });

    // Act
    let outcome = Kmac256Kdf::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(Kmac256Error::Declaration(
            Kmac256DeclarationError::MemberMismatch {
                expected_member: KdfIdentifier::Kmac256,
                actual_member: KdfIdentifier::Blake3Keyed,
            }
        ))
    );
} // constructor_refuses_non_kmac256_member

/// Covers: CR-05@v2, CR-11, BRANCH-CONSTRUCTOR-ADMITTED@v2, BRANCH-CONCRETE-METADATA-ACCESSORS-AND-HANDLE
/// Contract: Kmac256Kdf::try_new admits KdfIdentifier::Kmac256 with Kmac256Settings, exposes exact metadata projections, secret-free Debug, KdfPortHandle conversion, and canonical Ord ordering on Kmac256KdfConstructorParams.
/// Arrange: default Kmac256KdfConstructorParams alongside a Blake3Keyed constructor params record for Ord comparison.
/// Act: construct Kmac256Kdf via try_new, inspect member/settings/static_declaration/member_declaration, format Debug, order constructor params in BTreeSet, and convert via into_port_handle.
/// Assert: accessors match Kmac256/settings/zero declared settings, Debug contains canonical snake-case names, BTreeSet orders Kmac256 ahead of Blake3Keyed, and into_port_handle produces a Send + Sync KdfPortHandle.
#[test]
fn constructor_admits_kmac256_and_projects_metadata_debug_and_handle() {
    // Arrange
    let settings = build_kmac256_settings(Kmac256SettingsConstructorParamsOverrides::default());
    let kmac_params = build_kmac256_kdf_constructor_params(Kmac256KdfConstructorParamsOverrides {
        member: Some(KdfIdentifier::Kmac256),
        settings: Some(settings),
    });
    let blake3_params =
        build_kmac256_kdf_constructor_params(Kmac256KdfConstructorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            settings: Some(settings),
        });

    // Act
    let kdf = Kmac256Kdf::try_new(kmac_params).expect("Kmac256 member constructs Kmac256Kdf");
    let debug_text = format!("{kdf:?}");
    let ordered: Vec<_> = BTreeSet::from([blake3_params, kmac_params, blake3_params])
        .into_iter()
        .collect();
    let member = kdf.member();
    let returned_settings = kdf.settings();
    let static_decl = kdf.static_declaration();
    let member_decl = kdf.member_declaration().clone();
    let handle = kdf.into_port_handle();

    // Assert
    assert_eq!(member, KdfIdentifier::Kmac256);
    assert_eq!(returned_settings, settings);
    assert_eq!(static_decl.admitted_settings(), Some(settings));
    assert_eq!(static_decl.declared_setting_count(), 0);
    assert_eq!(member_decl.member(), KdfIdentifier::Kmac256);
    assert!(debug_text.contains("kmac256"));
    assert!(debug_text.contains("kmac256_option_h1"));
    assert!(debug_text.contains("declared_setting_count"));
    assert_eq!(ordered, vec![kmac_params, blake3_params]);
    assert!(std::sync::Arc::strong_count(&handle) == 1);
} // constructor_admits_kmac256_and_projects_metadata_debug_and_handle

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-RESUME-BY-KEY-REFUSED@v2
/// Contract: Kmac256Kdf::derive refuses KdfInvocationEnvelope::ResumeByKey with ValueRefusal, Kmac256 member attribution, KeyPayloadMismatch detail, and empty KdfUnconsumedInputs.
/// Arrange: real Kmac256Kdf, a PublisherRoot KdfPortParams, and a ResumeByKey KdfPayload carrying a StageIdempotencyKey.
/// Act: invoke IKdfPort::derive with the ResumeByKey payload.
/// Assert: returned Err matches the exact whole expected KdfError constructed via KdfError::pre_effect_protocol_refusal with empty unconsumed inputs.
#[test]
fn derive_refuses_resume_by_key_statelessly() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let port_params = build_kdf_port_params(KdfPortParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let expected = KdfError::pre_effect_protocol_refusal(
        build_kdf_pre_effect_protocol_refusal_params(KdfPreEffectProtocolRefusalParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::ValueRefusal),
            member: Some(Some(KdfIdentifier::Kmac256)),
            domain_profile: Some(Some(KdfDomainProfile::PublisherRoot)),
            stage_key: Some(Some(stage_key)),
            refusal_kind: Some(KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        }),
    );

    // Act
    let actual = kdf
        .derive(
            port_params,
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::ResumeByKey),
            }),
        )
        .expect_err("stateless KMAC256 refuses ResumeByKey");

    // Assert
    assert_eq!(actual, expected);
    assert_eq!(actual.disposition(), KdfDisposition::ValueRefusal);
    assert_eq!(
        actual.refusal_detail(),
        Some(&KdfRefusalDetail::KeyPayloadMismatch)
    );
    assert!(actual.into_unconsumed_inputs().is_empty());
} // derive_refuses_resume_by_key_statelessly

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-PRE-DECODE-ACCEPTANCE-REFUSAL@v2
/// Contract: Kmac256Kdf::derive runs accept_kdf ahead of decoding, maps SecondaryKeyPresenceMismatch onto ReceiptFormRefusal, and recovers both single-use key wrappers unchanged by move.
/// Arrange: real Kmac256Kdf, a single-key PublisherRoot plan, single-use primary and unexpected secondary keys, plus identical reference wrappers for constant-time recovery comparison.
/// Act: invoke IKdfPort::derive with the unexpected secondary key and recover unconsumed inputs via into_unconsumed_inputs.
/// Assert: returned error matches exact whole expected KdfError::receipt_form_refusal with UnexpectedSecondaryKey and recovered single-use wrappers match reference inputs in constant time.
#[test]
fn derive_refuses_pre_decode_acceptance_violation_and_recovers_single_use_keys() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let port_params = build_kdf_port_params(KdfPortParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let key_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: key_form,
    };
    let primary_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(key_form),
                secret_bytes: Some(vec![0x31_u8; KDF_OUTPUT_256_BYTES]),
            },
        ))),
    });
    let secondary_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(key_form),
                secret_bytes: Some(vec![0x42_u8; KDF_OUTPUT_256_BYTES]),
            },
        ))),
    });
    let expected_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        secret_bytes: Some(vec![0x31_u8; KDF_OUTPUT_256_BYTES]),
                    },
                ))),
            }),
        ))),
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(key_form),
                        secret_bytes: Some(vec![0x42_u8; KDF_OUTPUT_256_BYTES]),
                    },
                ))),
            }),
        ))),
    });
    let expected_err = KdfError::receipt_form_refusal(build_kdf_receipt_form_refusal_error_params(
        KdfReceiptFormRefusalErrorParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::ValueRefusal),
            member: Some(Some(KdfIdentifier::Kmac256)),
            domain_profile: Some(Some(KdfDomainProfile::PublisherRoot)),
            stage_key: Some(Some(stage_key)),
            expected_slot: Some(KdfInputSlot::SecondaryKey),
            mismatch: Some(KdfReceiptFormMismatch::UnexpectedSecondaryKey {
                operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                received_form: KdfKeyInputFormDescriptor::SingleUseSecret {
                    single_use_form: su_form,
                },
            }),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(key_form),
                                secret_bytes: Some(vec![0x31_u8; KDF_OUTPUT_256_BYTES]),
                            },
                        ))),
                    }),
                ))),
                secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(key_form),
                                secret_bytes: Some(vec![0x42_u8; KDF_OUTPUT_256_BYTES]),
                            },
                        ))),
                    }),
                ))),
            })),
        },
    ));

    // Act
    let actual_err = kdf
        .derive(
            port_params,
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(primary_su)),
                        secondary_key: Some(Some(KdfKeyInput::SingleUseSecret(secondary_su))),
                        derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                            build_bounded_public_transcript_context(
                                BoundedPublicTranscriptContextOverrides {
                                    transcript_bytes: Some(Vec::new()),
                                },
                            ),
                        )),
                    },
                )))),
            }),
        )
        .expect_err("single-key profile refuses unexpected secondary key");

    // Assert
    assert_eq!(actual_err, expected_err);
    assert_eq!(actual_err.into_unconsumed_inputs(), expected_unconsumed);
} // derive_refuses_pre_decode_acceptance_violation_and_recovers_single_use_keys

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-PRE-DECODE-ACCEPTANCE-REFUSAL@v2
/// Contract: Kmac256Kdf::derive refuses classical Blake3KeyedClassical sidecar wrap-suite selection before decoding any key or context product.
/// Arrange: real Kmac256Kdf, SidecarWrappingMask plan, 32-byte MultiUseSecret key, and SidecarParameterSetGroupContext with wrap_suite Blake3KeyedClassical and BonehBoyenBls12_381Asset credential form.
/// Act: invoke IKdfPort::derive with the mismatched classical sidecar wrap suite.
/// Assert: returns Err(KdfError) matching the whole expected KdfError::receipt_form_refusal carrying SidecarOrCapsuleSuiteMismatch on DerivationContext with empty unconsumed inputs.
#[test]
fn derive_refuses_classical_sidecar_wrap_suite_before_decode() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..Default::default()
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(vec![0x55_u8; KDF_OUTPUT_256_BYTES]),
    });
    let expected_err = KdfError::receipt_form_refusal(build_kdf_receipt_form_refusal_error_params(
        KdfReceiptFormRefusalErrorParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::ValueRefusal),
            member: Some(Some(KdfIdentifier::Kmac256)),
            domain_profile: Some(Some(KdfDomainProfile::SidecarWrappingMask)),
            stage_key: Some(Some(stage_key)),
            expected_slot: Some(KdfInputSlot::DerivationContext),
            mismatch: Some(KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                capsule_form: None,
            }),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        },
    ));

    // Act
    let actual_err = kdf
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(plan_params),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::MultiUseSecret(key)),
                        secondary_key: Some(None),
                        derivation_context: Some(KdfContextInput::SidecarParameterSetGroup(
                            build_sidecar_parameter_set_group_context(
                                SidecarParameterSetGroupContextOverrides {
                                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                                    wrap_suite: Some(
                                        SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                                    ),
                                    ..Default::default()
                                },
                            ),
                        )),
                    },
                )))),
            }),
        )
        .expect_err("Kmac256 refuses Blake3KeyedClassical sidecar wrap suite");

    // Assert
    assert_eq!(actual_err, expected_err);
    assert!(actual_err.into_unconsumed_inputs().is_empty());
} // derive_refuses_classical_sidecar_wrap_suite_before_decode
