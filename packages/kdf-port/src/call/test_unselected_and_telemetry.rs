//! Unit tests for `call_kdf` unselected-identifier refusal with single-use input recovery.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{KDF_OUTPUT_256_BYTES, KdfIdentifier};
use crate::error::{
    KdfError, KdfUnconsumedInputs, KdfUnconsumedInputsOverrides, KdfUnconsumedKeyInput,
    KdfUnselectedIdentifierErrorParamsOverrides, build_kdf_unconsumed_inputs,
    build_kdf_unselected_identifier_error_params,
};
use crate::port::{
    KdfInputOverrides, KdfInvocationEnvelope, KdfKeyInput, KdfPayloadOverrides, build_kdf_input,
    build_kdf_payload,
};

use super::test::ReferenceTestKdfPort;
use super::{
    KdfCallDepsOverrides, KdfCallParamsOverrides, KdfMemberMap, build_kdf_call_deps,
    build_kdf_call_params, call_kdf,
};

/// Covers: CR-05@v3, CR-11@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVERING-SINGLE-USE-INPUTS@v3
/// Contract: when params.identifier is absent from deps.members across Fresh payloads (carrying 0 or 2 single-use key inputs) or ResumeByKey, call_kdf returns KdfError::unselected_identifier recovering all single-use inputs by move.
/// Arrange: KdfCallDeps containing only Kmac256, KdfCallParams selecting unselected Blake3Keyed, and three payloads (Fresh with 2 single-use keys holding sentinel bytes, Fresh with 0 single-use keys, and ResumeByKey).
/// Act: invoke call_kdf for the 2-single-use, 0-single-use, and ResumeByKey payloads.
/// Assert: each call matches whole expected KdfError::unselected_identifier and recovers exact 2 / 0 / 0 single-use inputs via constant-time KdfUnconsumedInputs equality.
#[test]
fn call_kdf_unselected_identifier_recovers_single_use_inputs() {
    // Arrange
    let mut members: KdfMemberMap = BTreeMap::new();
    members.insert(
        KdfIdentifier::Kmac256,
        Arc::new(ReferenceTestKdfPort::canonical(KdfIdentifier::Kmac256)),
    );
    let deps = build_kdf_call_deps(members, KdfCallDepsOverrides);
    let params = build_kdf_call_params(KdfCallParamsOverrides {
        identifier: Some(KdfIdentifier::Blake3Keyed),
        plan_params: None,
    });
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([0xAB_u8; 32]),
        stage_identity_digest: Some([0xCD_u8; 64]),
        issued_at_unix_millis: None,
    });
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: KDF_OUTPUT_256_BYTES,
    };
    let su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let primary_sentinel = b"SENTINEL_PRIMARY_UNSELECTED_32B!";
    let secondary_sentinel = b"SENTINEL_SECOND_UNSELECTED_32BY!";
    let two_su_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
            KdfInputOverrides {
                primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(primary_sentinel.to_vec()),
                            },
                        ))),
                    },
                ))),
                secondary_key: Some(Some(KdfKeyInput::SingleUseSecret(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secondary_sentinel.to_vec()),
                            },
                        ))),
                    }),
                ))),
                derivation_context: None,
            },
        )))),
    });
    let expected_two_su = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(primary_sentinel.to_vec()),
                    },
                ))),
            }),
        ))),
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(secondary_sentinel.to_vec()),
                    },
                ))),
            }),
        ))),
    });
    let expected_two_su_err = KdfError::unselected_identifier(
        build_kdf_unselected_identifier_error_params(KdfUnselectedIdentifierErrorParamsOverrides {
            stage_key: Some(Some(stage_key)),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(primary_sentinel.to_vec()),
                            },
                        ))),
                    }),
                ))),
                secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secondary_sentinel.to_vec()),
                            },
                        ))),
                    }),
                ))),
            })),
            ..KdfUnselectedIdentifierErrorParamsOverrides::default()
        }),
    );
    let zero_su_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: None,
    });
    let resume_payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::ResumeByKey),
    });
    let expected_zero_su_err = KdfError::unselected_identifier(
        build_kdf_unselected_identifier_error_params(KdfUnselectedIdentifierErrorParamsOverrides {
            stage_key: Some(Some(stage_key)),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..KdfUnselectedIdentifierErrorParamsOverrides::default()
        }),
    );
    let expected_resume_err = KdfError::unselected_identifier(
        build_kdf_unselected_identifier_error_params(KdfUnselectedIdentifierErrorParamsOverrides {
            stage_key: Some(Some(stage_key)),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            ..KdfUnselectedIdentifierErrorParamsOverrides::default()
        }),
    );
    // Act
    let two_su_result = call_kdf(&deps, params.clone(), two_su_payload);
    let zero_su_result = call_kdf(&deps, params.clone(), zero_su_payload);
    let resume_result = call_kdf(&deps, params, resume_payload);

    // Assert
    assert_eq!(two_su_result, Err(expected_two_su_err));
    if let Err(err) = two_su_result {
        assert_eq!(err.into_unconsumed_inputs(), expected_two_su);
    }
    assert_eq!(zero_su_result, Err(expected_zero_su_err));
    if let Err(err) = zero_su_result {
        assert_eq!(err.into_unconsumed_inputs(), KdfUnconsumedInputs::empty());
    }
    assert_eq!(resume_result, Err(expected_resume_err));
    if let Err(err) = resume_result {
        assert_eq!(err.into_unconsumed_inputs(), KdfUnconsumedInputs::empty());
    }
} // call_kdf_unselected_identifier_recovers_single_use_inputs
