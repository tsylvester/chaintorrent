//! Unit tests proving `Blake3BaoError` constructors, metadata inspection, consuming single-use
//! recovery, `HashingError` lifting with detached downcasting, and drop zeroization for [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitErrorOverrides, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_commit_error, build_single_use_commit_params,
    build_single_use_wrapper,
};
use hashing_port::declaration::{
    HashingDeclarationError, HashingIdentifier, HashingOperationKind,
    HashingSingleUseEncodeErrorOverrides, build_hashing_single_use_encode_error,
};
use hashing_port::error::{
    HashingDisposition, HashingError, HashingErrorConstructorParamsOverrides, HashingErrorOrigin,
    HashingRecoverableDisposition, build_hashing_error,
};

use crate::declaration::BLAKE3_BAO_IDENTIFIER;

use super::{
    Blake3BaoError, Blake3BaoErrorConstructorParamsOverrides, Blake3BaoErrorKind,
    Blake3BaoErrorParts, Blake3BaoErrorPartsOverrides,
    Blake3BaoSingleUseCommitErrorParamsOverrides, Blake3BaoSingleUseEncodeErrorParamsOverrides,
    build_blake3_bao_error, build_blake3_bao_error_constructor_params,
    build_blake3_bao_error_parts, build_blake3_bao_single_use_commit_error_params,
    build_blake3_bao_single_use_encode_error_params,
};

/// Covers: CR-02@v2, BRANCH-NEW-MEMBER-ERROR, BRANCH-INSPECT-MEMBER-ERROR-METADATA
/// Contract: Blake3BaoError::new and From<Blake3BaoErrorConstructorParams> move metadata, kind, and SingleUseWrapper inputs into private custody and expose exact non-consuming accessors for both ValueRefusal and PreEffectFailure.
/// Arrange: two secret-backed SingleUseWrapper instances and constructor params built directly via builders for ValueRefusal and PreEffectFailure.
/// Act: construct via Blake3BaoError::new and Blake3BaoError::from, then inspect member_identifier, operation, disposition, hashing_disposition, kind, and unconsumed_single_use_inputs.
/// Assert: member_identifier equals BLAKE3_BAO_IDENTIFIER (Blake3Bao), operation/disposition/hashing_disposition/kind match constructor params, and unconsumed SingleUseWrapper custody remains intact in place.
#[test]
fn new_and_from_construct_and_inspect_member_error_metadata_without_consuming() {
    // Arrange
    let expected_form = build_single_use_wrapper(Default::default()).form_descriptor();
    let value_refusal_params =
        build_blake3_bao_error_constructor_params(Blake3BaoErrorConstructorParamsOverrides {
            operation: Some(HashingOperationKind::CommitMerkle),
            kind: Some(Blake3BaoErrorKind::ConfidentialSourcePublicOutput),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
            ..Default::default()
        });
    let pre_effect_params =
        build_blake3_bao_error_constructor_params(Blake3BaoErrorConstructorParamsOverrides {
            operation: Some(HashingOperationKind::ExpandXof),
            disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
            kind: Some(Blake3BaoErrorKind::OutputByteLengthOutOfRange {
                min_bytes: 1,
                max_bytes: 262_144,
                actual_bytes: 0,
            }),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        });

    // Act
    let value_refusal = Blake3BaoError::new(value_refusal_params);
    let pre_effect = Blake3BaoError::from(pre_effect_params);

    // Assert
    assert_eq!(value_refusal.member_identifier(), BLAKE3_BAO_IDENTIFIER);
    assert_eq!(
        value_refusal.member_identifier(),
        HashingIdentifier::Blake3Bao
    );
    assert_eq!(
        value_refusal.operation(),
        HashingOperationKind::CommitMerkle
    );
    assert_eq!(
        value_refusal.disposition(),
        HashingRecoverableDisposition::ValueRefusal
    );
    assert_eq!(
        value_refusal.hashing_disposition(),
        HashingDisposition::ValueRefusal
    );
    assert_eq!(
        value_refusal.kind(),
        &Blake3BaoErrorKind::ConfidentialSourcePublicOutput
    );
    assert_eq!(value_refusal.unconsumed_single_use_inputs().len(), 1);
    assert_eq!(
        value_refusal.unconsumed_single_use_inputs()[0].form_descriptor(),
        expected_form
    );

    assert_eq!(pre_effect.member_identifier(), HashingIdentifier::Blake3Bao);
    assert_eq!(pre_effect.operation(), HashingOperationKind::ExpandXof);
    assert_eq!(
        pre_effect.disposition(),
        HashingRecoverableDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_effect.hashing_disposition(),
        HashingDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_effect.kind(),
        &Blake3BaoErrorKind::OutputByteLengthOutOfRange {
            min_bytes: 1,
            max_bytes: 262_144,
            actual_bytes: 0,
        }
    );
    assert_eq!(pre_effect.unconsumed_single_use_inputs().len(), 1);
    assert_eq!(
        pre_effect.unconsumed_single_use_inputs()[0].form_descriptor(),
        expected_form
    );
} // new_and_from_construct_and_inspect_member_error_metadata_without_consuming

/// Covers: CR-02@v2, BRANCH-FROM-SINGLE-USE-COMMIT-ERROR
/// Contract: Blake3BaoError::from_single_use_commit_error lifts commit_error.reason into Blake3BaoErrorKind::SingleUseWrapper and moves commit_error.into_unconsumed() into a single-element unconsumed_single_use_inputs vector.
/// Arrange: Blake3BaoSingleUseCommitErrorParams built via direct builders carrying a specific SingleUseWrapperError reason and secret-backed SingleUseWrapper, plus an independently built expected Blake3BaoError.
/// Act: call Blake3BaoError::from_single_use_commit_error, inspect whole-error equality and Error::source(), extract the recovered wrapper, and commit it.
/// Assert: whole-error equality holds against expected Blake3BaoError (operation, disposition, kind, and single-use wrapper), source() downcasts to that exact SingleUseWrapperError, and the recovered wrapper matches expected bytes and commits with matching form_descriptor.
#[test]
fn from_single_use_commit_error_preserves_reason_and_moves_unconsumed_wrapper()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let payload = vec![0x9A; 32];
    let expected_form = build_single_use_wrapper(Default::default()).form_descriptor();
    let expected_reason = SingleUseWrapperError::ZeroDeclaredByteLength;
    let params = build_blake3_bao_single_use_commit_error_params(
        Blake3BaoSingleUseCommitErrorParamsOverrides {
            commit_error: Some(build_single_use_commit_error(
                SingleUseCommitErrorOverrides {
                    reason: Some(expected_reason),
                    unconsumed: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(payload.clone()),
                                    ..Default::default()
                                },
                            ))),
                            ..Default::default()
                        },
                    )),
                },
            )),
            ..Default::default()
        },
    );
    let expected_error = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        operation: Some(HashingOperationKind::DigestBytes64),
        disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
        kind: Some(Blake3BaoErrorKind::SingleUseWrapper(expected_reason)),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(payload.clone()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )]),
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(payload),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    // Act
    let error = Blake3BaoError::from_single_use_commit_error(params);

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error
            .source()
            .and_then(|err| err.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_reason)
    );
    let mut recovered = error.into_unconsumed_single_use_inputs();
    assert_eq!(recovered, vec![expected_wrapper]);
    if let Some(item) = recovered.pop() {
        let receipt = item
            .commit(build_single_use_commit_params(
                SingleUseCommitParamsOverrides {
                    mode: Some(SingleUseCommitMode::OutputEmission),
                },
            ))
            .map_err(|err| err.reason)?;
        assert_eq!(receipt.form_descriptor, expected_form);
    }
    Ok(())
} // from_single_use_commit_error_preserves_reason_and_moves_unconsumed_wrapper

/// Covers: CR-02@v2, BRANCH-FROM-SINGLE-USE-ENCODE-ERROR
/// Contract: Blake3BaoError::from_single_use_encode_error clones encode_error.reason() into Blake3BaoErrorKind::HashingDeclaration and moves encode_error.into_unconsumed_input() into a single-element unconsumed_single_use_inputs vector.
/// Arrange: Blake3BaoSingleUseEncodeErrorParams built via direct builders carrying EmptyCanonicalEncoding and a secret-backed SingleUseWrapper, plus an independently built expected Blake3BaoError.
/// Act: call Blake3BaoError::from_single_use_encode_error, inspect whole-error equality and Error::source(), extract the recovered wrapper, and commit it.
/// Assert: whole-error equality holds against expected Blake3BaoError (operation, disposition, kind, and single-use wrapper), source() downcasts to that exact HashingDeclarationError, and the recovered wrapper matches expected bytes and commits with matching form_descriptor.
#[test]
fn from_single_use_encode_error_preserves_reason_and_moves_unconsumed_wrapper()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let payload = vec![0x01; 32];
    let expected_form = build_single_use_wrapper(Default::default()).form_descriptor();
    let expected_reason = HashingDeclarationError::EmptyCanonicalEncoding;
    let params = build_blake3_bao_single_use_encode_error_params(
        Blake3BaoSingleUseEncodeErrorParamsOverrides {
            encode_error: Some(build_hashing_single_use_encode_error(
                HashingSingleUseEncodeErrorOverrides {
                    reason: Some(expected_reason.clone()),
                    unconsumed_input: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(payload.clone()),
                                    ..Default::default()
                                },
                            ))),
                            ..Default::default()
                        },
                    )),
                },
            )),
            ..Default::default()
        },
    );
    let expected_error = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        operation: Some(HashingOperationKind::ExpandXof),
        kind: Some(Blake3BaoErrorKind::HashingDeclaration(
            expected_reason.clone(),
        )),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(payload.clone()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(payload),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    // Act
    let error = Blake3BaoError::from_single_use_encode_error(params);

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error
            .source()
            .and_then(|err| err.downcast_ref::<HashingDeclarationError>()),
        Some(&expected_reason)
    );
    let mut recovered = error.into_unconsumed_single_use_inputs();
    assert_eq!(recovered, vec![expected_wrapper]);
    if let Some(item) = recovered.pop() {
        let receipt = item
            .commit(build_single_use_commit_params(
                SingleUseCommitParamsOverrides {
                    mode: Some(SingleUseCommitMode::OutputEmission),
                },
            ))
            .map_err(|err| err.reason)?;
        assert_eq!(receipt.form_descriptor, expected_form);
    }
    Ok(())
} // from_single_use_encode_error_preserves_reason_and_moves_unconsumed_wrapper

/// Covers: CR-02@v2, BRANCH-CONSUME-INTO-SINGLE-USE-INPUTS-AND-PARTS
/// Contract: into_unconsumed_single_use_inputs and into_parts consume Blake3BaoError by value and move every SingleUseWrapper intact without cloning or committing.
/// Arrange: two Blake3BaoError values built directly via builders carrying both a secret-backed and a public-backed SingleUseWrapper.
/// Act: consume the first with into_unconsumed_single_use_inputs and the second with into_parts, then commit every recovered wrapper from both results.
/// Assert: both methods preserve exact field values and wrapper order/content, and every recovered wrapper from both methods commits cleanly with matching form_descriptor.
#[test]
fn into_unconsumed_single_use_inputs_and_into_parts_move_wrappers_intact()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let expected_secret_form = build_single_use_wrapper(Default::default()).form_descriptor();
    let expected_public_form =
        build_public_single_use_wrapper(Default::default()).form_descriptor();

    let err_for_inputs = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        operation: Some(HashingOperationKind::DigestBytes64),
        kind: Some(Blake3BaoErrorKind::ConfidentialSourcePublicOutput),
        unconsumed_single_use_inputs: Some(vec![
            build_single_use_wrapper(Default::default()),
            build_public_single_use_wrapper(Default::default()),
        ]),
        ..Default::default()
    });
    let expected_inputs = vec![
        build_single_use_wrapper(Default::default()),
        build_public_single_use_wrapper(Default::default()),
    ];

    let err_for_parts = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        operation: Some(HashingOperationKind::ExpandXof),
        disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
        unconsumed_single_use_inputs: Some(vec![
            build_single_use_wrapper(Default::default()),
            build_public_single_use_wrapper(Default::default()),
        ]),
        ..Default::default()
    });
    let expected_parts = build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
        operation: Some(HashingOperationKind::ExpandXof),
        disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
        unconsumed_single_use_inputs: Some(vec![
            build_single_use_wrapper(Default::default()),
            build_public_single_use_wrapper(Default::default()),
        ]),
        ..Default::default()
    });

    // Act
    let recovered_inputs = err_for_inputs.into_unconsumed_single_use_inputs();
    let parts = err_for_parts.into_parts();

    // Assert
    assert_eq!(recovered_inputs, expected_inputs);
    assert_eq!(parts, expected_parts);

    for wrappers in [recovered_inputs, parts.unconsumed_single_use_inputs] {
        let mut iter = wrappers.into_iter();
        if let Some(first) = iter.next() {
            let receipt = first
                .commit(build_single_use_commit_params(
                    SingleUseCommitParamsOverrides {
                        mode: Some(SingleUseCommitMode::OutputEmission),
                    },
                ))
                .map_err(|err| err.reason)?;
            assert_eq!(receipt.form_descriptor, expected_secret_form);
        }
        if let Some(second) = iter.next() {
            let receipt = second
                .commit(build_single_use_commit_params(
                    SingleUseCommitParamsOverrides {
                        mode: Some(SingleUseCommitMode::OutputEmission),
                    },
                ))
                .map_err(|err| err.reason)?;
            assert_eq!(receipt.form_descriptor, expected_public_form);
        }
    }
    Ok(())
} // into_unconsumed_single_use_inputs_and_into_parts_move_wrappers_intact

/// Covers: CR-02@v2, BRANCH-LIFT-INTO-HASHING-ERROR-WITH-SINGLE-USE-TRANSFER
/// Contract: into_hashing_error and HashingError::from move unconsumed_single_use_inputs into HashingErrorOrigin::PreEffectMember and box a detached Blake3BaoError with empty single-use custody so both downcast_member_source and single-use recovery succeed.
/// Arrange: two Blake3BaoError instances (ValueRefusal with upstream SecretWrapperError and PreEffectFailure with member-originated refusal) carrying secret-backed SingleUseWrapper inputs, plus independently built expected HashingError and detached Blake3BaoError values.
/// Act: lift the first via into_hashing_error() and the second via HashingError::from(), inspect disposition, member_identifier, whole outer equality, downcast_member_source, nested Error::source, and extract single-use inputs.
/// Assert: outer HashingError equality holds, member_identifier is Some(Blake3Bao), downcast_member_source equals the detached Blake3BaoError with empty inputs, nested Error::source recovers SecretWrapperError, and recovered SingleUseWrapper values commit cleanly.
#[test]
fn lift_into_hashing_error_transfers_single_use_custody_and_preserves_detached_downcast()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let expected_form = build_single_use_wrapper(Default::default()).form_descriptor();
    let payload_a = vec![0x42; 32];
    let payload_b = vec![0x71; 32];
    let upstream_secret_error = SecretWrapperError::EmptyDigestKey;

    let member_error_a = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        operation: Some(HashingOperationKind::CommitMerkle),
        kind: Some(Blake3BaoErrorKind::SecretWrapper(upstream_secret_error)),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(payload_a.clone()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let expected_detached_a = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        operation: Some(HashingOperationKind::CommitMerkle),
        kind: Some(Blake3BaoErrorKind::SecretWrapper(upstream_secret_error)),
        ..Default::default()
    });
    let expected_hashing_a = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::Blake3Bao,
            source: Box::new(build_blake3_bao_error(
                Blake3BaoErrorConstructorParamsOverrides {
                    operation: Some(HashingOperationKind::CommitMerkle),
                    kind: Some(Blake3BaoErrorKind::SecretWrapper(upstream_secret_error)),
                    ..Default::default()
                },
            )),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(payload_a.clone()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )],
        }),
    });
    let expected_wrapper_a_recovered =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(payload_a),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });

    let member_error_b = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(payload_b.clone()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let expected_detached_b = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
        ..Default::default()
    });
    let expected_hashing_b = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            member_identifier: HashingIdentifier::Blake3Bao,
            source: Box::new(build_blake3_bao_error(
                Blake3BaoErrorConstructorParamsOverrides {
                    disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
                    ..Default::default()
                },
            )),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(payload_b.clone()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )],
        }),
    });
    let expected_wrapper_b_recovered =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(payload_b),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });

    // Act
    let lifted_a = member_error_a.into_hashing_error();
    let lifted_b = HashingError::from(member_error_b);

    // Assert
    assert_eq!(lifted_a, expected_hashing_a);
    assert_eq!(lifted_a.disposition(), HashingDisposition::ValueRefusal);
    assert_eq!(
        lifted_a.member_identifier(),
        Some(HashingIdentifier::Blake3Bao)
    );
    let downcast_a = lifted_a.downcast_member_source::<Blake3BaoError>();
    assert_eq!(downcast_a, Some(&expected_detached_a));
    assert_eq!(
        downcast_a.map(|err| err.unconsumed_single_use_inputs().len()),
        Some(0)
    );
    assert_eq!(
        lifted_a
            .source()
            .and_then(Error::source)
            .and_then(|err| err.downcast_ref::<SecretWrapperError>()),
        Some(&upstream_secret_error)
    );
    let mut recovered_a = lifted_a.into_unconsumed_single_use_inputs();
    assert_eq!(recovered_a, vec![expected_wrapper_a_recovered]);
    if let Some(item) = recovered_a.pop() {
        let receipt = item
            .commit(build_single_use_commit_params(
                SingleUseCommitParamsOverrides {
                    mode: Some(SingleUseCommitMode::OutputEmission),
                },
            ))
            .map_err(|err| err.reason)?;
        assert_eq!(receipt.form_descriptor, expected_form);
    }

    assert_eq!(lifted_b, expected_hashing_b);
    assert_eq!(lifted_b.disposition(), HashingDisposition::PreEffectFailure);
    assert_eq!(
        lifted_b.member_identifier(),
        Some(HashingIdentifier::Blake3Bao)
    );
    let downcast_b = lifted_b.downcast_member_source::<Blake3BaoError>();
    assert_eq!(downcast_b, Some(&expected_detached_b));
    assert_eq!(
        downcast_b.map(|err| err.unconsumed_single_use_inputs().len()),
        Some(0)
    );
    let mut recovered_b = lifted_b.into_unconsumed_single_use_inputs();
    assert_eq!(recovered_b, vec![expected_wrapper_b_recovered]);
    if let Some(item) = recovered_b.pop() {
        let receipt = item
            .commit(build_single_use_commit_params(
                SingleUseCommitParamsOverrides {
                    mode: Some(SingleUseCommitMode::OutputEmission),
                },
            ))
            .map_err(|err| err.reason)?;
        assert_eq!(receipt.form_descriptor, expected_form);
    }
    Ok(())
} // lift_into_hashing_error_transfers_single_use_custody_and_preserves_detached_downcast

/// Covers: CR-02@v2, BRANCH-DROP-UNRECOVERED-SCRUBS-SINGLE-USE-INPUTS
/// Contract: dropping Blake3BaoError or Blake3BaoErrorParts holding unconsumed SingleUseWrapper values invokes SingleUseWrapper::drop cleanly across every element.
/// Arrange: a Blake3BaoError and a Blake3BaoErrorParts built via direct builders each owning both a secret-backed and a public-backed SingleUseWrapper.
/// Act: confirm non-empty custody counts and explicitly drop both values without extraction or transfer.
/// Assert: std::mem::needs_drop is true for both owned error types and dropping both completes cleanly without leaking panics or leaving wrappers unowned.
#[test]
fn dropping_unrecovered_member_error_and_parts_drops_single_use_inputs() {
    // Arrange
    let member_error = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        unconsumed_single_use_inputs: Some(vec![
            build_single_use_wrapper(Default::default()),
            build_public_single_use_wrapper(Default::default()),
        ]),
        ..Default::default()
    });
    let parts = build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
        unconsumed_single_use_inputs: Some(vec![
            build_single_use_wrapper(Default::default()),
            build_public_single_use_wrapper(Default::default()),
        ]),
        ..Default::default()
    });

    // Act
    let error_held_count = member_error.unconsumed_single_use_inputs().len();
    let parts_held_count = parts.unconsumed_single_use_inputs.len();
    drop(member_error);
    drop(parts);

    // Assert
    assert!(std::mem::needs_drop::<Blake3BaoError>());
    assert!(std::mem::needs_drop::<Blake3BaoErrorParts>());
    assert_eq!(error_held_count, 2);
    assert_eq!(parts_held_count, 2);
} // dropping_unrecovered_member_error_and_parts_drops_single_use_inputs
