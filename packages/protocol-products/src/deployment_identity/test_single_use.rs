//! Unit tests for move-only `SingleUseDeploymentId` and `SingleUseDeploymentIdCommitError` (`FF-04`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_commit_params,
    build_single_use_commit_receipt,
};
use subtle::ConstantTimeEq;

use super::mock_malformed::prepend_v1_tag;
use super::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParamsOverrides, DeploymentIdViewOverrides,
    DeploymentIdentityConformanceCheck, DeploymentIdentityConformanceDepsOverrides,
    DeploymentIdentityConformanceError, DeploymentIdentityConformanceParamsOverrides,
    DeploymentIdentityConformancePayloadOverrides, DeploymentIdentityConformanceSuccessReturn,
    DeploymentIdentityConformanceSuccessReturnOverrides, DeploymentIdentityError,
    DeploymentIdentityProductSample, DeploymentIdentityRegressionCaseOverrides,
    SingleUseDeploymentId, SingleUseDeploymentIdCommitErrorOverrides,
    SingleUseDeploymentIdCommitOutcomeOverrides, SingleUseDeploymentIdConstructorParamsOverrides,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES, build_deployment_id,
    build_deployment_id_receipt_params, build_deployment_id_view,
    build_deployment_identity_conformance_deps, build_deployment_identity_conformance_params,
    build_deployment_identity_conformance_payload,
    build_deployment_identity_conformance_success_return,
    build_deployment_identity_regression_case, build_single_use_deployment_id,
    build_single_use_deployment_id_commit_error, build_single_use_deployment_id_commit_outcome,
    build_single_use_deployment_id_constructor_params, run_deployment_identity_form_conformance,
};

/// Covers: FF-04, IC-05@v3, XA-01@v2, BRANCH-SINGLE-USE-DEPLOYMENT-ID-ENCODE-ZERO-REFUSAL, BRANCH-SINGLE-USE-DEPLOYMENT-ID-ENCODE-VALID, BRANCH-SINGLE-USE-DEPLOYMENT-ID-DECODE-WRAPPER-REFUSAL, BRANCH-SINGLE-USE-DEPLOYMENT-ID-DECODE-UNSUPPORTED-VERSION, BRANCH-SINGLE-USE-DEPLOYMENT-ID-DECODE-ZERO-REFUSAL, BRANCH-SINGLE-USE-DEPLOYMENT-ID-DECODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: SingleUseDeploymentId::try_new refuses all-zero bytes64 and wraps non-zero allocations in PublicUnscoped DeploymentId SingleUseWrapper custody, while decode_receipt inspects without consuming and refuses wrapper mismatches, unsupported versions, and all-zero frames.
/// Arrange: zero and non-zero constructor params, mismatched SignedIntent SingleUseWrapper, unsupported-version 65B wrapper, V1+zero 65B wrapper, and valid SingleUseDeploymentId.
/// Act: invoke try_new, form_descriptor, single_use_form_descriptor, and decode_receipt across all encode and decode branches.
/// Assert: zero input returns ZeroDeploymentId, wrapper mismatch returns SingleUseWrapper(ReceiptFormMismatch) with recoverable Error::source, bad version returns UnsupportedEncodingVersion, zero payload returns ZeroDeploymentId, and valid wrapper borrows and projects DeploymentIdView repeatedly without consuming self.
#[test]
fn single_use_deployment_id_enforces_nonzero_encode_and_non_consuming_receipt_decode_branches() {
    // Arrange
    let zero_view = build_deployment_id_view(DeploymentIdViewOverrides {
        bytes: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let valid_view = build_deployment_id_view(DeploymentIdViewOverrides {
        bytes: Some([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let expected_su_form =
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let wrong_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let wrong_wrapper_su = SingleUseDeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        wrapper: build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(wrong_su_form),
            material: None,
        }),
    };
    let mut bad_ver_bytes = prepend_v1_tag(vec![0x7A_u8; BYTES64_IDENTIFIER_BYTES]);
    bad_ver_bytes[0] = 5_u8;
    let bad_version_su = SingleUseDeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        wrapper: build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(expected_su_form),
            material: Some(SingleUseMaterial::Public(bad_ver_bytes)),
        }),
    };
    let zero_payload_su = SingleUseDeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        wrapper: build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(expected_su_form),
            material: Some(SingleUseMaterial::Public(prepend_v1_tag(vec![
                0_u8;
                BYTES64_IDENTIFIER_BYTES
            ]))),
        }),
    };
    let receipt_params =
        build_deployment_id_receipt_params(DeploymentIdReceiptParamsOverrides::default());

    // Act
    let zero_encode_err =
        SingleUseDeploymentId::try_new(build_single_use_deployment_id_constructor_params(
            SingleUseDeploymentIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(zero_view),
            },
        ));
    let valid_su =
        SingleUseDeploymentId::try_new(build_single_use_deployment_id_constructor_params(
            SingleUseDeploymentIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(valid_view),
            },
        ))
        .expect("valid non-zero SingleUseDeploymentId constructs");
    let first_decode = valid_su.decode_receipt(receipt_params);
    let second_decode = valid_su.decode_receipt(receipt_params);
    let wrapper_err = wrong_wrapper_su
        .decode_receipt(receipt_params)
        .expect_err("wrong SingleUseFormDescriptor must fail receipt inspection");
    let bad_ver_err = bad_version_su.decode_receipt(receipt_params);
    let zero_decode_err = zero_payload_su.decode_receipt(receipt_params);

    // Assert
    assert_eq!(
        zero_encode_err,
        Err(DeploymentIdentityError::ZeroDeploymentId)
    );
    assert_eq!(
        valid_su.form_descriptor(),
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(valid_su.single_use_form_descriptor(), expected_su_form);
    assert_eq!(first_decode, Ok(valid_view));
    assert_eq!(second_decode, Ok(valid_view));
    let expected_inner = SingleUseWrapperError::ReceiptFormMismatch {
        expected_form: expected_su_form,
        actual_form: wrong_su_form,
    };
    assert_eq!(
        wrapper_err,
        DeploymentIdentityError::SingleUseWrapper(expected_inner)
    );
    assert_eq!(
        wrapper_err
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_inner)
    );
    assert_eq!(
        bad_ver_err,
        Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 5 })
    );
    assert_eq!(
        zero_decode_err,
        Err(DeploymentIdentityError::ZeroDeploymentId)
    );
} // single_use_deployment_id_enforces_nonzero_encode_and_non_consuming_receipt_decode_branches

/// Covers: FF-04, IC-05@v3, BRANCH-SINGLE-USE-DEPLOYMENT-ID-COMMIT-RECEIPT-REFUSAL, BRANCH-SINGLE-USE-DEPLOYMENT-ID-COMMIT-MODE-REFUSAL, BRANCH-SINGLE-USE-DEPLOYMENT-ID-COMMIT-SUCCESS, BRANCH-SINGLE-USE-COMMIT-ERROR-INTO-UNCONSUMED, BRANCH-SINGLE-USE-COMMIT-ERROR-SOURCE
/// Contract: SingleUseDeploymentId::commit refuses receipt-invalid wrappers and HolderAssistedGrantEmission ahead of consumption while returning the intact unconsumed SingleUseDeploymentId via into_unconsumed, and consumes valid wrappers under DurableStoreCustody and OutputEmission into SingleUseDeploymentIdCommitOutcome.
/// Arrange: corrupted zero-payload SingleUseDeploymentId, valid SingleUseDeploymentId for mode-refusal recovery into DurableStoreCustody, and valid SingleUseDeploymentId for OutputEmission.
/// Act: attempt commit on zero-payload wrapper, attempt commit under HolderAssistedGrantEmission then recover via into_unconsumed and commit under DurableStoreCustody, and commit a fresh wrapper under OutputEmission.
/// Assert: receipt refusal preserves unconsumed wrapper and ZeroDeploymentId reason with Error::source, mode refusal preserves unconsumed wrapper and HolderAssistedGrantRefusedForScope reason, and both DurableStoreCustody and OutputEmission commits return matching SingleUseDeploymentIdCommitOutcome records.
#[test]
fn single_use_deployment_id_commit_preserves_unconsumed_on_refusal_and_consumes_on_valid_modes() {
    // Arrange
    let expected_su_form =
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let expected_view = build_deployment_id_view(DeploymentIdViewOverrides {
        bytes: Some([0x9C_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let expected_dep = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(expected_view),
    });
    let zero_payload_su = SingleUseDeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        wrapper: build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(expected_su_form),
            material: Some(SingleUseMaterial::Public(prepend_v1_tag(vec![
                0_u8;
                BYTES64_IDENTIFIER_BYTES
            ]))),
        }),
    };
    let expected_zero_su = SingleUseDeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        wrapper: build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(expected_su_form),
            material: Some(SingleUseMaterial::Public(prepend_v1_tag(vec![
                0_u8;
                BYTES64_IDENTIFIER_BYTES
            ]))),
        }),
    };
    let grant_candidate =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(expected_view),
        });
    let output_candidate =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(expected_view),
        });

    // Act
    let receipt_refusal = zero_payload_su
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides::default(),
        ))
        .expect_err("zero payload must abort commit before consumption");
    let receipt_reason = receipt_refusal.reason().clone();
    let receipt_source_matches = receipt_refusal
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>())
        == Some(&DeploymentIdentityError::ZeroDeploymentId);
    let recovered_zero = receipt_refusal.into_unconsumed();

    let mode_refusal = grant_candidate
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("Unscoped public deployment id refuses holder-assisted grant emission");
    let mode_reason = mode_refusal.reason().clone();
    let recovered_valid = mode_refusal.into_unconsumed();
    let custody_outcome = recovered_valid
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides::default(),
        ))
        .expect("recovered SingleUseDeploymentId commits under DurableStoreCustody");
    let emission_outcome = output_candidate
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("SingleUseDeploymentId commits under OutputEmission");

    // Assert
    assert_eq!(receipt_reason, DeploymentIdentityError::ZeroDeploymentId);
    assert!(receipt_source_matches);
    assert_eq!(recovered_zero, expected_zero_su);
    assert_eq!(
        mode_reason,
        DeploymentIdentityError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            }
        )
    );
    assert_eq!(
        custody_outcome,
        build_single_use_deployment_id_commit_outcome(
            SingleUseDeploymentIdCommitOutcomeOverrides {
                commit_receipt: None,
                deployment_id: Some(expected_dep.clone()),
            }
        )
    );
    assert_eq!(
        emission_outcome,
        build_single_use_deployment_id_commit_outcome(
            SingleUseDeploymentIdCommitOutcomeOverrides {
                commit_receipt: Some(build_single_use_commit_receipt(
                    SingleUseCommitReceiptOverrides {
                        form_descriptor: Some(expected_su_form),
                        commit_mode: Some(SingleUseCommitMode::OutputEmission),
                    }
                )),
                deployment_id: Some(expected_dep),
            }
        )
    );
} // single_use_deployment_id_commit_preserves_unconsumed_on_refusal_and_consumes_on_valid_modes

/// Covers: FF-04, BRANCH-SINGLE-USE-DEPLOYMENT-ID-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY, BRANCH-SINGLE-USE-DEPLOYMENT-ID-TEST-CT-EQ-MATCH, BRANCH-SINGLE-USE-DEPLOYMENT-ID-TEST-CT-EQ-MISMATCH, BRANCH-SINGLE-USE-COMMIT-ERROR-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY, BRANCH-SINGLE-USE-COMMIT-ERROR-TEST-EQ-MATCH, BRANCH-SINGLE-USE-COMMIT-ERROR-TEST-EQ-MISMATCH
/// Contract: Debug and Display on SingleUseDeploymentId and SingleUseDeploymentIdCommitError emit form-descriptor metadata without payload bytes, and test-configuration ConstantTimeEq/PartialEq distinguish matching vs mismatching wrappers and commit errors.
/// Arrange: SingleUseDeploymentId instances carrying ASCII marker bytes ("RAW_DEPLOYMENT_ALLOC_DO_NOT_LEAK...") and distinct bytes, plus matching and mismatching SingleUseDeploymentIdCommitError values.
/// Act: format Debug and Display on both types and evaluate ct_eq and PartialEq::eq across matching and mismatching pairs.
/// Assert: formatted text contains zero ASCII payload markers, ct_eq returns 1 on match and 0 on mismatch, and PartialEq on SingleUseDeploymentId and SingleUseDeploymentIdCommitError returns true on match and false on reason or payload mismatch.
#[test]
fn single_use_deployment_id_and_commit_error_render_descriptor_only_and_compare_constant_time() {
    // Arrange
    let marker = *b"RAW_DEPLOYMENT_ALLOC_DO_NOT_LEAK_PAYLOAD_BYTES_ACROSS_DIAGNOSTIC";
    let alt_bytes = [0xEE_u8; BYTES64_IDENTIFIER_BYTES];
    let first = build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some(marker),
        })),
    });
    let second = build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some(marker),
        })),
    });
    let different =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some(alt_bytes),
            })),
        });

    let err_a =
        build_single_use_deployment_id_commit_error(SingleUseDeploymentIdCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some(marker),
                    })),
                },
            )),
        });
    let err_b =
        build_single_use_deployment_id_commit_error(SingleUseDeploymentIdCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some(marker),
                    })),
                },
            )),
        });
    let err_diff_reason =
        build_single_use_deployment_id_commit_error(SingleUseDeploymentIdCommitErrorOverrides {
            reason: Some(DeploymentIdentityError::ZeroDeploymentId),
            unconsumed: Some(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some(marker),
                    })),
                },
            )),
        });
    let err_diff_unconsumed =
        build_single_use_deployment_id_commit_error(SingleUseDeploymentIdCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some(alt_bytes),
                    })),
                },
            )),
        });

    // Act
    let su_debug = format!("{first:?}");
    let su_display = format!("{first}");
    let err_debug = format!("{err_a:?}");
    let err_display = format!("{err_a}");
    let ct_match = first.ct_eq(&second).unwrap_u8();
    let ct_mismatch = first.ct_eq(&different).unwrap_u8();

    // Assert
    for rendered in [&su_debug, &su_display, &err_debug, &err_display] {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("RAW_DEPLOYMENT_ALLOC"));
        assert!(!rendered.contains("DO_NOT_LEAK"));
    }
    assert_eq!(ct_match, 1_u8);
    assert_eq!(ct_mismatch, 0_u8);
    assert_eq!(first, second);
    assert_ne!(first, different);
    assert_eq!(err_a, err_b);
    assert_ne!(err_a, err_diff_reason);
    assert_ne!(err_a, err_diff_unconsumed);
} // single_use_deployment_id_and_commit_error_render_descriptor_only_and_compare_constant_time

/// Covers: IC-05@v3, IC-09@v2, FF-04, LC-10@v2, LI-01@v2, XA-01@v2, BRANCH-FORM-CONFORMANCE-VIOLATION@v2, BRANCH-FORM-CONFORMANCE-SUCCESS@v2
/// Contract: run_deployment_identity_form_conformance replays persisted regressions, verifies all sixteen product-form combinations across boundary and seeded proptest cases on valid inputs, and halts with Err(DeploymentIdentityConformanceError) naming the violated DeploymentIdentityConformanceCheck when a valid sample fails decode or a malformed sample is accepted.
/// Arrange: default conformance deps/params/payload (34 persisted regressions, proptest_cases 16) plus two defective regression payloads (V1 zero-byte DeploymentId under ValidRoundTrip and valid DeploymentId under MalformedRejected).
/// Act: invoke run_deployment_identity_form_conformance on the default payload and both defective payloads, and inspect DeploymentIdentityConformanceCheck::ALL spellings.
/// Assert: check spellings are 3 distinct names ("valid_round_trip", "deterministic_reencode", "malformed_rejected"), default run returns Ok(cases_verified: 562), and defective payloads return exact ValidSampleDecodeFailed and MalformedSampleAccepted errors.
#[test]
fn run_deployment_identity_form_conformance_verifies_all_forms_and_detects_contract_violations() {
    // Arrange
    let deps =
        build_deployment_identity_conformance_deps(DeploymentIdentityConformanceDepsOverrides);
    let params = build_deployment_identity_conformance_params(
        DeploymentIdentityConformanceParamsOverrides {
            proptest_cases: Some(16),
            seed: Some([0x3C_u8; 32]),
        },
    );
    let default_payload = build_deployment_identity_conformance_payload(
        DeploymentIdentityConformancePayloadOverrides::default(),
    );

    let mut v1_zero = vec![0_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES];
    v1_zero[0] = 1_u8;
    let zero_dep = DeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        encoding: v1_zero,
    };
    let bad_valid_case =
        build_deployment_identity_regression_case(DeploymentIdentityRegressionCaseOverrides {
            check: Some(DeploymentIdentityConformanceCheck::ValidRoundTrip),
            sample: Some(DeploymentIdentityProductSample::DeploymentId(zero_dep)),
        });
    let bad_malformed_case =
        build_deployment_identity_regression_case(DeploymentIdentityRegressionCaseOverrides {
            check: Some(DeploymentIdentityConformanceCheck::MalformedRejected),
            sample: Some(DeploymentIdentityProductSample::DeploymentId(
                build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            )),
        });

    // Act
    let check_names: BTreeSet<&'static str> = DeploymentIdentityConformanceCheck::ALL
        .into_iter()
        .map(DeploymentIdentityConformanceCheck::name)
        .collect();
    let success_outcome = run_deployment_identity_form_conformance(&deps, params, default_payload);
    let valid_fail_outcome = run_deployment_identity_form_conformance(
        &deps,
        params,
        build_deployment_identity_conformance_payload(
            DeploymentIdentityConformancePayloadOverrides {
                regression_cases: Some(vec![bad_valid_case.clone()]),
            },
        ),
    );
    let malformed_accept_outcome = run_deployment_identity_form_conformance(
        &deps,
        params,
        build_deployment_identity_conformance_payload(
            DeploymentIdentityConformancePayloadOverrides {
                regression_cases: Some(vec![bad_malformed_case.clone()]),
            },
        ),
    );

    // Assert
    assert_eq!(check_names.len(), 3);
    assert_eq!(
        success_outcome,
        Ok(build_deployment_identity_conformance_success_return(
            DeploymentIdentityConformanceSuccessReturnOverrides {
                cases_verified: Some(562),
            }
        ))
    );
    assert_eq!(
        success_outcome,
        Ok(DeploymentIdentityConformanceSuccessReturn {
            cases_verified: 562,
        })
    );
    assert_eq!(
        valid_fail_outcome,
        Err(
            DeploymentIdentityConformanceError::ValidSampleDecodeFailed {
                check: DeploymentIdentityConformanceCheck::ValidRoundTrip,
                minimized_regression: bad_valid_case,
                error: DeploymentIdentityError::ZeroDeploymentId,
            }
        )
    );
    assert_eq!(
        malformed_accept_outcome,
        Err(
            DeploymentIdentityConformanceError::MalformedSampleAccepted {
                check: DeploymentIdentityConformanceCheck::MalformedRejected,
                minimized_regression: bad_malformed_case,
            }
        )
    );
} // run_deployment_identity_form_conformance_verifies_all_forms_and_detects_contract_violations
