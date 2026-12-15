//! Unit tests for [`ReleaseCompatibilitySetProduct`] form encoder, descriptor reader, receipt-decoder conformance check, and `IC-09@v2` release-admission methods.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::mock::{default_statement_view_for_form_and_chain, make_suite_id_with_fill};
use super::mock_malformed::{
    decode_v1_raw_evm_fields, encode_v1_raw_evm_fields, pack_raw_release_bundle,
    pack_raw_release_entry, prepend_encoding_version,
};
use super::{
    AdmitCompatibilityStatementParamsOverrides, AdmitDeploymentHashCardParamsOverrides,
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementView,
    CompatibilitySuiteEncodingVersion, CompatibilitySuiteError,
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    DeploymentHashCardViewOverrides, MAX_RELEASE_ADMITTED_SUITES,
    PurePostQuantumCompatibilityStatementViewOverrides,
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    ReleaseCompatibilitySetProduct, ReleaseCompatibilitySetReceiptParamsOverrides,
    ReleaseCompatibilitySetViewOverrides, SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier,
    build_admit_compatibility_statement_params, build_admit_deployment_hash_card_params,
    build_compatibility_statement_common_context, build_compatibility_statement_product,
    build_deployment_hash_card_product, build_deployment_hash_card_view,
    build_pure_post_quantum_compatibility_statement_view,
    build_release_compatibility_set_constructor_params,
    build_release_compatibility_set_receipt_params, build_release_compatibility_set_view,
};

/// Covers: IC-09@v2, XA-01@v2, BRANCH-RELEASE-SET-ENCODE-FORM-OR-ZERO-DIGEST-REFUSAL@v2, BRANCH-RELEASE-SET-ENCODE-COUNT-ORDER-OR-STAGE-COVERAGE-REFUSAL@v2, BRANCH-RELEASE-SET-ENCODE-VALID@v2, BRANCH-RELEASE-SET-DECODE-EMPTY-ENCODING, BRANCH-RELEASE-SET-DECODE-UNSUPPORTED-VERSION, BRANCH-RELEASE-SET-DECODE-FORM-OR-CODEC-REFUSAL@v2, BRANCH-RELEASE-SET-DECODE-INVARIANT-OR-SUBFRAME-REFUSAL@v2, BRANCH-RELEASE-SET-DECODE-VALID@v2, BRANCH-RELEASE-ADMIT-STATEMENT-OR-HASH-CARD-REFUSED@v2, BRANCH-RELEASE-ADMIT-STATEMENT-OR-HASH-CARD-ADMITTED@v2
/// Contract: ReleaseCompatibilitySetProduct enforces form, non-zero digest, 1..=64 ascending unique suite_ids, stage coverage, V1 leading encoding version, and canonical V1-versioned entry sub-frames across try_new and decode_receipt, and enforces exact IC-09@v2 admission on admit_statement and admit_hash_card.
/// Arrange: DualStage and PostQuantumOnly sets, empty/unsupported-version/empty-ABI/duplicate/unsorted/stage-incomplete/subframe-corrupted release candidates, and admitted, unadmitted, and suite_id-colliding statements and hash cards.
/// Act: invoke try_new, decode_receipt, admit_statement, and admit_hash_card across valid and violating inputs.
/// Assert: valid DualStage and PostQuantumOnly round-trip, every encode/decode violation returns its exact CompatibilitySuiteError variant, admitted statement/hash-card calls succeed, and unadmitted vs colliding suite_ids fail with StatementNotAdmittedByRelease vs ReleaseSetSuiteIdCollision.
#[test]
fn release_compatibility_set_encode_decode_and_ic09_admission_enforce_all_invariants() {
    // Arrange
    let pq_11_view = default_statement_view_for_form_and_chain(
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        Some(SuiteChainFormsIdentifier::ChainPq),
        Some(0x11),
    );
    let pq_11 =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: Some(pq_11_view.clone()),
        });
    let pq_11_colliding =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: Some(CompatibilityStatementView::PurePostQuantumLattice(
                build_pure_post_quantum_compatibility_statement_view(
                    PurePostQuantumCompatibilityStatementViewOverrides {
                        common: Some(build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                suite_id: Some(make_suite_id_with_fill(0x11)),
                                canonical_codec: Some(SuiteCanonicalCodecIdentifier::FieldFrame),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        )),
                    },
                ),
            )),
        });
    let classical_22 =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
            view: Some(default_statement_view_for_form_and_chain(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                Some(SuiteChainFormsIdentifier::Evm),
                Some(0x22),
            )),
        });
    let pq_99 =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: Some(default_statement_view_for_form_and_chain(
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                Some(SuiteChainFormsIdentifier::ChainPq),
                Some(0x99),
            )),
        });

    let valid_dual_params = build_release_compatibility_set_constructor_params(
        ReleaseCompatibilitySetConstructorParamsOverrides {
            form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            view: Some(build_release_compatibility_set_view(
                ReleaseCompatibilitySetViewOverrides {
                    release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                    release_set_digest: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
                    admitted_statements: Some(vec![pq_11.clone(), classical_22.clone()]),
                },
            )),
        },
    );
    let dual_set =
        ReleaseCompatibilitySetProduct::try_new(valid_dual_params.clone()).expect("dual set");

    let rel_schema = ReleaseCompatibilitySetFormDescriptor::DualStage
        .schema()
        .expect("rel schema");
    let base_fields = decode_v1_raw_evm_fields(&rel_schema, &dual_set.encoding);

    let mut dirty_subframe_fields = base_fields.clone();
    let mut dirty_entry = pack_raw_release_entry(&pq_11);
    dirty_entry.extend_from_slice(&[0_u8; 32]);
    dirty_subframe_fields[2] = FieldValue::Uint16(1);
    dirty_subframe_fields[3] = FieldValue::Bytes(pack_raw_release_bundle(vec![dirty_entry]));
    let dirty_subframe_set = ReleaseCompatibilitySetProduct {
        form_descriptor: ReleaseCompatibilitySetFormDescriptor::DualStage,
        encoding: encode_v1_raw_evm_fields(&rel_schema, dirty_subframe_fields),
    };

    let mut bad_entry_ver_fields = base_fields;
    let mut bad_ver_stmt = pq_11.clone();
    bad_ver_stmt.encoding[0] = 2_u8;
    bad_entry_ver_fields[2] = FieldValue::Uint16(1);
    bad_entry_ver_fields[3] =
        FieldValue::Bytes(pack_raw_release_bundle(vec![pack_raw_release_entry(
            &bad_ver_stmt,
        )]));
    let bad_entry_ver_set = ReleaseCompatibilitySetProduct {
        form_descriptor: ReleaseCompatibilitySetFormDescriptor::DualStage,
        encoding: encode_v1_raw_evm_fields(&rel_schema, bad_entry_ver_fields),
    };

    let empty_set = ReleaseCompatibilitySetProduct {
        form_descriptor: ReleaseCompatibilitySetFormDescriptor::DualStage,
        encoding: Vec::new(),
    };
    let bad_ver_set = ReleaseCompatibilitySetProduct {
        form_descriptor: ReleaseCompatibilitySetFormDescriptor::DualStage,
        encoding: prepend_encoding_version(0_u8, dual_set.encoding[1..].to_vec()),
    };
    let empty_abi_set = ReleaseCompatibilitySetProduct {
        form_descriptor: ReleaseCompatibilitySetFormDescriptor::DualStage,
        encoding: vec![CompatibilitySuiteEncodingVersion::V1.wire_code()],
    };

    let admitted_hc_view = build_deployment_hash_card_view(DeploymentHashCardViewOverrides {
        hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
        compatibility_statement: Some(pq_11.clone()),
        ..DeploymentHashCardViewOverrides::default()
    });
    let admitted_hc =
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
            view: Some(admitted_hc_view.clone()),
        });
    let colliding_hc =
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
            view: Some(build_deployment_hash_card_view(
                DeploymentHashCardViewOverrides {
                    hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                    compatibility_statement: Some(pq_11_colliding.clone()),
                    ..DeploymentHashCardViewOverrides::default()
                },
            )),
        });
    let unadmitted_hc =
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
            view: Some(build_deployment_hash_card_view(
                DeploymentHashCardViewOverrides {
                    hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                    compatibility_statement: Some(pq_99.clone()),
                    ..DeploymentHashCardViewOverrides::default()
                },
            )),
        });

    // Act
    let r_form_err = ReleaseCompatibilitySetProduct::try_new(
        build_release_compatibility_set_constructor_params(
            ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                view: Some(valid_dual_params.view.clone()),
            },
        ),
    );
    let r_zero_digest = ReleaseCompatibilitySetProduct::try_new(
        build_release_compatibility_set_constructor_params(
            ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                view: Some(build_release_compatibility_set_view(
                    ReleaseCompatibilitySetViewOverrides {
                        release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                        release_set_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                        admitted_statements: Some(vec![pq_11.clone()]),
                    },
                )),
            },
        ),
    );
    let r_empty_suites = ReleaseCompatibilitySetProduct::try_new(
        build_release_compatibility_set_constructor_params(
            ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                view: Some(build_release_compatibility_set_view(
                    ReleaseCompatibilitySetViewOverrides {
                        release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                        admitted_statements: Some(Vec::new()),
                        ..ReleaseCompatibilitySetViewOverrides::default()
                    },
                )),
            },
        ),
    );
    let r_dup = ReleaseCompatibilitySetProduct::try_new(
        build_release_compatibility_set_constructor_params(
            ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                view: Some(build_release_compatibility_set_view(
                    ReleaseCompatibilitySetViewOverrides {
                        release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                        admitted_statements: Some(vec![pq_11.clone(), pq_11.clone()]),
                        ..ReleaseCompatibilitySetViewOverrides::default()
                    },
                )),
            },
        ),
    );
    let r_unsorted = ReleaseCompatibilitySetProduct::try_new(
        build_release_compatibility_set_constructor_params(
            ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                view: Some(build_release_compatibility_set_view(
                    ReleaseCompatibilitySetViewOverrides {
                        release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                        admitted_statements: Some(vec![classical_22.clone(), pq_11.clone()]),
                        ..ReleaseCompatibilitySetViewOverrides::default()
                    },
                )),
            },
        ),
    );
    let r_classical_in_pq = ReleaseCompatibilitySetProduct::try_new(
        build_release_compatibility_set_constructor_params(
            ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                view: Some(build_release_compatibility_set_view(
                    ReleaseCompatibilitySetViewOverrides {
                        release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                        admitted_statements: Some(vec![classical_22]),
                        ..ReleaseCompatibilitySetViewOverrides::default()
                    },
                )),
            },
        ),
    );
    let r_missing_stage = ReleaseCompatibilitySetProduct::try_new(
        build_release_compatibility_set_constructor_params(
            ReleaseCompatibilitySetConstructorParamsOverrides {
                form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                view: Some(build_release_compatibility_set_view(
                    ReleaseCompatibilitySetViewOverrides {
                        release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                        admitted_statements: Some(vec![pq_11.clone()]),
                        ..ReleaseCompatibilitySetViewOverrides::default()
                    },
                )),
            },
        ),
    );

    let dual_decoded = dual_set.decode_receipt(build_release_compatibility_set_receipt_params(
        ReleaseCompatibilitySetReceiptParamsOverrides {
            accepted_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        },
    ));
    let decode_form_err = dual_set.decode_receipt(build_release_compatibility_set_receipt_params(
        ReleaseCompatibilitySetReceiptParamsOverrides {
            accepted_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        },
    ));
    let decode_empty_err =
        empty_set.decode_receipt(build_release_compatibility_set_receipt_params(
            ReleaseCompatibilitySetReceiptParamsOverrides::default(),
        ));
    let decode_ver_err =
        bad_ver_set.decode_receipt(build_release_compatibility_set_receipt_params(
            ReleaseCompatibilitySetReceiptParamsOverrides::default(),
        ));
    let decode_codec_err =
        empty_abi_set.decode_receipt(build_release_compatibility_set_receipt_params(
            ReleaseCompatibilitySetReceiptParamsOverrides::default(),
        ));
    let decode_subframe_err =
        dirty_subframe_set.decode_receipt(build_release_compatibility_set_receipt_params(
            ReleaseCompatibilitySetReceiptParamsOverrides::default(),
        ));
    let decode_entry_ver_err =
        bad_entry_ver_set.decode_receipt(build_release_compatibility_set_receipt_params(
            ReleaseCompatibilitySetReceiptParamsOverrides::default(),
        ));

    let admit_stmt_ok = dual_set.admit_statement(build_admit_compatibility_statement_params(
        &pq_11,
        AdmitCompatibilityStatementParamsOverrides,
    ));
    let admit_stmt_unadmitted =
        dual_set.admit_statement(build_admit_compatibility_statement_params(
            &pq_99,
            AdmitCompatibilityStatementParamsOverrides,
        ));
    let admit_stmt_collision =
        dual_set.admit_statement(build_admit_compatibility_statement_params(
            &pq_11_colliding,
            AdmitCompatibilityStatementParamsOverrides,
        ));
    let admit_hc_ok = dual_set.admit_hash_card(build_admit_deployment_hash_card_params(
        &admitted_hc,
        AdmitDeploymentHashCardParamsOverrides::default(),
    ));
    let admit_hc_unadmitted = dual_set.admit_hash_card(build_admit_deployment_hash_card_params(
        &unadmitted_hc,
        AdmitDeploymentHashCardParamsOverrides::default(),
    ));
    let admit_hc_collision = dual_set.admit_hash_card(build_admit_deployment_hash_card_params(
        &colliding_hc,
        AdmitDeploymentHashCardParamsOverrides::default(),
    ));

    // Assert
    assert_eq!(
        dual_set.form_descriptor(),
        ReleaseCompatibilitySetFormDescriptor::DualStage
    );
    assert_eq!(dual_decoded, Ok(valid_dual_params.view));
    assert_eq!(
        r_form_err,
        Err(
            CompatibilitySuiteError::ReleaseCompatibilitySetFormMismatch {
                expected_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                actual_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
            }
        )
    );
    assert_eq!(
        r_zero_digest,
        Err(CompatibilitySuiteError::ZeroReleaseSetDigest)
    );
    assert_eq!(
        r_empty_suites,
        Err(CompatibilitySuiteError::ReleaseSuiteCountOutOfBounds {
            min_suites: 1,
            max_suites: MAX_RELEASE_ADMITTED_SUITES,
            actual_suites: 0,
        })
    );
    assert_eq!(
        r_dup,
        Err(CompatibilitySuiteError::DuplicateSuiteIdInReleaseSet {
            suite_id: make_suite_id_with_fill(0x11),
        })
    );
    assert_eq!(
        r_unsorted,
        Err(CompatibilitySuiteError::UnsortedReleaseCompatibilitySet)
    );
    assert_eq!(
        r_classical_in_pq,
        Err(
            CompatibilitySuiteError::ClassicalSuiteDisallowedInPostQuantumRelease {
                suite_id: make_suite_id_with_fill(0x22),
            }
        )
    );
    assert_eq!(
        r_missing_stage,
        Err(
            CompatibilitySuiteError::ReleaseSetMissingRequiredStageCoverage {
                release_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
            }
        )
    );
    assert_eq!(
        decode_form_err,
        Err(
            CompatibilitySuiteError::ReleaseCompatibilitySetFormMismatch {
                expected_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                actual_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
            }
        )
    );
    assert_eq!(
        decode_empty_err,
        Err(CompatibilitySuiteError::EmptyProductEncoding)
    );
    assert_eq!(
        decode_ver_err,
        Err(CompatibilitySuiteError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        decode_codec_err,
        Err(CompatibilitySuiteError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 160,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        decode_subframe_err,
        Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe)
    );
    assert_eq!(
        decode_entry_ver_err,
        Err(CompatibilitySuiteError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(admit_stmt_ok, Ok(pq_11_view));
    assert_eq!(
        admit_stmt_unadmitted,
        Err(CompatibilitySuiteError::StatementNotAdmittedByRelease {
            rejected_suite_id: make_suite_id_with_fill(0x99),
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        })
    );
    assert_eq!(
        admit_stmt_collision,
        Err(CompatibilitySuiteError::ReleaseSetSuiteIdCollision {
            rejected_suite_id: make_suite_id_with_fill(0x11),
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        })
    );
    assert_eq!(admit_hc_ok, Ok(admitted_hc_view));
    assert_eq!(
        admit_hc_unadmitted,
        Err(CompatibilitySuiteError::StatementNotAdmittedByRelease {
            rejected_suite_id: make_suite_id_with_fill(0x99),
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        })
    );
    assert_eq!(
        admit_hc_collision,
        Err(CompatibilitySuiteError::ReleaseSetSuiteIdCollision {
            rejected_suite_id: make_suite_id_with_fill(0x11),
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        })
    );
} // release_compatibility_set_encode_decode_and_ic09_admission_enforce_all_invariants
