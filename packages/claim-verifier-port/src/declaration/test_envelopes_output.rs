//! Unit tests for issued/queried/verified output envelopes with pre-effect move recovery.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, SingleUseFormDescriptor,
    build_single_use_commit_receipt,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, build_caip2_chain_id,
    build_claim_voucher_product,
};

use super::interface::{
    MAX_COVERED_ESCROW_RECORDS, MIN_COVERED_ESCROW_RECORDS, VerifierKeyFormDescriptor,
    VerifierKeyStatus,
};
use super::interface_envelopes::{
    IssuedClaimVoucherOutput, VerifiedClaimVoucherOutput, VerifierKeyQueryOutput,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::mock::{
    VerifierKeyRecordConstructorParamsOverrides, VerifierKeySetConstructorParamsOverrides,
    VoucherDeduplicationIdentityConstructorParamsOverrides, build_verifier_key_record,
    build_verifier_key_set, build_voucher_deduplication_identity,
};
use super::mock_envelopes_output::{
    IssuedClaimVoucherOutputConstructorParamsOverrides, IssuedClaimVoucherOutputErrorOverrides,
    VerifiedClaimVoucherOutputConstructorParamsOverrides, VerifiedClaimVoucherOutputErrorOverrides,
    VerifierKeyQueryOutputConstructorParamsOverrides, build_issued_claim_voucher_output,
    build_issued_claim_voucher_output_constructor_params, build_issued_claim_voucher_output_error,
    build_verified_claim_voucher_output_constructor_params,
    build_verified_claim_voucher_output_error, build_verifier_key_query_output,
    build_verifier_key_query_output_constructor_params,
};
use super::mock_forms::{
    IssuedVoucherOutputFormOverrides, QueriedVerifierKeysOutputFormOverrides,
    VerifiedVoucherOutputFormOverrides, build_issued_voucher_output_form,
    build_queried_verifier_keys_output_form, build_verified_voucher_output_form,
};

/// Covers: PC-03, PC-06, PC-07, X33, BRANCH-ISSUED-OUTPUT-REFUSAL, BRANCH-ISSUED-OUTPUT-VALID, BRANCH-KEY-QUERY-OUTPUT-REFUSAL, BRANCH-KEY-QUERY-OUTPUT-VALID, BRANCH-VERIFIED-OUTPUT-REFUSAL, BRANCH-VERIFIED-OUTPUT-VALID
/// Contract: IssuedClaimVoucherOutput, VerifierKeyQueryOutput, and VerifiedClaimVoucherOutput enforce PC-06 zero-raw-proof, PC-07 key status/form, and X33 deduplication coherence with move recovery.
/// Arrange: refusal tables for all three output envelopes plus valid BaseDualSigned and rotated-key outputs.
/// Act: invoke try_new across all refusals and valid outputs.
/// Assert: every refusal matches whole-error equality and recovers exact unconsumed vouchers by constant-time equality; valid outputs preserve fields.
#[test]
fn output_envelopes_enforce_proof_custody_key_status_and_deduplication() {
    // Arrange
    let rotated_pq = build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        status: Some(VerifierKeyStatus::Rotated),
        ..Default::default()
    });
    let revoked_pq = build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        status: Some(VerifierKeyStatus::Revoked),
        ..Default::default()
    });
    let wrong_commit = build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            },
        }),
        commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
    });
    let issued_refusals = [
        (
            "raw_proof_exposure",
            build_issued_claim_voucher_output_constructor_params(
                IssuedClaimVoucherOutputConstructorParamsOverrides {
                    output_form: Some(build_issued_voucher_output_form(
                        IssuedVoucherOutputFormOverrides {
                            exposes_raw_proof_material: Some(true),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::RawProofExposureDisallowed,
        ),
        (
            "voucher_form_mismatch",
            build_issued_claim_voucher_output_constructor_params(
                IssuedClaimVoucherOutputConstructorParamsOverrides {
                    voucher: Some(build_claim_voucher_product(
                        ClaimVoucherConstructorParamsOverrides {
                            form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                            view: None,
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VoucherFormMismatch {
                expected_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                actual_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            },
        ),
        (
            "dedup_key_id_mismatch",
            build_issued_claim_voucher_output_constructor_params(
                IssuedClaimVoucherOutputConstructorParamsOverrides {
                    deduplication_identity: Some(build_voucher_deduplication_identity(
                        VoucherDeduplicationIdentityConstructorParamsOverrides {
                            verifier_key_id: Some([0xAA_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::DeduplicationVerifierKeyIdMismatch,
        ),
        (
            "wrong_commit_mode",
            build_issued_claim_voucher_output_constructor_params(
                IssuedClaimVoucherOutputConstructorParamsOverrides {
                    proof_material_commit_receipt: Some(wrong_commit),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::InvalidProofMaterialCommitMode {
                actual_mode: SingleUseCommitMode::DurableStoreCustody,
            },
        ),
        (
            "rotated_signing_key",
            build_issued_claim_voucher_output_constructor_params(
                IssuedClaimVoucherOutputConstructorParamsOverrides {
                    signing_pq_key: Some(rotated_pq),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::SigningKeyNotActive {
                status: VerifierKeyStatus::Rotated,
            },
        ),
        (
            "missing_dual_signing_key",
            build_issued_claim_voucher_output_constructor_params(
                IssuedClaimVoucherOutputConstructorParamsOverrides {
                    signing_classical_key: Some(None),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingDualVerifierKeyRecord,
        ),
        (
            "covered_count_exceeds_form",
            build_issued_claim_voucher_output_constructor_params(
                IssuedClaimVoucherOutputConstructorParamsOverrides {
                    covered_record_count: Some(MAX_COVERED_ESCROW_RECORDS),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: MAX_COVERED_ESCROW_RECORDS,
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: 64,
            },
        ),
    ];
    let two_keys = build_verifier_key_set(VerifierKeySetConstructorParamsOverrides {
        records: Some(vec![
            build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
                verifier_key_id: Some([0x01_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
            build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
                verifier_key_id: Some([0x02_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
        ]),
    });
    let query_refusals = [
        (
            "ns_principal_mismatch",
            build_verifier_key_query_output_constructor_params(
                VerifierKeyQueryOutputConstructorParamsOverrides {
                    output_form: Some(build_queried_verifier_keys_output_form(
                        QueriedVerifierKeysOutputFormOverrides {
                            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::NamespacePrincipalFormMismatch {
                namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "count_exceeds_form_limit",
            build_verifier_key_query_output_constructor_params(
                VerifierKeyQueryOutputConstructorParamsOverrides {
                    output_form: Some(build_queried_verifier_keys_output_form(
                        QueriedVerifierKeysOutputFormOverrides {
                            max_keys_returned: Some(1),
                            ..Default::default()
                        },
                    )),
                    keys: Some(two_keys),
                },
            ),
            ClaimVerifierDeclarationError::QueriedKeyCountExceedsFormLimit {
                actual_count: 2,
                max_count: 1,
            },
        ),
        (
            "key_form_mismatch",
            build_verifier_key_query_output_constructor_params(
                VerifierKeyQueryOutputConstructorParamsOverrides {
                    output_form: Some(build_queried_verifier_keys_output_form(
                        QueriedVerifierKeysOutputFormOverrides {
                            verifier_key_form: Some(VerifierKeyFormDescriptor::BaseDualClassical),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
                expected_form: VerifierKeyFormDescriptor::BaseDualClassical,
                actual_form: VerifierKeyFormDescriptor::MlDsa87Primary,
            },
        ),
    ];
    let pq_verified_form = build_verified_voucher_output_form(VerifiedVoucherOutputFormOverrides {
        voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        classical_verifier_key_form: Some(None),
        ..Default::default()
    });
    let pq_dedup = build_voucher_deduplication_identity(
        VoucherDeduplicationIdentityConstructorParamsOverrides {
            chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(512_001),
                },
            )),
            registry_contract: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: Some(PrincipalIdView::ProtocolBytes64(
                    build_protocol_bytes64_principal_view(
                        ProtocolBytes64PrincipalViewOverrides::default(),
                    ),
                )),
            })),
            ..Default::default()
        },
    );
    let verified_refusals = [
        (
            "revoked_pq_key",
            build_verified_claim_voucher_output_constructor_params(
                VerifiedClaimVoucherOutputConstructorParamsOverrides {
                    verified_pq_key: Some(revoked_pq),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VerifiedKeyRevoked,
        ),
        (
            "missing_dual_verified_key",
            build_verified_claim_voucher_output_constructor_params(
                VerifiedClaimVoucherOutputConstructorParamsOverrides {
                    verified_classical_key: Some(None),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingDualVerifierKeyRecord,
        ),
        (
            "unexpected_dual_key_on_pq",
            build_verified_claim_voucher_output_constructor_params(
                VerifiedClaimVoucherOutputConstructorParamsOverrides {
                    output_form: Some(pq_verified_form),
                    voucher: Some(build_claim_voucher_product(
                        ClaimVoucherConstructorParamsOverrides {
                            form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                            view: None,
                        },
                    )),
                    deduplication_identity: Some(pq_dedup),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::UnexpectedDualVerifierKeyRecord,
        ),
    ];

    // Act
    let issued_outcomes: Vec<_> = issued_refusals
        .into_iter()
        .map(|(case_name, params, expected)| {
            let vf = params.voucher.form_descriptor();
            (
                case_name,
                vf,
                IssuedClaimVoucherOutput::try_new(params),
                expected,
            )
        })
        .collect();
    let valid_issued = build_issued_claim_voucher_output(
        IssuedClaimVoucherOutputConstructorParamsOverrides::default(),
    );
    let query_outcomes: Vec<_> = query_refusals
        .into_iter()
        .map(|(case_name, params, expected)| {
            (case_name, VerifierKeyQueryOutput::try_new(params), expected)
        })
        .collect();
    let valid_query_out = build_verifier_key_query_output(
        VerifierKeyQueryOutputConstructorParamsOverrides::default(),
    );
    let verified_outcomes: Vec<_> = verified_refusals
        .into_iter()
        .map(|(case_name, params, expected)| {
            let vf = params.voucher.form_descriptor();
            (
                case_name,
                vf,
                VerifiedClaimVoucherOutput::try_new(params),
                expected,
            )
        })
        .collect();
    let valid_rotated_verified = VerifiedClaimVoucherOutput::try_new(
        build_verified_claim_voucher_output_constructor_params(
            VerifiedClaimVoucherOutputConstructorParamsOverrides {
                verified_pq_key: Some(rotated_pq),
                ..Default::default()
            },
        ),
    )
    .expect("rotated non-revoked key must be admitted on VerifiedClaimVoucherOutput");

    // Assert
    for (case_name, vf, actual, expected) in issued_outcomes {
        let err = actual.expect_err("issued refusal must fail");
        let expected_err =
            build_issued_claim_voucher_output_error(IssuedClaimVoucherOutputErrorOverrides {
                reason: Some(expected),
                unconsumed: Some(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(vf),
                        view: None,
                    },
                )),
            });
        assert_eq!(err, expected_err, "issued whole error {case_name}");
        assert_eq!(
            err.into_unconsumed(),
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(vf),
                view: None,
            }),
            "issued recovered voucher {case_name}"
        );
    }
    assert!(!valid_issued.output_form().exposes_raw_proof_material);
    assert_eq!(valid_issued.covered_record_count(), 12);

    for (case_name, actual, expected) in query_outcomes {
        assert_eq!(actual, Err(expected), "query output refusal {case_name}");
    }
    assert_eq!(valid_query_out.keys().len(), 1);

    for (case_name, vf, actual, expected) in verified_outcomes {
        let err = actual.expect_err("verified refusal must fail");
        let expected_err =
            build_verified_claim_voucher_output_error(VerifiedClaimVoucherOutputErrorOverrides {
                reason: Some(expected),
                unconsumed: Some(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(vf),
                        view: None,
                    },
                )),
            });
        assert_eq!(err, expected_err, "verified whole error {case_name}");
        assert_eq!(
            err.into_unconsumed(),
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(vf),
                view: None,
            }),
            "verified recovered voucher {case_name}"
        );
    }
    assert_eq!(
        valid_rotated_verified.verified_pq_key().status(),
        VerifierKeyStatus::Rotated
    );
} // output_envelopes_enforce_proof_custody_key_status_and_deduplication
