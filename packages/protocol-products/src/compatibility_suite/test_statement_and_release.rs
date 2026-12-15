//! Unit tests for [`CompatibilityStatementProduct`] and [`ReleaseCompatibilitySetProduct`] form encoders, descriptor readers, receipt-decoder conformance checks, and `IC-09@v2` release-admission methods.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsDomain, CredentialFormsError,
    IdentityScope,
};
use crate::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::merkle_commitment::CommitmentSchemeId;

use super::mock_malformed::{
    decode_v1_raw_evm_fields, encode_v1_raw_evm_fields, prepend_encoding_version,
};
use super::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParamsOverrides, CompatibilityStatementView,
    CompatibilitySuiteDomain, CompatibilitySuiteEncodingVersion, CompatibilitySuiteError,
    PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES, PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
    PairingCollaboratorBindingViewOverrides, PairingCompatibilityStatementViewOverrides,
    PurePostQuantumCompatibilityStatementViewOverrides, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier, build_compatibility_statement_common_context,
    build_compatibility_statement_constructor_params, build_compatibility_statement_receipt_params,
    build_pairing_collaborator_binding_view, build_pairing_compatibility_statement_view,
    build_pure_post_quantum_compatibility_statement_view,
};

/// Covers: IC-05@v2, CR-06@v2, BRANCH-STATEMENT-ENCODE-FORM-MISMATCH@v2, BRANCH-STATEMENT-ENCODE-KEM-SCOPE-OR-CAPABILITY-REFUSAL@v2, BRANCH-STATEMENT-ENCODE-ENVELOPE-OR-PROOF-REFUSAL@v2, BRANCH-STATEMENT-ENCODE-SYMMETRIC-CHAIN-OR-COLLABORATOR-REFUSAL@v2
/// Contract: CompatibilityStatementProduct::try_new refuses mismatched form descriptors, KEM/CredentialForm/IdentityScope/CapabilityChoice disagreements, cross-category (Cat5 vs Cat3) or Q17g pairwise envelope/proof combinations, Option H1 KDF/scheme violations, classical ChainPq, hash-to-scalar mismatches (Keccak256 on HybridDualCombiner and CShake256Wide on ClassicalPairingLaunch), and target-group curve mismatches.
/// Arrange: valid pure-PQ and pairing statement views mutated across each composition invariant.
/// Act: invoke CompatibilityStatementProduct::try_new on each violating constructor parameter struct.
/// Assert: each call returns the exact whole CompatibilitySuiteError variant naming the violated composition rule.
#[test]
fn compatibility_statement_try_new_refuses_form_and_cross_family_composition_mismatches() {
    // Arrange
    let make_pq_view = |common_ov: CompatibilityStatementCommonContextOverrides| {
        CompatibilityStatementView::PurePostQuantumLattice(
            build_pure_post_quantum_compatibility_statement_view(
                PurePostQuantumCompatibilityStatementViewOverrides {
                    common: Some(build_compatibility_statement_common_context(common_ov)),
                },
            ),
        )
    };
    let pq_form = CompatibilityStatementFormDescriptor::PurePostQuantumLattice;
    let hybrid_form = CompatibilityStatementFormDescriptor::HybridDualCombiner;
    let classical_form = CompatibilityStatementFormDescriptor::ClassicalPairingLaunch;

    let refusal_cases: Vec<(
        CompatibilityStatementFormDescriptor,
        CompatibilityStatementView,
        CompatibilitySuiteError,
    )> = vec![
        (
            hybrid_form,
            make_pq_view(CompatibilityStatementCommonContextOverrides::default()),
            CompatibilitySuiteError::CompatibilityStatementFormMismatch {
                expected_form: hybrid_form,
                actual_form: pq_form,
            },
        ),
        (
            pq_form,
            make_pq_view(CompatibilityStatementCommonContextOverrides {
                kem_construction: Some(SuiteKemConstructionIdentifier::Bb1DepthOne),
                ..CompatibilityStatementCommonContextOverrides::default()
            }),
            CompatibilitySuiteError::IncompatibleKemForStatementForm {
                statement_form: pq_form,
                kem_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            pq_form,
            make_pq_view(CompatibilityStatementCommonContextOverrides {
                identity_scope: Some(IdentityScope::Entitlement),
                ..CompatibilityStatementCommonContextOverrides::default()
            }),
            CompatibilitySuiteError::IdentityScopeMismatch {
                expected_scope: IdentityScope::Asset,
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            pq_form,
            make_pq_view(CompatibilityStatementCommonContextOverrides {
                capability_choice: Some(AlgebraicCapabilityChoice::Bls12_381),
                ..CompatibilityStatementCommonContextOverrides::default()
            }),
            CompatibilitySuiteError::CapabilityChoiceMismatch {
                expected_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
        ),
        (
            pq_form,
            make_pq_view(CompatibilityStatementCommonContextOverrides {
                envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat3),
                ..CompatibilityStatementCommonContextOverrides::default()
            }),
            CompatibilitySuiteError::IncompatibleEnvelopeForCredentialForm {
                envelope_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            pq_form,
            make_pq_view(CompatibilityStatementCommonContextOverrides {
                envelope_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
                ..CompatibilityStatementCommonContextOverrides::default()
            }),
            CompatibilitySuiteError::IncompatibleEnvelopeForCredentialForm {
                envelope_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            pq_form,
            make_pq_view(CompatibilityStatementCommonContextOverrides {
                statement_version: Some(DeliveryStatementVersion::ChainedSchnorr),
                ..CompatibilityStatementCommonContextOverrides::default()
            }),
            CompatibilitySuiteError::IncompatibleProofForCredentialForm {
                proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                statement_version: DeliveryStatementVersion::ChainedSchnorr,
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            pq_form,
            make_pq_view(CompatibilityStatementCommonContextOverrides {
                kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
                ..CompatibilityStatementCommonContextOverrides::default()
            }),
            CompatibilitySuiteError::DisallowedKdfForCapabilityChoice {
                kdf: SuiteKdfIdentifier::Blake3Keyed,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
        ),
        (
            pq_form,
            make_pq_view(CompatibilityStatementCommonContextOverrides {
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..CompatibilityStatementCommonContextOverrides::default()
            }),
            CompatibilitySuiteError::DisallowedCommitmentSchemeForCapabilityChoice {
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
        ),
        (
            classical_form,
            CompatibilityStatementView::ClassicalPairingLaunch(
                build_pairing_compatibility_statement_view(
                    PairingCompatibilityStatementViewOverrides {
                        common: Some(build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        )),
                        pairing_collaborators: None,
                    },
                ),
            ),
            CompatibilitySuiteError::DisallowedChainFormsForCapabilityChoice {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
        ),
        (
            hybrid_form,
            CompatibilityStatementView::HybridDualCombiner(
                build_pairing_compatibility_statement_view(
                    PairingCompatibilityStatementViewOverrides {
                        common: Some(build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        )),
                        pairing_collaborators: Some(build_pairing_collaborator_binding_view(
                            PairingCollaboratorBindingViewOverrides {
                                hash_to_scalar: Some(SuiteHashToScalarIdentifier::Keccak256),
                                target_group_encoding: Some(
                                    SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                                ),
                            },
                        )),
                    },
                ),
            ),
            CompatibilitySuiteError::DisallowedHashToScalarForCapabilityChoice {
                hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            },
        ),
        (
            classical_form,
            CompatibilityStatementView::ClassicalPairingLaunch(
                build_pairing_compatibility_statement_view(
                    PairingCompatibilityStatementViewOverrides {
                        common: Some(build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        )),
                        pairing_collaborators: Some(build_pairing_collaborator_binding_view(
                            PairingCollaboratorBindingViewOverrides {
                                hash_to_scalar: Some(SuiteHashToScalarIdentifier::CShake256Wide),
                                target_group_encoding: Some(
                                    SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                                ),
                            },
                        )),
                    },
                ),
            ),
            CompatibilitySuiteError::DisallowedHashToScalarForCapabilityChoice {
                hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
        ),
        (
            hybrid_form,
            CompatibilityStatementView::HybridDualCombiner(
                build_pairing_compatibility_statement_view(
                    PairingCompatibilityStatementViewOverrides {
                        common: Some(build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        )),
                        pairing_collaborators: Some(build_pairing_collaborator_binding_view(
                            PairingCollaboratorBindingViewOverrides {
                                hash_to_scalar: Some(SuiteHashToScalarIdentifier::CShake256Wide),
                                target_group_encoding: Some(
                                    SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
                                ),
                            },
                        )),
                    },
                ),
            ),
            CompatibilitySuiteError::IncompatibleTargetGroupEncoding {
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
                capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            },
        ),
    ];

    // Act
    let outcomes: Vec<Result<CompatibilityStatementProduct, CompatibilitySuiteError>> =
        refusal_cases
            .iter()
            .map(|(form_descriptor, view, _)| {
                CompatibilityStatementProduct::try_new(
                    build_compatibility_statement_constructor_params(
                        CompatibilityStatementConstructorParamsOverrides {
                            form_descriptor: Some(*form_descriptor),
                            view: Some(view.clone()),
                        },
                    ),
                )
            })
            .collect();

    // Assert
    for (outcome, (_, _, expected_err)) in outcomes.into_iter().zip(refusal_cases) {
        assert_eq!(outcome, Err(expected_err));
    }
} // compatibility_statement_try_new_refuses_form_and_cross_family_composition_mismatches

/// Covers: IC-05@v2, XA-01@v2, BRANCH-STATEMENT-ENCODE-VALID@v2, BRANCH-STATEMENT-DECODE-FORM-MISMATCH@v2, BRANCH-STATEMENT-DECODE-EMPTY-ENCODING, BRANCH-STATEMENT-DECODE-UNSUPPORTED-VERSION, BRANCH-STATEMENT-DECODE-CODEC-REFUSAL@v2, BRANCH-STATEMENT-DECODE-WIRE-CODE-OR-HEADER-REFUSAL@v2, BRANCH-STATEMENT-DECODE-SUITE-ID-OR-COMPOSITION-REFUSAL@v2, BRANCH-STATEMENT-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: CompatibilityStatementProduct encodes valid 545B V1 pure-PQ (Cat5 and Cat3) and 609B V1 pairing statements, round-trips decode_receipt, exposes form_descriptor, and refuses unaccepted descriptors, empty 0B buffers, unsupported V1 version tags, 1B [1_u8] empty-ABI frames, unknown/contradicting wire codes, all-zero suite_ids, and cross-family composition corruptions on decode.
/// Arrange: valid PurePostQuantumLattice (Cat5 and Cat3) and ClassicalPairingLaunch statements plus synthetic wire corruptions (empty 0B, 0_u8/2_u8 version bytes, 1B [1_u8] empty ABI, unknown wire codes, contradicting header tag, all-zero suite_id, and Blake3Keyed on lattice).
/// Act: inspect form_descriptor(), decode valid statements, and decode each corrupted wrapper under its form descriptor.
/// Assert: valid 545B and 609B encodings round-trip identically and every corrupted wrapper returns the exact CompatibilitySuiteError variant.
#[test]
fn compatibility_statement_encode_and_decode_receipt_enforce_wire_and_composition_conformance() {
    // Arrange
    let pq_params = build_compatibility_statement_constructor_params(
        CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: None,
        },
    );
    let cat3_params = build_compatibility_statement_constructor_params(
        CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: Some(CompatibilityStatementView::PurePostQuantumLattice(
                build_pure_post_quantum_compatibility_statement_view(
                    PurePostQuantumCompatibilityStatementViewOverrides {
                        common: Some(build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                credential_form: Some(CredentialForm::C12MpCat3Asset),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        )),
                    },
                ),
            )),
        },
    );
    let pair_params = build_compatibility_statement_constructor_params(
        CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
            view: None,
        },
    );
    let pq_product =
        CompatibilityStatementProduct::try_new(pq_params.clone()).expect("pure PQ Cat5 encodes");
    let cat3_product =
        CompatibilityStatementProduct::try_new(cat3_params.clone()).expect("pure PQ Cat3 encodes");
    let pair_product =
        CompatibilityStatementProduct::try_new(pair_params.clone()).expect("pairing encodes");

    let pq_schema = CompatibilityStatementFormDescriptor::PurePostQuantumLattice
        .schema()
        .expect("schema");
    let base_fields = decode_v1_raw_evm_fields(&pq_schema, &pq_product.encoding);

    let mut bad_kem_code_fields = base_fields.clone();
    bad_kem_code_fields[2] = FieldValue::Uint8(99);
    let mut bad_cred_code_fields = base_fields.clone();
    bad_cred_code_fields[3] = FieldValue::Uint8(99);
    let mut header_mismatch_fields = base_fields.clone();
    header_mismatch_fields[0] =
        FieldValue::Uint8(CompatibilityStatementFormDescriptor::HybridDualCombiner.wire_code());
    let mut zero_suite_fields = base_fields.clone();
    zero_suite_fields[1] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    let mut blake_kdf_fields = base_fields;
    blake_kdf_fields[12] = FieldValue::Uint8(SuiteKdfIdentifier::Blake3Keyed.wire_code());

    let empty_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: Vec::new(),
    };
    let bad_ver_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: prepend_encoding_version(2_u8, pq_product.encoding[1..].to_vec()),
    };
    let empty_abi_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: vec![CompatibilitySuiteEncodingVersion::V1.wire_code()],
    };
    let bad_kem_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_v1_raw_evm_fields(&pq_schema, bad_kem_code_fields),
    };
    let bad_cred_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_v1_raw_evm_fields(&pq_schema, bad_cred_code_fields),
    };
    let header_mismatch_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_v1_raw_evm_fields(&pq_schema, header_mismatch_fields),
    };
    let zero_suite_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_v1_raw_evm_fields(&pq_schema, zero_suite_fields),
    };
    let blake_kdf_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_v1_raw_evm_fields(&pq_schema, blake_kdf_fields),
    };

    // Act
    let pq_decoded = pq_product.decode_receipt(build_compatibility_statement_receipt_params(
        CompatibilityStatementReceiptParamsOverrides {
            accepted_form: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        },
    ));
    let cat3_decoded = cat3_product.decode_receipt(build_compatibility_statement_receipt_params(
        CompatibilityStatementReceiptParamsOverrides {
            accepted_form: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        },
    ));
    let pair_decoded = pair_product.decode_receipt(build_compatibility_statement_receipt_params(
        CompatibilityStatementReceiptParamsOverrides {
            accepted_form: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
        },
    ));
    let form_mismatch = pq_product.decode_receipt(build_compatibility_statement_receipt_params(
        CompatibilityStatementReceiptParamsOverrides {
            accepted_form: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
        },
    ));
    let empty_err = empty_wrapper.decode_receipt(build_compatibility_statement_receipt_params(
        CompatibilityStatementReceiptParamsOverrides::default(),
    ));
    let ver_err = bad_ver_wrapper.decode_receipt(build_compatibility_statement_receipt_params(
        CompatibilityStatementReceiptParamsOverrides::default(),
    ));
    let codec_err = empty_abi_wrapper.decode_receipt(build_compatibility_statement_receipt_params(
        CompatibilityStatementReceiptParamsOverrides::default(),
    ));
    let kem_code_err =
        bad_kem_wrapper.decode_receipt(build_compatibility_statement_receipt_params(
            CompatibilityStatementReceiptParamsOverrides::default(),
        ));
    let cred_code_err =
        bad_cred_wrapper.decode_receipt(build_compatibility_statement_receipt_params(
            CompatibilityStatementReceiptParamsOverrides::default(),
        ));
    let header_err =
        header_mismatch_wrapper.decode_receipt(build_compatibility_statement_receipt_params(
            CompatibilityStatementReceiptParamsOverrides::default(),
        ));
    let zero_suite_err =
        zero_suite_wrapper.decode_receipt(build_compatibility_statement_receipt_params(
            CompatibilityStatementReceiptParamsOverrides::default(),
        ));
    let kdf_comp_err =
        blake_kdf_wrapper.decode_receipt(build_compatibility_statement_receipt_params(
            CompatibilityStatementReceiptParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        pq_product.form_descriptor(),
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
    );
    assert_eq!(
        pq_product.encoding.len(),
        PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES
    );
    assert_eq!(
        pair_product.encoding.len(),
        PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES
    );
    assert_eq!(pq_decoded, Ok(pq_params.view));
    assert_eq!(cat3_decoded, Ok(cat3_params.view));
    assert_eq!(pair_decoded, Ok(pair_params.view));
    assert_eq!(
        form_mismatch,
        Err(
            CompatibilitySuiteError::CompatibilityStatementFormMismatch {
                expected_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                actual_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            }
        )
    );
    assert_eq!(
        empty_err,
        Err(CompatibilitySuiteError::EmptyProductEncoding)
    );
    assert_eq!(
        ver_err,
        Err(CompatibilitySuiteError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        codec_err,
        Err(CompatibilitySuiteError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 544,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        kem_code_err,
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::KemConstruction,
            wire_code: 99,
        })
    );
    assert_eq!(
        cred_code_err,
        Err(CompatibilitySuiteError::CredentialForms(
            CredentialFormsError::UnknownWireCode {
                domain: CredentialFormsDomain::CredentialForm,
                wire_code: 99,
            }
        ))
    );
    assert_eq!(
        header_err,
        Err(
            CompatibilitySuiteError::CompatibilityStatementFormMismatch {
                expected_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            }
        )
    );
    assert_eq!(
        zero_suite_err,
        Err(CompatibilitySuiteError::DeploymentIdentity(
            DeploymentIdentityError::ZeroCompatibilitySuiteId
        ))
    );
    assert_eq!(
        kdf_comp_err,
        Err(CompatibilitySuiteError::DisallowedKdfForCapabilityChoice {
            kdf: SuiteKdfIdentifier::Blake3Keyed,
            capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
        })
    );
} // compatibility_statement_encode_and_decode_receipt_enforce_wire_and_composition_conformance
