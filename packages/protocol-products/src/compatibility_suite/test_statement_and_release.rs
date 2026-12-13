//! Unit tests for [`CompatibilityStatementProduct`] and [`ReleaseCompatibilitySetProduct`] form encoders, descriptor readers, receipt-decoder conformance checks, and `IC-09` release-admission methods.

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsDomain, CredentialFormsError,
    IdentityScope,
};
use crate::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::merkle_commitment::CommitmentSchemeId;

use super::mock_malformed::{decode_raw_evm_fields, encode_raw_evm_fields};
use super::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParamsOverrides, CompatibilityStatementView,
    CompatibilitySuiteDomain, CompatibilitySuiteError, PairingCollaboratorBindingViewOverrides,
    PairingCompatibilityStatementViewOverrides, PurePostQuantumCompatibilityStatementViewOverrides,
    SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier, SuiteKdfIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier, build_compatibility_statement_common_context,
    build_compatibility_statement_constructor_params, build_compatibility_statement_receipt_params,
    build_pairing_collaborator_binding_view, build_pairing_compatibility_statement_view,
    build_pure_post_quantum_compatibility_statement_view,
};

/// Covers: IC-05, CR-06, BRANCH-STATEMENT-ENCODE-FORM-MISMATCH, BRANCH-STATEMENT-ENCODE-KEM-SCOPE-OR-CAPABILITY-REFUSAL, BRANCH-STATEMENT-ENCODE-ENVELOPE-OR-PROOF-REFUSAL, BRANCH-STATEMENT-ENCODE-SYMMETRIC-CHAIN-OR-COLLABORATOR-REFUSAL
/// Contract: CompatibilityStatementProduct::try_new refuses mismatched form descriptors, KEM/CredentialForm/IdentityScope/CapabilityChoice disagreements, cross-algebra or Q17g pairwise envelope/proof combinations, Option H1 KDF/scheme violations, classical ChainPq, and target-group curve mismatches.
/// Arrange: valid pure-PQ and pairing statement views mutated across each composition invariant.
/// Act: invoke CompatibilityStatementProduct::try_new on each violating constructor parameter struct.
/// Assert: each call returns the exact whole CompatibilitySuiteError variant naming the violated composition rule.
#[test]
fn compatibility_statement_try_new_refuses_form_and_cross_family_composition_mismatches() {
    // Arrange
    let pq_view = CompatibilityStatementView::PurePostQuantumLattice(
        build_pure_post_quantum_compatibility_statement_view(
            PurePostQuantumCompatibilityStatementViewOverrides::default(),
        ),
    );
    let kem_bad_view = CompatibilityStatementView::PurePostQuantumLattice(
        build_pure_post_quantum_compatibility_statement_view(
            PurePostQuantumCompatibilityStatementViewOverrides {
                common: Some(build_compatibility_statement_common_context(
                    CompatibilityStatementCommonContextOverrides {
                        kem_construction: Some(SuiteKemConstructionIdentifier::Bb1DepthOne),
                        ..CompatibilityStatementCommonContextOverrides::default()
                    },
                )),
            },
        ),
    );
    let scope_bad_view = CompatibilityStatementView::PurePostQuantumLattice(
        build_pure_post_quantum_compatibility_statement_view(
            PurePostQuantumCompatibilityStatementViewOverrides {
                common: Some(build_compatibility_statement_common_context(
                    CompatibilityStatementCommonContextOverrides {
                        identity_scope: Some(IdentityScope::EntitlementScope),
                        ..CompatibilityStatementCommonContextOverrides::default()
                    },
                )),
            },
        ),
    );
    let cap_bad_view = CompatibilityStatementView::PurePostQuantumLattice(
        build_pure_post_quantum_compatibility_statement_view(
            PurePostQuantumCompatibilityStatementViewOverrides {
                common: Some(build_compatibility_statement_common_context(
                    CompatibilityStatementCommonContextOverrides {
                        capability_choice: Some(AlgebraicCapabilityChoice::Bls12_381),
                        ..CompatibilityStatementCommonContextOverrides::default()
                    },
                )),
            },
        ),
    );
    let pairwise_env_view = CompatibilityStatementView::PurePostQuantumLattice(
        build_pure_post_quantum_compatibility_statement_view(
            PurePostQuantumCompatibilityStatementViewOverrides {
                common: Some(build_compatibility_statement_common_context(
                    CompatibilityStatementCommonContextOverrides {
                        envelope_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
                        ..CompatibilityStatementCommonContextOverrides::default()
                    },
                )),
            },
        ),
    );
    let proof_bad_view = CompatibilityStatementView::PurePostQuantumLattice(
        build_pure_post_quantum_compatibility_statement_view(
            PurePostQuantumCompatibilityStatementViewOverrides {
                common: Some(build_compatibility_statement_common_context(
                    CompatibilityStatementCommonContextOverrides {
                        statement_version: Some(DeliveryStatementVersion::ChainedSchnorr),
                        ..CompatibilityStatementCommonContextOverrides::default()
                    },
                )),
            },
        ),
    );
    let kdf_bad_view = CompatibilityStatementView::PurePostQuantumLattice(
        build_pure_post_quantum_compatibility_statement_view(
            PurePostQuantumCompatibilityStatementViewOverrides {
                common: Some(build_compatibility_statement_common_context(
                    CompatibilityStatementCommonContextOverrides {
                        kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
                        ..CompatibilityStatementCommonContextOverrides::default()
                    },
                )),
            },
        ),
    );
    let scheme_bad_view = CompatibilityStatementView::PurePostQuantumLattice(
        build_pure_post_quantum_compatibility_statement_view(
            PurePostQuantumCompatibilityStatementViewOverrides {
                common: Some(build_compatibility_statement_common_context(
                    CompatibilityStatementCommonContextOverrides {
                        commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                        ..CompatibilityStatementCommonContextOverrides::default()
                    },
                )),
            },
        ),
    );
    let chain_bad_view = CompatibilityStatementView::ClassicalPairingLaunch(
        build_pairing_compatibility_statement_view(PairingCompatibilityStatementViewOverrides {
            common: Some(build_compatibility_statement_common_context(
                CompatibilityStatementCommonContextOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    ..CompatibilityStatementCommonContextOverrides::default()
                },
            )),
            pairing_collaborators: None,
        }),
    );
    let tg_bad_view = CompatibilityStatementView::HybridDualCombiner(
        build_pairing_compatibility_statement_view(PairingCompatibilityStatementViewOverrides {
            common: Some(build_compatibility_statement_common_context(
                CompatibilityStatementCommonContextOverrides {
                    credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                    ..CompatibilityStatementCommonContextOverrides::default()
                },
            )),
            pairing_collaborators: Some(build_pairing_collaborator_binding_view(
                PairingCollaboratorBindingViewOverrides {
                    hash_to_scalar: None,
                    target_group_encoding: Some(
                        SuiteTargetGroupEncodingIdentifier::Bn254Eip197Fp12Be,
                    ),
                },
            )),
        }),
    );

    // Act
    let r_form =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
                view: Some(pq_view),
            },
        ));
    let r_kem =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
                view: Some(kem_bad_view),
            },
        ));
    let r_scope =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
                view: Some(scope_bad_view),
            },
        ));
    let r_cap =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
                view: Some(cap_bad_view),
            },
        ));
    let r_env =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
                view: Some(pairwise_env_view),
            },
        ));
    let r_proof =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
                view: Some(proof_bad_view),
            },
        ));
    let r_kdf =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
                view: Some(kdf_bad_view),
            },
        ));
    let r_scheme =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
                view: Some(scheme_bad_view),
            },
        ));
    let r_chain =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
                view: Some(chain_bad_view),
            },
        ));
    let r_tg =
        CompatibilityStatementProduct::try_new(build_compatibility_statement_constructor_params(
            CompatibilityStatementConstructorParamsOverrides {
                form_descriptor: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
                view: Some(tg_bad_view),
            },
        ));

    // Assert
    assert_eq!(
        r_form,
        Err(
            CompatibilitySuiteError::CompatibilityStatementFormMismatch {
                expected_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                actual_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            }
        )
    );
    assert_eq!(
        r_kem,
        Err(CompatibilitySuiteError::IncompatibleKemForStatementForm {
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            kem_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
            credential_form: CredentialForm::C12MpAsset,
        })
    );
    assert_eq!(
        r_scope,
        Err(CompatibilitySuiteError::IdentityScopeMismatch {
            expected_scope: IdentityScope::AssetScope,
            actual_scope: IdentityScope::EntitlementScope,
        })
    );
    assert_eq!(
        r_cap,
        Err(CompatibilitySuiteError::CapabilityChoiceMismatch {
            expected_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            actual_choice: AlgebraicCapabilityChoice::Bls12_381,
        })
    );
    assert_eq!(
        r_env,
        Err(
            CompatibilitySuiteError::IncompatibleEnvelopeForCredentialForm {
                envelope_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
                credential_form: CredentialForm::C12MpAsset,
            }
        )
    );
    assert_eq!(
        r_proof,
        Err(
            CompatibilitySuiteError::IncompatibleProofForCredentialForm {
                proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                verifier_form: VerifierForm::Lnp22VeRegimeB,
                statement_version: DeliveryStatementVersion::ChainedSchnorr,
                credential_form: CredentialForm::C12MpAsset,
            }
        )
    );
    assert_eq!(
        r_kdf,
        Err(CompatibilitySuiteError::DisallowedKdfForCapabilityChoice {
            kdf: SuiteKdfIdentifier::Blake3Keyed,
            capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
        })
    );
    assert_eq!(
        r_scheme,
        Err(
            CompatibilitySuiteError::DisallowedCommitmentSchemeForCapabilityChoice {
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            }
        )
    );
    assert_eq!(
        r_chain,
        Err(
            CompatibilitySuiteError::DisallowedChainFormsForCapabilityChoice {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
    assert_eq!(
        r_tg,
        Err(CompatibilitySuiteError::IncompatibleTargetGroupEncoding {
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197Fp12Be,
            capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
        })
    );
} // compatibility_statement_try_new_refuses_form_and_cross_family_composition_mismatches

/// Covers: IC-05, XA-01, BRANCH-STATEMENT-ENCODE-VALID, BRANCH-STATEMENT-DECODE-FORM-MISMATCH, BRANCH-STATEMENT-DECODE-CODEC-REFUSAL, BRANCH-STATEMENT-DECODE-WIRE-CODE-OR-HEADER-REFUSAL, BRANCH-STATEMENT-DECODE-SUITE-ID-OR-COMPOSITION-REFUSAL, BRANCH-STATEMENT-DECODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: CompatibilityStatementProduct encodes valid 544B pure-PQ and 608B pairing statements, round-trips decode_receipt, exposes form_descriptor, and refuses unaccepted descriptors, malformed wire frames, unknown/contradicting wire codes, all-zero suite_ids, and cross-family composition corruptions on decode.
/// Arrange: valid PurePostQuantumLattice and ClassicalPairingLaunch statements plus synthetic wire corruptions (empty bytes, unknown wire codes, contradicting header tag, all-zero suite_id, and Blake3Keyed on lattice).
/// Act: inspect form_descriptor(), decode valid statements, and decode each corrupted wrapper under its form descriptor.
/// Assert: valid 544B and 608B encodings round-trip identically and every corrupted wrapper returns the exact CompatibilitySuiteError variant.
#[test]
fn compatibility_statement_encode_and_decode_receipt_enforce_wire_and_composition_conformance() {
    // Arrange
    let pq_params = build_compatibility_statement_constructor_params(
        CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: None,
        },
    );
    let pair_params = build_compatibility_statement_constructor_params(
        CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
            view: None,
        },
    );
    let pq_product =
        CompatibilityStatementProduct::try_new(pq_params.clone()).expect("pure PQ encodes");
    let pair_product =
        CompatibilityStatementProduct::try_new(pair_params.clone()).expect("pairing encodes");

    let pq_schema = CompatibilityStatementFormDescriptor::PurePostQuantumLattice
        .schema()
        .expect("schema");
    let base_fields = decode_raw_evm_fields(&pq_schema, &pq_product.encoding);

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
    let bad_kem_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_raw_evm_fields(&pq_schema, bad_kem_code_fields),
    };
    let bad_cred_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_raw_evm_fields(&pq_schema, bad_cred_code_fields),
    };
    let header_mismatch_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_raw_evm_fields(&pq_schema, header_mismatch_fields),
    };
    let zero_suite_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_raw_evm_fields(&pq_schema, zero_suite_fields),
    };
    let blake_kdf_wrapper = CompatibilityStatementProduct {
        form_descriptor: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        encoding: encode_raw_evm_fields(&pq_schema, blake_kdf_fields),
    };

    // Act
    let pq_decoded = pq_product.decode_receipt(build_compatibility_statement_receipt_params(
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
    let codec_err = empty_wrapper.decode_receipt(build_compatibility_statement_receipt_params(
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
    assert_eq!(pq_product.encoding.len(), 544);
    assert_eq!(pair_product.encoding.len(), 608);
    assert_eq!(pq_decoded, Ok(pq_params.view));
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
