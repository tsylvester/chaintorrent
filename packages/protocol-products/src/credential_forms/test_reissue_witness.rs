//! Unit tests for `ReissueWitnessProduct` form encoder, borrow-decoding receipt decoder, `CR-07` memory-only custody refusal, `CD-08` grant-scope gating, and consuming commit/recovery.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperError, build_single_use_commit_params,
    build_single_use_commit_receipt,
};
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};

use super::mock::{
    DEFAULT_COSET_R_BYTE, DEFAULT_CREDENTIAL_E_REST_BYTE, DEFAULT_RERANDOM_SCALAR_S_BYTE,
    wrap_protocol_witness_bytes,
};
use super::mock_malformed::{encode_raw_evm_frame, wrap_raw_single_use_bytes};
use super::{
    BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES, BonehBoyenTransferWitnessMaterialViewOverrides,
    C12MpTransferWitnessMaterialViewOverrides, CredentialForm, CredentialFormsDomain,
    CredentialFormsError, IdentityScope, MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, PAIRING_SCALAR_BYTES, ReissueWitnessCommitErrorOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, ReissueWitnessProductReceiptParamsOverrides,
    ReissueWitnessView, WitnessOrigin, build_boneh_boyen_transfer_witness_material_view,
    build_c12_mp_transfer_witness_material_view, build_reissue_witness_commit_error,
    build_reissue_witness_product, build_reissue_witness_product_constructor_params,
    build_reissue_witness_product_receipt_params,
};

/// Covers: CR-07, CR-08, XA-01, BRANCH-REISSUE-WITNESS-ENCODE-FORM-MISMATCH, BRANCH-REISSUE-WITNESS-ENCODE-MATERIAL-KIND-MISMATCH, BRANCH-REISSUE-WITNESS-ENCODE-LENGTH-OUT-OF-BOUNDS, BRANCH-REISSUE-WITNESS-ENCODE-ZERO-COMPONENT, BRANCH-REISSUE-WITNESS-ENCODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: ReissueWitnessProduct::try_new refuses form mismatches, non-ProtocolWitness material kinds, out-of-bounds e_rest/coset/scalar byte widths, and all-zero witness components, and encodes all twelve valid witness forms.
/// Arrange: form-mismatched params, DecryptedCredential-wrapped scalar params, under-min/over-max coset_perturbation_r and 33-byte scalar params, all-zero coset and scalar params, and valid views across all twelve ReissueWitnessFormDescriptor variants.
/// Act: invoke ReissueWitnessProduct::try_new across every refusal and valid input and inspect form_descriptor().
/// Assert: each invalid input returns its exact typed CredentialFormsError variant and all twelve valid witness forms succeed with matching form_descriptor().
#[test]
fn reissue_witness_try_new_enforces_form_material_kind_bounds_and_nonzero_components() {
    // Arrange
    let mismatch_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpAssetMint),
            view: Some(ReissueWitnessView::BonehBoyenBn254AssetTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides::default(),
                ),
            )),
        },
    );
    let wrong_kind_scalar = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: PAIRING_SCALAR_BYTES,
        }),
        secret_bytes: Some(vec![DEFAULT_RERANDOM_SCALAR_S_BYTE; PAIRING_SCALAR_BYTES]),
    });
    let wrong_kind_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer),
            view: Some(ReissueWitnessView::BonehBoyenBn254AssetTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides {
                        rerandomization_scalar_s: Some(wrong_kind_scalar),
                        ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let short_coset_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpAssetTransfer),
            view: Some(ReissueWitnessView::C12MpAssetTransfer(
                build_c12_mp_transfer_witness_material_view(
                    C12MpTransferWitnessMaterialViewOverrides {
                        coset_perturbation_r: Some(wrap_protocol_witness_bytes(vec![
                            DEFAULT_COSET_R_BYTE;
                            MIN_C12_MP_COSET_PERTURBATION_R_BYTES - 1
                        ])),
                        ..C12MpTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let long_erest_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpAssetTransfer),
            view: Some(ReissueWitnessView::C12MpAssetTransfer(
                build_c12_mp_transfer_witness_material_view(
                    C12MpTransferWitnessMaterialViewOverrides {
                        credential_e_rest: Some(wrap_protocol_witness_bytes(vec![
                            DEFAULT_CREDENTIAL_E_REST_BYTE;
                            MAX_C12_MP_CREDENTIAL_E_REST_BYTES + 1
                        ])),
                        ..C12MpTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let long_scalar_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer),
            view: Some(ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides {
                        rerandomization_scalar_s: Some(wrap_protocol_witness_bytes(vec![
                            DEFAULT_RERANDOM_SCALAR_S_BYTE;
                            PAIRING_SCALAR_BYTES + 1
                        ])),
                        ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let zero_coset_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpAssetTransfer),
            view: Some(ReissueWitnessView::C12MpAssetTransfer(
                build_c12_mp_transfer_witness_material_view(
                    C12MpTransferWitnessMaterialViewOverrides {
                        coset_perturbation_r: Some(wrap_protocol_witness_bytes(vec![
                            0_u8;
                            MIN_C12_MP_COSET_PERTURBATION_R_BYTES
                        ])),
                        ..C12MpTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act
    let mismatch_err = ReissueWitnessProduct::try_new(mismatch_params);
    let wrong_kind_err = ReissueWitnessProduct::try_new(wrong_kind_params);
    let short_coset_err = ReissueWitnessProduct::try_new(short_coset_params);
    let long_erest_err = ReissueWitnessProduct::try_new(long_erest_params);
    let long_scalar_err = ReissueWitnessProduct::try_new(long_scalar_params);
    let zero_coset_err = ReissueWitnessProduct::try_new(zero_coset_params);
    let valid_outcomes = ReissueWitnessFormDescriptor::ALL.map(|form| {
        (
            form,
            ReissueWitnessProduct::try_new(build_reissue_witness_product_constructor_params(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        )
    });

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CredentialFormsError::ReissueWitnessFormMismatch {
            expected_form: ReissueWitnessFormDescriptor::C12MpAssetMint,
            actual_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
        })
    );
    assert_eq!(
        wrong_kind_err,
        Err(CredentialFormsError::ReissueWitnessMaterialMismatch {
            expected_kind: SecretMaterialKind::ProtocolWitness,
            actual_kind: SecretMaterialKind::DecryptedCredential,
        })
    );
    assert_eq!(
        short_coset_err,
        Err(CredentialFormsError::ReissueWitnessByteLengthOutOfBounds {
            min_bytes: MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
            max_bytes: MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
            actual_bytes: MIN_C12_MP_COSET_PERTURBATION_R_BYTES - 1,
        })
    );
    assert_eq!(
        long_erest_err,
        Err(CredentialFormsError::ReissueWitnessByteLengthOutOfBounds {
            min_bytes: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            max_bytes: MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            actual_bytes: MAX_C12_MP_CREDENTIAL_E_REST_BYTES + 1,
        })
    );
    assert_eq!(
        long_scalar_err,
        Err(CredentialFormsError::ReissueWitnessByteLengthOutOfBounds {
            min_bytes: PAIRING_SCALAR_BYTES,
            max_bytes: PAIRING_SCALAR_BYTES,
            actual_bytes: PAIRING_SCALAR_BYTES + 1,
        })
    );
    assert_eq!(
        zero_coset_err,
        Err(CredentialFormsError::ZeroReissueWitnessComponent)
    );
    for (expected_form, outcome) in valid_outcomes {
        let product = outcome.expect("valid ReissueWitnessProduct encodes");
        assert_eq!(product.form_descriptor(), expected_form);
    }
} // reissue_witness_try_new_enforces_form_material_kind_bounds_and_nonzero_components

/// Covers: CD-08, CR-07, CR-08, XA-01, BRANCH-REISSUE-WITNESS-DECODE-FORM-MISMATCH, BRANCH-REISSUE-WITNESS-DECODE-WRAPPER-INSPECT-REFUSAL, BRANCH-REISSUE-WITNESS-DECODE-CODEC-REFUSAL, BRANCH-REISSUE-WITNESS-DECODE-WIRE-OR-DIGEST-REFUSAL, BRANCH-REISSUE-WITNESS-DECODE-ZERO-COMPONENT, BRANCH-REISSUE-WITNESS-DECODE-VALID, BRANCH-REISSUE-WITNESS-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-REISSUE-WITNESS-GRANT-ADMITTED-ASSET-SCOPE, BRANCH-REISSUE-WITNESS-GRANT-REFUSED-ENTITLEMENT-SCOPE, BRANCH-REISSUE-WITNESS-COMMIT-REFUSED, BRANCH-REISSUE-WITNESS-COMMIT-SUCCESS, BRANCH-REISSUE-WITNESS-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: ReissueWitnessProduct::decode_receipt validates accepted_form, SingleUseWrapper scope/material kind, EVM ABI framing, 3-tag wire header (including WitnessOrigin), non-zero digest, and non-zero witness components without consuming self; refuses persistent custody exposure; gates holder-assisted grants on AssetScope; and recovers unconsumed self on refused commit.
/// Arrange: built AssetScope and EntitlementScope ReissueWitnessProduct instances alongside raw products carrying wrong SingleUseWrapper scope/kind, truncated wire bytes, unknown/mismatched WitnessOrigin wire codes, zero digest, and zero scalar.
/// Act: invoke decode_receipt across all refusal and valid forms, call expose_for_custody and admit_holder_assisted_grant, refuse DurableStoreCustody and EntitlementScope grant commits with into_unconsumed recovery, and commit under HolderAssistedGrantEmission and OutputEmission.
/// Assert: every refusal returns its exact CredentialFormsError, all twelve valid witness forms round-trip, expose_for_custody refuses MemoryOnly persistence, AssetScope admits and EntitlementScope refuses grant authorship, both refused commits equal their whole expected ReissueWitnessCommitError before into_unconsumed() recovers constant-time-equal ReissueWitnessProduct instances, and both final commits equal their whole expected SingleUseCommitReceipt.
#[test]
fn reissue_witness_decode_receipt_custody_grant_and_commit_recovery_enforce_invariants() {
    // Arrange
    let form = ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer;
    let ent_form = ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer;
    let schema = form.schema().expect("BonehBoyen transfer witness schema");
    let valid_asset =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let expected_asset =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let valid_ent =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ent_form),
            view: None,
        });
    let expected_ent =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ent_form),
            view: None,
        });

    let receipt =
        build_reissue_witness_product_receipt_params(ReissueWitnessProductReceiptParamsOverrides {
            accepted_form: Some(form),
        });
    let mismatch_receipt =
        build_reissue_witness_product_receipt_params(ReissueWitnessProductReceiptParamsOverrides {
            accepted_form: Some(ReissueWitnessFormDescriptor::C12MpAssetMint),
        });

    let canonical_bytes = valid_asset.encoding.expose_secret_bytes().to_vec();
    let canonical_len = canonical_bytes.len();
    let wrong_wrapper = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::EntitlementScope,
            SecretMaterialKind::DecryptedCredential,
            canonical_bytes,
        ),
    };
    let truncated_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            vec![0_u8; EVM_ABI_WORD_BYTES],
        ),
    };
    let digest_bytes = [0x33_u8; BYTES64_IDENTIFIER_BYTES];
    let scalar_s = [DEFAULT_RERANDOM_SCALAR_S_BYTE; PAIRING_SCALAR_BYTES];
    let unknown_origin_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Uint8(7),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes32(scalar_s),
                ],
            ),
        ),
    };
    let mismatch_origin_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Uint8(WitnessOrigin::MintIssuance.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes32(scalar_s),
                ],
            ),
        ),
    };
    let zero_digest_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Uint8(WitnessOrigin::TransferReissue.wire_code()),
                    FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    FieldValue::Bytes32(scalar_s),
                ],
            ),
        ),
    };
    let zero_scalar_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_raw_evm_frame(
                &schema,
                vec![
                    FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                    FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
                    FieldValue::Uint8(WitnessOrigin::TransferReissue.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]),
                ],
            ),
        ),
    };

    // Act
    let form_mismatch_err = valid_asset.decode_receipt(mismatch_receipt);
    let wrapper_err = wrong_wrapper.decode_receipt(receipt);
    let truncated_err = truncated_witness.decode_receipt(receipt);
    let unknown_origin_err = unknown_origin_witness.decode_receipt(receipt);
    let mismatch_origin_err = mismatch_origin_witness.decode_receipt(receipt);
    let zero_digest_err = zero_digest_witness.decode_receipt(receipt);
    let zero_scalar_err = zero_scalar_witness.decode_receipt(receipt);

    let custody_err = valid_asset.expose_for_custody().map(<[u8]>::to_vec);
    let asset_grant_ok = valid_asset.admit_holder_assisted_grant();
    let ent_grant_err = valid_ent.admit_holder_assisted_grant();

    let durable_refusal = valid_asset
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect_err("MemoryOnly ProtocolWitness refuses DurableStoreCustody");
    let durable_refusal_matches = durable_refusal
        == build_reissue_witness_commit_error(ReissueWitnessCommitErrorOverrides {
            reason: Some(SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::ProtocolWitness,
                },
            )),
            unconsumed: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    let recovered_asset = durable_refusal.into_unconsumed();
    let recovered_asset_matches = recovered_asset == expected_asset;
    let grant_receipt = recovered_asset
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect("AssetScope witness commits under HolderAssistedGrantEmission");

    let ent_refusal = valid_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("EntitlementScope witness refuses HolderAssistedGrantEmission");
    let ent_refusal_matches = ent_refusal
        == build_reissue_witness_commit_error(ReissueWitnessCommitErrorOverrides {
            reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            }),
            unconsumed: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(ent_form),
                    view: None,
                },
            )),
        });
    let recovered_ent = ent_refusal.into_unconsumed();
    let recovered_ent_matches = recovered_ent == expected_ent;
    let emission_receipt = recovered_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("EntitlementScope witness commits under OutputEmission");

    let round_trips = ReissueWitnessFormDescriptor::ALL.map(|variant| {
        let params = build_reissue_witness_product_constructor_params(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(variant),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let encoded = ReissueWitnessProduct::try_new(params).expect("valid encode");
        let decoded = encoded.decode_receipt(build_reissue_witness_product_receipt_params(
            ReissueWitnessProductReceiptParamsOverrides {
                accepted_form: Some(variant),
            },
        ));
        (expected_view, decoded)
    });

    // Assert
    assert_eq!(
        form_mismatch_err,
        Err(CredentialFormsError::ReissueWitnessFormMismatch {
            expected_form: ReissueWitnessFormDescriptor::C12MpAssetMint,
            actual_form: form,
        })
    );
    assert_eq!(
        wrapper_err,
        Err(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: canonical_len,
                    },
                },
                actual_form: SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: canonical_len,
                    },
                },
            }
        ))
    );
    assert_eq!(
        truncated_err,
        Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: EVM_ABI_WORD_BYTES,
                remaining_bytes: 0,
            }
        ))
    );
    assert_eq!(
        unknown_origin_err,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::WitnessOrigin,
            wire_code: 7,
        })
    );
    assert_eq!(
        mismatch_origin_err,
        Err(CredentialFormsError::WitnessOriginMismatch {
            expected_origin: WitnessOrigin::TransferReissue,
            actual_origin: WitnessOrigin::MintIssuance,
        })
    );
    assert_eq!(
        zero_digest_err,
        Err(CredentialFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroParameterSetDigest
        ))
    );
    assert_eq!(
        zero_scalar_err,
        Err(CredentialFormsError::ZeroReissueWitnessComponent)
    );
    assert_eq!(
        custody_err,
        Err(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::ProtocolWitness,
                }
            )
        ))
    );
    assert_eq!(asset_grant_ok, Ok(form));
    assert_eq!(
        ent_grant_err,
        Err(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            }
        ))
    );
    assert!(durable_refusal_matches);
    assert!(recovered_asset_matches);
    assert_eq!(
        grant_receipt,
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES,
                },
            }),
            commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
        })
    );
    assert!(ent_refusal_matches);
    assert!(recovered_ent_matches);
    assert_eq!(
        emission_receipt,
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                secret_form: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES,
                },
            }),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        })
    );
    for (expected_view, decoded) in round_trips {
        assert_eq!(decoded, Ok(expected_view));
    }
} // reissue_witness_decode_receipt_custody_grant_and_commit_recovery_enforce_invariants
