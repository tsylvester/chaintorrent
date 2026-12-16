//! Unit tests for `ReissueWitnessProduct` borrow-decoding receipt decoder, `CR-07@v2` memory-only custody refusal, `CD-08@v2` grant-scope gating, and consuming commit/recovery.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_single_use_commit_params, build_single_use_commit_receipt, build_single_use_wrapper,
};
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};

use super::mock::DEFAULT_RERANDOM_SCALAR_S_BYTE;
use super::mock_malformed::{encode_versioned_raw_evm_frame, prepend_v1_tag};
use super::{
    BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES, CredentialForm, CredentialFormsDomain,
    CredentialFormsError, IdentityScope, PAIRING_SCALAR_BYTES, ReissueWitnessCommitErrorOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, ReissueWitnessProductReceiptParamsOverrides,
    WitnessOrigin, build_reissue_witness_commit_error, build_reissue_witness_product,
    build_reissue_witness_product_constructor_params, build_reissue_witness_product_receipt_params,
};

/// Covers: CD-08@v2, CR-07@v2, CR-08@v3, XA-01@v3, BRANCH-REISSUE-WITNESS-DECODE-FORM-MISMATCH@v2, BRANCH-REISSUE-WITNESS-DECODE-WRAPPER-INSPECT-REFUSAL@v2, BRANCH-REISSUE-WITNESS-DECODE-UNSUPPORTED-VERSION, BRANCH-REISSUE-WITNESS-DECODE-CODEC-REFUSAL@v2, BRANCH-REISSUE-WITNESS-DECODE-WIRE-OR-DIGEST-REFUSAL@v2, BRANCH-REISSUE-WITNESS-DECODE-ZERO-COMPONENT@v2, BRANCH-REISSUE-WITNESS-DECODE-VALID@v2, BRANCH-REISSUE-WITNESS-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-REISSUE-WITNESS-GRANT-ADMITTED-ASSET-SCOPE@v2, BRANCH-REISSUE-WITNESS-GRANT-REFUSED-ENTITLEMENT-SCOPE@v2, BRANCH-REISSUE-WITNESS-COMMIT-REFUSED@v2, BRANCH-REISSUE-WITNESS-COMMIT-SUCCESS@v2, BRANCH-REISSUE-WITNESS-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: ReissueWitnessProduct::decode_receipt validates accepted_form, SingleUseWrapper scope/material kind, leading V1 encoding-version tag, EVM ABI framing, 3-tag wire header (including WitnessOrigin), non-zero digest, and non-zero witness components without consuming self; refuses persistent custody exposure; gates holder-assisted grants on Asset; and recovers unconsumed self on refused commit.
/// Arrange: built Asset and Entitlement ReissueWitnessProduct instances alongside raw products carrying wrong SingleUseWrapper scope/kind, unsupported version byte 2_u8, V1-prefixed truncated wire bytes, unknown/mismatched WitnessOrigin wire codes, zero digest, and zero scalar.
/// Act: invoke decode_receipt across all refusal and valid forms, call expose_for_custody and admit_holder_assisted_grant, refuse DurableStoreCustody and Entitlement grant commits with reason() and into_unconsumed recovery, and commit under HolderAssistedGrantEmission and OutputEmission.
/// Assert: every refusal returns its exact CredentialFormsError, all fourteen valid witness forms round-trip, expose_for_custody refuses MemoryOnly persistence, Asset admits and Entitlement refuses grant authorship, both refused commits equal their whole expected ReissueWitnessCommitError before into_unconsumed() recovers constant-time-equal ReissueWitnessProduct instances, and both final commits equal their whole expected SingleUseCommitReceipt.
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
            accepted_form: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
        });

    let canonical_bytes = valid_asset.encoding.expose_secret_bytes().to_vec();
    let canonical_len = canonical_bytes.len();
    let wrong_secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: canonical_len,
    };
    let wrong_wrapper = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                secret_form: wrong_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_secret_form),
                    secret_bytes: Some(canonical_bytes),
                },
            ))),
        }),
    };
    let one_byte_wit_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: 1,
    };
    let bad_version_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: one_byte_wit_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(one_byte_wit_form),
                    secret_bytes: Some(vec![2_u8]),
                },
            ))),
        }),
    };
    let truncated_bytes = prepend_v1_tag(vec![0_u8; EVM_ABI_WORD_BYTES]);
    let truncated_wit_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: truncated_bytes.len(),
    };
    let truncated_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: truncated_wit_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(truncated_wit_form),
                    secret_bytes: Some(truncated_bytes),
                },
            ))),
        }),
    };
    let digest_bytes = [0x33_u8; BYTES64_IDENTIFIER_BYTES];
    let scalar_s = [DEFAULT_RERANDOM_SCALAR_S_BYTE; PAIRING_SCALAR_BYTES];
    let framed_wit_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES,
    };
    let asset_framed_su_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: framed_wit_form,
    };
    let unknown_origin_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_wit_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                            FieldValue::Uint8(7),
                            FieldValue::Bytes64(digest_bytes),
                            FieldValue::Bytes32(scalar_s),
                        ],
                    )),
                },
            ))),
        }),
    };
    let mismatch_origin_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_wit_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                            FieldValue::Uint8(WitnessOrigin::MintIssuance.wire_code()),
                            FieldValue::Bytes64(digest_bytes),
                            FieldValue::Bytes32(scalar_s),
                        ],
                    )),
                },
            ))),
        }),
    };
    let zero_digest_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_wit_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                            FieldValue::Uint8(WitnessOrigin::TransferReissue.wire_code()),
                            FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            FieldValue::Bytes32(scalar_s),
                        ],
                    )),
                },
            ))),
        }),
    };
    let zero_scalar_witness = ReissueWitnessProduct {
        form_descriptor: form,
        encoding: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(asset_framed_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(framed_wit_form),
                    secret_bytes: Some(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                            FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                            FieldValue::Uint8(WitnessOrigin::TransferReissue.wire_code()),
                            FieldValue::Bytes64(digest_bytes),
                            FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]),
                        ],
                    )),
                },
            ))),
        }),
    };

    // Act
    let form_mismatch_err = valid_asset.decode_receipt(mismatch_receipt);
    let wrapper_err = wrong_wrapper.decode_receipt(receipt);
    let bad_ver_err = bad_version_witness.decode_receipt(receipt);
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
    let expected_durable_refusal =
        build_reissue_witness_commit_error(ReissueWitnessCommitErrorOverrides {
            reason: Some(CredentialFormsError::SingleUseWrapper(
                SingleUseWrapperError::SecretWrapper(
                    SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                        material_kind: SecretMaterialKind::ProtocolWitness,
                    },
                ),
            )),
            unconsumed: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    assert_eq!(durable_refusal, expected_durable_refusal);
    assert_eq!(
        durable_refusal.reason(),
        &CredentialFormsError::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::ProtocolWitness,
            },
        ))
    );
    let recovered_asset = durable_refusal.into_unconsumed();
    assert_eq!(recovered_asset, expected_asset);
    let grant_receipt = recovered_asset
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect("Asset witness commits under HolderAssistedGrantEmission");

    let ent_refusal = valid_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("Entitlement witness refuses HolderAssistedGrantEmission");
    let expected_ent_refusal =
        build_reissue_witness_commit_error(ReissueWitnessCommitErrorOverrides {
            reason: Some(CredentialFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::EntitlementScope,
                },
            )),
            unconsumed: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(ent_form),
                    view: None,
                },
            )),
        });
    assert_eq!(ent_refusal, expected_ent_refusal);
    let recovered_ent = ent_refusal.into_unconsumed();
    assert_eq!(recovered_ent, expected_ent);
    let emission_receipt = recovered_ent
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("Entitlement witness commits under OutputEmission");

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
            expected_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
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
                    secret_form: wrong_secret_form,
                },
            }
        ))
    );
    assert_eq!(
        bad_ver_err,
        Err(CredentialFormsError::UnsupportedEncodingVersion { wire_code: 2 })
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
    assert_eq!(
        grant_receipt,
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: framed_wit_form,
            }),
            commit_mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
        })
    );
    assert_eq!(
        emission_receipt,
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped {
                secret_form: framed_wit_form,
            }),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        })
    );
    for (expected_view, decoded) in round_trips {
        assert_eq!(decoded, Ok(expected_view));
    }
} // reissue_witness_decode_receipt_custody_grant_and_commit_recovery_enforce_invariants
