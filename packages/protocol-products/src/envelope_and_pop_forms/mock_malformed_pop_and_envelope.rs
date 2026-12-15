//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) for [`PopStatementProduct`] and [`EnvelopeProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::FieldValue;
use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;

use crate::credential_forms::{
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
    PrincipalIdFormDescriptor,
};
use crate::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId,
};

use super::interface::{
    AES_256_GCM_NONCE_BYTES, EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
    FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
    MIN_MLWE_ENVELOPE_CT_PAY_BYTES, MIN_MLWE_T1_POP_PROOF_BYTES,
    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, PopStatementFormDescriptor, RawBytesStrategy,
};
use super::interface_envelope_and_error::EnvelopeProduct;
use super::interface_error::{EnvelopeProductStrategy, PopStatementProductStrategy};
use super::interface_keys_and_pop::PopStatementProduct;
use super::mock::{
    DEFAULT_P384_COORD_X_BYTE, DEFAULT_P384_COORD_Y_BYTE, DEFAULT_READER_PQ_COMMITMENT_BYTE,
    DEFAULT_ROOT_PQ_COMMITMENT_BYTE, canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes,
    canonical_p384_sec1_uncompressed_bytes,
};
use super::mock_envelope::{
    DEFAULT_AES_GCM_NONCE_BYTE, DEFAULT_ENV_C1_BYTE, DEFAULT_ENV_C2_BYTE, DEFAULT_ENV_D1_BYTE,
    DEFAULT_ENV_D2_BYTE, DEFAULT_MLKEM_CT_BYTE, DEFAULT_MLWE_CT_KEM_BYTE, DEFAULT_MLWE_CT_PAY_BYTE,
    DEFAULT_RECIPIENT_PK_DIGEST_BYTE, DEFAULT_TRANSCRIPT_DIGEST_BYTE, DEFAULT_WRAPPED_SECRETS_BYTE,
    EnvelopeProductConstructorParamsOverrides, build_envelope_product,
};
use super::mock_malformed::{
    NON_ZERO_BYTES64, ZERO_BYTES64, encode_versioned_raw_evm_frame, malformed_p384_sec1_strategy,
    mismatched_algebra_code, non_canonical_eip2537_vec, unsupported_version_bytes_strategy,
    v1_prefixed_evm_wire_corruption_strategy,
};
use super::mock_pop::{
    DEFAULT_EPHEMERAL_PK_DIGEST_BYTE, DEFAULT_PAIRWISE_SIG_BYTE, DEFAULT_PUBLIC_KEY_DIGEST_BYTE,
    DEFAULT_SCHNORR_R1_BYTE, DEFAULT_SCHNORR_R2_BYTE, DEFAULT_SCHNORR_S1_BYTE,
    DEFAULT_SCHNORR_S2_BYTE, DEFAULT_SESSION_DIGEST_BYTE, DEFAULT_T1_POP_PROOF_BYTE,
    PopStatementProductConstructorParamsOverrides, build_pop_statement_product,
};

fn pop_valid_fields(form_descriptor: PopStatementFormDescriptor) -> Vec<FieldValue> {
    let alg_code = form_descriptor.envelope_algebra().wire_code();
    if form_descriptor
        .envelope_algebra()
        .is_pairwise_device_pairing_algebra()
    {
        return vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
            FieldValue::Bytes64([DEFAULT_READER_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes64([DEFAULT_EPHEMERAL_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes64([DEFAULT_SESSION_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_PAIRWISE_SIG_BYTE; ML_DSA_87_SIGNATURE_BYTES]),
        ];
    }
    let mut fields = vec![
        FieldValue::Uint8(alg_code),
        FieldValue::Bytes64(NON_ZERO_BYTES64),
        FieldValue::Uint8(PrincipalIdFormDescriptor::EvmBytes20.wire_code()),
        FieldValue::Bytes(vec![0x44_u8; EVM_PRINCIPAL_ID_BYTES]),
        FieldValue::Uint8(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake.wire_code(),
        ),
        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
        FieldValue::Bytes64(NON_ZERO_BYTES64),
        FieldValue::Bytes64([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
    ];
    match form_descriptor {
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
        | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => {
            fields.push(FieldValue::Bytes(vec![
                DEFAULT_T1_POP_PROOF_BYTE;
                MIN_MLWE_T1_POP_PROOF_BYTES
            ]));
        }
        PopStatementFormDescriptor::SchnorrBls12_381Pop => {
            fields.push(FieldValue::Bytes(
                canonical_eip2537_g1_bytes(DEFAULT_SCHNORR_R1_BYTE).to_vec(),
            ));
            fields.push(FieldValue::Bytes32(
                [DEFAULT_SCHNORR_S1_BYTE; PAIRING_SCALAR_BYTES],
            ));
            fields.push(FieldValue::Bytes(
                canonical_eip2537_g2_bytes(DEFAULT_SCHNORR_R2_BYTE).to_vec(),
            ));
            fields.push(FieldValue::Bytes32(
                [DEFAULT_SCHNORR_S2_BYTE; PAIRING_SCALAR_BYTES],
            ));
        }
        PopStatementFormDescriptor::SchnorrBn254Pop => {
            fields.push(FieldValue::Bytes(vec![
                DEFAULT_SCHNORR_R1_BYTE;
                BN254_EIP196_G1_BYTES
            ]));
            fields.push(FieldValue::Bytes32(
                [DEFAULT_SCHNORR_S1_BYTE; PAIRING_SCALAR_BYTES],
            ));
            fields.push(FieldValue::Bytes(vec![
                DEFAULT_SCHNORR_R2_BYTE;
                BN254_EIP197_G2_BYTES
            ]));
            fields.push(FieldValue::Bytes32(
                [DEFAULT_SCHNORR_S2_BYTE; PAIRING_SCALAR_BYTES],
            ));
        }
        PopStatementFormDescriptor::AlternativeDDualPop => {
            fields.push(FieldValue::Bytes(vec![
                DEFAULT_T1_POP_PROOF_BYTE;
                MIN_MLWE_T1_POP_PROOF_BYTES
            ]));
            fields.push(FieldValue::Bytes(
                canonical_eip2537_g1_bytes(DEFAULT_SCHNORR_R1_BYTE).to_vec(),
            ));
            fields.push(FieldValue::Bytes32(
                [DEFAULT_SCHNORR_S1_BYTE; PAIRING_SCALAR_BYTES],
            ));
            fields.push(FieldValue::Bytes(
                canonical_eip2537_g2_bytes(DEFAULT_SCHNORR_R2_BYTE).to_vec(),
            ));
            fields.push(FieldValue::Bytes32(
                [DEFAULT_SCHNORR_S2_BYTE; PAIRING_SCALAR_BYTES],
            ));
        }
        PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
        | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => {}
    }
    fields
}

/// Shrinking malformed-encoding `proptest` generator for [`PopStatementProduct`] under `form_descriptor`.
pub fn arb_malformed_pop_statement_product(
    form_descriptor: PopStatementFormDescriptor,
) -> PopStatementProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("PopStatementFormDescriptor::schema succeeds");
    let seed = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let canonical_abi_bytes = seed.encoding[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let base_fields = pop_valid_fields(form_descriptor);
    let mut unknown_alg = base_fields.clone();
    unknown_alg[0] = FieldValue::Uint8(0_u8);
    let mut wrong_alg = base_fields.clone();
    wrong_alg[0] = FieldValue::Uint8(mismatched_algebra_code(form_descriptor.envelope_algebra()));

    let mut arms: Vec<RawBytesStrategy> = vec![
        Just(Vec::new()).boxed(),
        unsupported_version_bytes_strategy(canonical_abi_bytes.clone()),
        v1_prefixed_evm_wire_corruption_strategy(schema.clone(), canonical_abi_bytes),
        Just(encode_versioned_raw_evm_frame(&schema, unknown_alg)).boxed(),
        Just(encode_versioned_raw_evm_frame(&schema, wrong_alg)).boxed(),
    ];

    if form_descriptor
        .envelope_algebra()
        .is_recipient_delivery_algebra()
    {
        let mut zero_pk_digest = base_fields.clone();
        zero_pk_digest[7] = FieldValue::Bytes64(ZERO_BYTES64);
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_pk_digest)).boxed());

        let schema_prin = schema.clone();
        let fields_prin = base_fields.clone();
        arms.push(
            (21_usize..=63_usize)
                .prop_map(move |bad_width| {
                    let mut f = fields_prin.clone();
                    f[3] = FieldValue::Bytes(vec![0x44_u8; bad_width]);
                    encode_versioned_raw_evm_frame(&schema_prin, f)
                })
                .boxed(),
        );
    } else {
        let mut bad_scheme = base_fields.clone();
        bad_scheme[1] = FieldValue::Uint16(SignatureSchemeId::Ed25519.wire_code());
        let mut zero_sig = base_fields.clone();
        if let FieldValue::Bytes(sig) = &mut zero_sig[5] {
            sig.fill(0);
        }
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, bad_scheme)).boxed());
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_sig)).boxed());
    }

    match form_descriptor {
        PopStatementFormDescriptor::SchnorrBls12_381Pop
        | PopStatementFormDescriptor::AlternativeDDualPop => {
            let r1_idx = if form_descriptor == PopStatementFormDescriptor::SchnorrBls12_381Pop {
                8_usize
            } else {
                9_usize
            };
            let schema_pad = schema;
            let fields_pad = base_fields;
            arms.push(
                non_canonical_eip2537_vec(
                    canonical_eip2537_g1_bytes(DEFAULT_SCHNORR_R1_BYTE).to_vec(),
                )
                .prop_map(move |dirty_r1| {
                    let mut f = fields_pad.clone();
                    f[r1_idx] = FieldValue::Bytes(dirty_r1);
                    encode_versioned_raw_evm_frame(&schema_pad, f)
                })
                .boxed(),
            );
        }
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
        | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop
        | PopStatementFormDescriptor::SchnorrBn254Pop
        | PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
        | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => {}
    }

    Union::new(arms)
        .prop_map(move |encoding| PopStatementProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

fn envelope_valid_fields(form_descriptor: EnvelopeProductFormDescriptor) -> Vec<FieldValue> {
    let alg_code = form_descriptor.envelope_algebra().wire_code();
    match form_descriptor {
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
        | EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => {
            let cf = form_descriptor
                .credential_form()
                .expect("Module-LWE envelope carries CredentialForm");
            vec![
                FieldValue::Uint8(alg_code),
                FieldValue::Uint8(cf.wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes64([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![
                    DEFAULT_MLWE_CT_KEM_BYTE;
                    MIN_MLWE_ENVELOPE_CT_KEM_BYTES
                ]),
                FieldValue::Bytes(vec![
                    DEFAULT_MLWE_CT_PAY_BYTE;
                    MIN_MLWE_ENVELOPE_CT_PAY_BYTES
                ]),
            ]
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            let cf = form_descriptor
                .credential_form()
                .expect("BLS12-381 envelope carries CredentialForm");
            vec![
                FieldValue::Uint8(alg_code),
                FieldValue::Uint8(cf.wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes64([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_ENV_C1_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_ENV_C2_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_ENV_D1_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_ENV_D2_BYTE).to_vec()),
            ]
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            let cf = form_descriptor
                .credential_form()
                .expect("BN254 envelope carries CredentialForm");
            vec![
                FieldValue::Uint8(alg_code),
                FieldValue::Uint8(cf.wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes64([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![DEFAULT_ENV_C1_BYTE; BN254_EIP196_G1_BYTES]),
                FieldValue::Bytes(vec![DEFAULT_ENV_C2_BYTE; BN254_EIP196_G1_BYTES]),
                FieldValue::Bytes(vec![DEFAULT_ENV_D1_BYTE; BN254_EIP197_G2_BYTES]),
                FieldValue::Bytes(vec![DEFAULT_ENV_D2_BYTE; BN254_EIP197_G2_BYTES]),
            ]
        }
        EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Uint8(CredentialForm::AlternativeDDualEntitlement.wire_code()),
            FieldValue::Bytes64(NON_ZERO_BYTES64),
            FieldValue::Bytes64([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes(vec![
                DEFAULT_MLWE_CT_KEM_BYTE;
                MIN_MLWE_ENVELOPE_CT_KEM_BYTES
            ]),
            FieldValue::Bytes(vec![
                DEFAULT_MLWE_CT_PAY_BYTE;
                MIN_MLWE_ENVELOPE_CT_PAY_BYTES
            ]),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_ENV_C1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_ENV_C2_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_ENV_D1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_ENV_D2_BYTE).to_vec()),
        ],
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
            FieldValue::Bytes64([DEFAULT_ROOT_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
            FieldValue::Bytes64([DEFAULT_READER_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes64([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes(vec![
                DEFAULT_MLKEM_CT_BYTE;
                FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES
            ]),
            FieldValue::Bytes(vec![DEFAULT_AES_GCM_NONCE_BYTE; AES_256_GCM_NONCE_BYTES]),
            FieldValue::Bytes(vec![
                DEFAULT_WRAPPED_SECRETS_BYTE;
                MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
            ]),
        ],
        EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
            FieldValue::Bytes64([DEFAULT_ROOT_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
            FieldValue::Bytes64([DEFAULT_READER_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes64([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes(vec![
                DEFAULT_MLKEM_CT_BYTE;
                FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES
            ]),
            FieldValue::Bytes(canonical_p384_sec1_uncompressed_bytes(
                DEFAULT_P384_COORD_X_BYTE,
                DEFAULT_P384_COORD_Y_BYTE,
            )),
            FieldValue::Bytes(vec![DEFAULT_AES_GCM_NONCE_BYTE; AES_256_GCM_NONCE_BYTES]),
            FieldValue::Bytes(vec![
                DEFAULT_WRAPPED_SECRETS_BYTE;
                MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
            ]),
        ],
    }
}

/// Shrinking malformed-encoding `proptest` generator for [`EnvelopeProduct`] under `form_descriptor`.
pub fn arb_malformed_envelope_product(
    form_descriptor: EnvelopeProductFormDescriptor,
) -> EnvelopeProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("EnvelopeProductFormDescriptor::schema succeeds");
    let seed = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let canonical_abi_bytes = seed.encoding[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let base_fields = envelope_valid_fields(form_descriptor);
    let mut unknown_alg = base_fields.clone();
    unknown_alg[0] = FieldValue::Uint8(0_u8);
    let mut wrong_alg = base_fields.clone();
    wrong_alg[0] = FieldValue::Uint8(mismatched_algebra_code(form_descriptor.envelope_algebra()));

    let mut arms: Vec<RawBytesStrategy> = vec![
        Just(Vec::new()).boxed(),
        unsupported_version_bytes_strategy(canonical_abi_bytes.clone()),
        v1_prefixed_evm_wire_corruption_strategy(schema.clone(), canonical_abi_bytes),
        Just(encode_versioned_raw_evm_frame(&schema, unknown_alg)).boxed(),
        Just(encode_versioned_raw_evm_frame(&schema, wrong_alg)).boxed(),
    ];

    if let Some(expected_cf) = form_descriptor.credential_form() {
        let incompatible_cf = match expected_cf {
            CredentialForm::C12MpCat5Asset => CredentialForm::C12MpCat3Asset,
            CredentialForm::C12MpCat3Asset => CredentialForm::C12MpCat5Asset,
            CredentialForm::BonehBoyenBls12_381Asset
            | CredentialForm::BonehBoyenBls12_381Entitlement
            | CredentialForm::BonehBoyenBn254Asset
            | CredentialForm::BonehBoyenBn254Entitlement
            | CredentialForm::AlternativeDDualEntitlement => CredentialForm::C12MpCat5Asset,
        };
        let mut incomp = base_fields.clone();
        incomp[1] = FieldValue::Uint8(incompatible_cf.wire_code());
        let mut pairwise_alg_on_cred = base_fields.clone();
        pairwise_alg_on_cred[0] =
            FieldValue::Uint8(EnvelopeAlgebraIdentifier::MlKem1024Pairwise.wire_code());
        let mut zero_ct = base_fields.clone();
        if let FieldValue::Bytes(ct) = &mut zero_ct[4] {
            ct.fill(0);
        }
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, incomp)).boxed());
        arms.push(
            Just(encode_versioned_raw_evm_frame(
                &schema,
                pairwise_alg_on_cred,
            ))
            .boxed(),
        );
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_ct)).boxed());
    } else {
        let mut self_paired = base_fields.clone();
        self_paired[4] =
            FieldValue::Bytes64([DEFAULT_ROOT_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]);
        let mut zero_transcript = base_fields.clone();
        zero_transcript[5] = FieldValue::Bytes64(ZERO_BYTES64);
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, self_paired)).boxed());
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_transcript)).boxed());
    }

    match form_descriptor {
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
        | EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => {
            let c1_idx =
                if form_descriptor == EnvelopeProductFormDescriptor::AlternativeDDualEntitlement {
                    6_usize
                } else {
                    4_usize
                };
            let schema_pad = schema.clone();
            let fields_pad = base_fields.clone();
            arms.push(
                non_canonical_eip2537_vec(canonical_eip2537_g1_bytes(DEFAULT_ENV_C1_BYTE).to_vec())
                    .prop_map(move |dirty_c1| {
                        let mut f = fields_pad.clone();
                        f[c1_idx] = FieldValue::Bytes(dirty_c1);
                        encode_versioned_raw_evm_frame(&schema_pad, f)
                    })
                    .boxed(),
            );
        }
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
        | EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe
        | EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal
        | EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        | EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {}
    }

    if form_descriptor == EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync {
        let schema_p384 = schema;
        let fields_p384 = base_fields;
        arms.push(
            malformed_p384_sec1_strategy()
                .prop_map(move |bad_p384| {
                    let mut f = fields_p384.clone();
                    f[7] = FieldValue::Bytes(bad_p384);
                    encode_versioned_raw_evm_frame(&schema_p384, f)
                })
                .boxed(),
        );
    }

    Union::new(arms)
        .prop_map(move |encoding| EnvelopeProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}
