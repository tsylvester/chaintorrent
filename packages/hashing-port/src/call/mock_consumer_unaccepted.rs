//! Unaccepted closed form-descriptor variant and cross-slot mismatch `ValueRefusal` checks for
//! [`super::run_hashing_consumer_contract`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleObjectRole,
    MerkleRootForm, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
    build_merkle_custody_challenge_product, build_merkle_root_product,
    build_merkle_verification_secret_product, build_merkle_verified_slice_product,
};

use crate::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingCustomizationMode, HashingDigestSourceInput,
    HashingDomainTag, HashingDomainTagConstructorParams, HashingInput, HashingOperationKind,
    HashingSecurityTier, HashingStagePlanParams, HashingXofOutputTarget,
    build_hashing_byte_input_product, build_hashing_secret_input_product,
};
use crate::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::mock_consumer_runner::{assert_port_value_refusal, checked_consumer_tally};
use super::mock_contract_impls::build_domain_tag_for_mode;
use super::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
};

pub(super) fn verify_unaccepted_descriptors_and_cross_slot_mismatches(
    deps: &HashingConsumerContractDeps,
) -> Result<usize, HashingConsumerContractError> {
    let decl = &deps.declaration;
    let check = HashingConsumerContractCheck::UnacceptedDescriptorVariantRefused;
    let key = build_stage_idempotency_key(Default::default());
    let mut total = 0_usize;
    let scheme_id = decl.commitment_scheme_id();
    let other_scheme = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => CommitmentSchemeId::Blake3Bao1k,
        CommitmentSchemeId::Blake3Bao1k => CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let other_tier = match decl.security_tier() {
        HashingSecurityTier::PostQuantumCategory5 => HashingSecurityTier::Classical128,
        HashingSecurityTier::Classical128 => HashingSecurityTier::PostQuantumCategory5,
    };
    let codec = *decl
        .accepted_codec_kinds()
        .iter()
        .next()
        .expect("non-empty accepted_codec_kinds");
    let cust = *decl
        .accepted_customization_modes()
        .iter()
        .next()
        .expect("non-empty accepted_customization_modes");
    let domain_tag = build_domain_tag_for_mode(cust, decl.max_domain_tag_bytes());
    let byte_role = *decl
        .accepted_byte_input_roles()
        .iter()
        .next()
        .expect("non-empty accepted_byte_input_roles");
    let small_byte_prod =
        HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role: byte_role,
                max_payload_bytes: 32
                    .min(u32::try_from(decl.max_public_input_bytes()).unwrap_or(32)),
            },
            view: HashingByteInputView {
                input_role: byte_role,
                payload_bytes: vec![0x11_u8; 1],
            },
        })
        .expect("valid 1B byte product");

    let refuse = |plan_params: HashingStagePlanParams,
                  input: HashingInput,
                  label: &str|
     -> Result<usize, HashingConsumerContractError> {
        assert_port_value_refusal(
            deps,
            check,
            plan_params,
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(input),
            },
            None,
            label,
        )
    };

    checked_consumer_tally(
        &mut total,
        refuse(
            HashingStagePlanParams::AuditCustodyResponse,
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(small_byte_prod.clone()),
            },
            "operation_kind_mismatch",
        )?,
        HashingOperationKind::AuditCustodyResponse,
    )?;

    checked_consumer_tally(
        &mut total,
        refuse(
            HashingStagePlanParams::CommitMerkle {
                target_root_form: MerkleRootForm::Ciphertext {
                    scheme_id: other_scheme,
                    codec_kind: codec,
                },
                emit_outboard: false,
            },
            HashingInput::CommitMerkle {
                payload_bytes: small_byte_prod.clone(),
                verification_secret: None,
            },
            "unaccepted_commitment_scheme",
        )?,
        HashingOperationKind::CommitMerkle,
    )?;

    for (plan_params, input) in [
        (
            HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: other_tier,
                domain_tag: domain_tag.clone(),
                secret_output_form: None,
            },
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(small_byte_prod.clone()),
            },
        ),
        (
            HashingStagePlanParams::ExpandXof {
                expected_security_tier: other_tier,
                domain_tag: domain_tag.clone(),
                output_target: HashingXofOutputTarget::PublicBytes {
                    output_byte_length: 1,
                },
            },
            HashingInput::ExpandXof {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(small_byte_prod.clone()),
            },
        ),
    ] {
        let op = plan_params.operation_kind();
        checked_consumer_tally(
            &mut total,
            refuse(plan_params, input, "unaccepted_security_tier")?,
            op,
        )?;
    }

    for role in MerkleObjectRole::ALL {
        if !decl.accepted_object_roles().contains(&role) {
            let target_root_form = match role {
                MerkleObjectRole::Plaintext => {
                    MerkleRootForm::PlaintextAbsent { codec_kind: codec }
                }
                MerkleObjectRole::Ciphertext => MerkleRootForm::Ciphertext {
                    scheme_id,
                    codec_kind: codec,
                },
                MerkleObjectRole::Sidecar => MerkleRootForm::Sidecar {
                    scheme_id,
                    codec_kind: codec,
                },
                MerkleObjectRole::ClaimSet => MerkleRootForm::ClaimSet { codec_kind: codec },
            };
            checked_consumer_tally(
                &mut total,
                refuse(
                    HashingStagePlanParams::CommitMerkle {
                        target_root_form,
                        emit_outboard: false,
                    },
                    HashingInput::CommitMerkle {
                        payload_bytes: small_byte_prod.clone(),
                        verification_secret: None,
                    },
                    "unaccepted_object_role",
                )?,
                HashingOperationKind::CommitMerkle,
            )?;
        }
    }

    for disc in PlaintextRootDisclosureMode::ALL {
        if !decl.accepted_disclosure_modes().contains(&disc) {
            let target_root_form = match disc {
                PlaintextRootDisclosureMode::Public => {
                    MerkleRootForm::PlaintextPublic { codec_kind: codec }
                }
                PlaintextRootDisclosureMode::Keyed => MerkleRootForm::PlaintextKeyed {
                    scheme_id,
                    codec_kind: codec,
                },
                PlaintextRootDisclosureMode::Absent => {
                    MerkleRootForm::PlaintextAbsent { codec_kind: codec }
                }
            };
            checked_consumer_tally(
                &mut total,
                refuse(
                    HashingStagePlanParams::CommitMerkle {
                        target_root_form,
                        emit_outboard: false,
                    },
                    HashingInput::CommitMerkle {
                        payload_bytes: small_byte_prod.clone(),
                        verification_secret: None,
                    },
                    "unaccepted_disclosure_mode",
                )?,
                HashingOperationKind::CommitMerkle,
            )?;
        }
    }

    for ck in MerkleCodecKind::ALL {
        if !decl.accepted_codec_kinds().contains(&ck) {
            checked_consumer_tally(
                &mut total,
                refuse(
                    HashingStagePlanParams::AnswerCustodyChallenge {
                        output_codec_kind: ck,
                    },
                    HashingInput::AnswerCustodyChallenge {
                        object_bytes: small_byte_prod.clone(),
                        outboard: None,
                        challenge_request: build_merkle_custody_challenge_product(
                            Default::default(),
                        ),
                        verification_secret: None,
                    },
                    "unaccepted_codec_kind",
                )?,
                HashingOperationKind::AnswerCustodyChallenge,
            )?;
        }
    }

    for br in HashingByteInputRole::ALL {
        if !decl.accepted_byte_input_roles().contains(&br) {
            let unacc_prod =
                HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                    form: HashingByteInputForm {
                        input_role: br,
                        max_payload_bytes: 1,
                    },
                    view: HashingByteInputView {
                        input_role: br,
                        payload_bytes: Vec::new(),
                    },
                })
                .expect("valid 0B byte product");
            checked_consumer_tally(
                &mut total,
                refuse(
                    HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: decl.security_tier(),
                        domain_tag: domain_tag.clone(),
                        secret_output_form: None,
                    },
                    HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(unacc_prod),
                    },
                    "unaccepted_byte_input_role",
                )?,
                HashingOperationKind::DigestBytes64,
            )?;
        }
    }

    for cm in HashingCustomizationMode::ALL {
        if !decl.accepted_customization_modes().contains(&cm) {
            let bad_dt = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
                customization_mode: cm,
                tag_bytes: match cm {
                    HashingCustomizationMode::Uncustomized => Vec::new(),
                    HashingCustomizationMode::DomainSeparated => vec![b'x'],
                },
            })
            .expect("valid domain tag");
            checked_consumer_tally(
                &mut total,
                refuse(
                    HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: decl.security_tier(),
                        domain_tag: bad_dt,
                        secret_output_form: None,
                    },
                    HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(small_byte_prod.clone()),
                    },
                    "unaccepted_customization_mode",
                )?,
                HashingOperationKind::DigestBytes64,
            )?;
        }
    }

    let req_prod = build_merkle_custody_challenge_product(
        protocol_products::merkle_commitment::MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(MerkleCustodyChallengeForm::Request {
                scheme_id,
                codec_kind: codec,
            }),
            view: None,
        },
    );
    for (plan_params, input, label) in [
        (
            HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: decl.security_tier(),
                domain_tag: domain_tag.clone(),
                secret_output_form: None,
            },
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::SecretMaterial(
                    build_hashing_secret_input_product(Default::default()),
                ),
            },
            "confidential_source_public_output",
        ),
        (
            HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: decl.security_tier(),
                domain_tag,
                secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: 64,
                }),
            },
            HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(small_byte_prod),
            },
            "public_source_secret_output",
        ),
        (
            HashingStagePlanParams::AuditCustodyResponse,
            HashingInput::AuditCustodyResponse {
                challenge_request: req_prod.clone(),
                audit_packet: req_prod,
                verification_secret: None,
            },
            "invalid_custody_challenge_slot_phase",
        ),
        (
            HashingStagePlanParams::CommitMerkle {
                target_root_form: MerkleRootForm::PlaintextAbsent { codec_kind: codec },
                emit_outboard: true,
            },
            HashingInput::CommitMerkle {
                payload_bytes: build_hashing_byte_input_product(Default::default()),
                verification_secret: Some(build_merkle_verification_secret_product(
                    Default::default(),
                )),
            },
            "outboard_unsupported_and_unexpected_secret",
        ),
        (
            HashingStagePlanParams::VerifySliceProof {
                max_slice_bytes: 1_024,
            },
            HashingInput::VerifySliceProof {
                expected_root: build_merkle_root_product(
                    protocol_products::merkle_commitment::MerkleRootProductConstructorParamsOverrides {
                        form: Some(MerkleRootForm::Ciphertext {
                            scheme_id,
                            codec_kind: codec,
                        }),
                        view: None,
                    },
                ),
                candidate_slice: build_merkle_verified_slice_product(
                    protocol_products::merkle_commitment::MerkleVerifiedSliceProductConstructorParamsOverrides {
                        form: Some(MerkleVerifiedSliceForm::Sidecar {
                            scheme_id,
                            codec_kind: codec,
                        }),
                        view: None,
                    },
                ),
                verification_secret: None,
            },
            "expected_root_slice_mismatch",
        ),
    ] {
        let op = plan_params.operation_kind();
        checked_consumer_tally(&mut total, refuse(plan_params, input, label)?, op)?;
    }

    Ok(total)
}
