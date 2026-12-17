//! Shrinking malformed-encoding (`arb_malformed_hashing_*`, `arb_malformed_merkle_*`,
//! `arb_mismatched_merkle_custody_challenge_pair`), corrupted cryptographic domain-value, `ResumeByKey`, and
//! constant-time [`SingleUseWrapper`] recovery checks for [`super::run_hashing_consumer_contract`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    HashingByteInputForm, HashingCrossSlotRelation, HashingDigestSourceInput, HashingInput,
    HashingOperationKind, HashingSecretInputForm, HashingSingleUseInputForm,
    HashingSingleUseInputProduct, HashingSingleUseInputProductConstructorParams,
    HashingSingleUseInputView, HashingStagePlanParams, HashingXofOutputTarget,
    MAX_HASHING_SECRET_INPUT_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
    arb_malformed_hashing_byte_input_product, arb_malformed_hashing_secret_input_product,
    arb_malformed_hashing_single_use_input_product,
};
use crate::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::interface::HashingCallDeps;
use super::mock_consumer_malformed_merkle::verify_merkle_malformed_and_corrupted_refusals;
use super::mock_consumer_runner::{
    assert_port_value_refusal, checked_consumer_tally, run_seeded_consumer_proptest,
};
use super::mock_contract_impls::build_domain_tag_for_mode;
use super::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
    HashingConsumerContractParams,
};

fn build_matching_su_pair(
    is_secret: bool,
    len: usize,
) -> (SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapper) {
    if is_secret {
        let sf = SecretFormDescriptor::EntropyDraw {
            declared_byte_length: len,
        };
        let form = SingleUseFormDescriptor::Unscoped { secret_form: sf };
        let mk = || {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(sf),
                        secret_bytes: Some(vec![0x7E_u8; len]),
                    },
                ))),
            })
        };
        (form, mk(), mk())
    } else {
        let form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: len,
        };
        let mk = || {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form),
                material: Some(SingleUseMaterial::Public(vec![0x8D_u8; len])),
            })
        };
        (form, mk(), mk())
    }
}

pub(super) fn verify_malformed_corrupted_resume_and_single_use_recovery(
    call_deps: &HashingCallDeps,
    deps: &HashingConsumerContractDeps,
    params: HashingConsumerContractParams,
) -> Result<usize, HashingConsumerContractError> {
    let decl = &deps.declaration;
    let check = HashingConsumerContractCheck::MalformedOrInvalidValueRefused;
    let key = build_stage_idempotency_key(Default::default());
    let mut total = 0_usize;

    let codec = *decl
        .accepted_codec_kinds()
        .iter()
        .next()
        .expect("non-empty accepted_codec_kinds");
    let byte_role = *decl
        .accepted_byte_input_roles()
        .iter()
        .next()
        .expect("non-empty accepted_byte_input_roles");
    let cust = *decl
        .accepted_customization_modes()
        .iter()
        .next()
        .expect("non-empty accepted_customization_modes");
    let domain_tag = build_domain_tag_for_mode(cust, decl.max_domain_tag_bytes());
    let tier = decl.security_tier();

    // 1. ResumeByKey across all 7 operations refused as ValueRefusal.
    for plan_params in [
        HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextAbsent { codec_kind: codec },
            emit_outboard: false,
        },
        HashingStagePlanParams::ExtractVerifiedSlice { max_slice_bytes: 0 },
        HashingStagePlanParams::VerifySliceProof { max_slice_bytes: 0 },
        HashingStagePlanParams::AnswerCustodyChallenge {
            output_codec_kind: codec,
        },
        HashingStagePlanParams::AuditCustodyResponse,
        HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: tier,
            domain_tag: domain_tag.clone(),
            secret_output_form: None,
        },
        HashingStagePlanParams::ExpandXof {
            expected_security_tier: tier,
            domain_tag: domain_tag.clone(),
            output_target: HashingXofOutputTarget::PublicBytes {
                output_byte_length: 1,
            },
        },
    ] {
        let op = plan_params.operation_kind();
        checked_consumer_tally(
            &mut total,
            assert_port_value_refusal(
                deps,
                check,
                plan_params,
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::ResumeByKey,
                },
                Some(&[]),
                "resume_by_key_refusal",
            )?,
            op,
        )?;
    }

    // 2. Shrinking malformed single-family products + constant-time SingleUseWrapper recovery.
    let byte_form = HashingByteInputForm {
        input_role: byte_role,
        max_payload_bytes: 32.min(u32::try_from(decl.max_public_input_bytes()).unwrap_or(32)),
    };
    let dt_byte = domain_tag.clone();
    let c_byte = run_seeded_consumer_proptest(
        params,
        check,
        HashingOperationKind::DigestBytes64,
        arb_malformed_hashing_byte_input_product(byte_form),
        |bad_byte_prod| {
            let mut cnt = 0_usize;
            cnt += assert_port_value_refusal(
                deps,
                check,
                HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: tier,
                    domain_tag: dt_byte.clone(),
                    secret_output_form: None,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(bad_byte_prod.clone()),
                    }),
                },
                None,
                "malformed_byte_input_source",
            )?;

            let su_len = decl
                .max_single_use_input_bytes()
                .min(MAX_HASHING_SINGLE_USE_INPUT_BYTES)
                .clamp(1, 16);
            let (su_form, sent_su, expected_su) = build_matching_su_pair(false, su_len);
            let su_prod = HashingSingleUseInputProduct::try_new(
                HashingSingleUseInputProductConstructorParams {
                    form: HashingSingleUseInputForm {
                        single_use_form: su_form,
                    },
                    view: HashingSingleUseInputView {
                        single_use_input: sent_su,
                    },
                },
            )
            .expect("valid single-use input");
            cnt += assert_port_value_refusal(
                deps,
                HashingConsumerContractCheck::SingleUseInputsRecoveredOnRefusal,
                HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: tier,
                    domain_tag: dt_byte.clone(),
                    secret_output_form: None,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                        public_prefix: Some(bad_byte_prod),
                        source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
                    }),
                },
                Some(&[expected_su]),
                "malformed_prefix_recovers_single_use_source",
            )?;
            Ok(cnt)
        },
    )?;
    checked_consumer_tally(&mut total, c_byte, HashingOperationKind::DigestBytes64)?;

    let su_len = decl
        .max_single_use_input_bytes()
        .min(MAX_HASHING_SINGLE_USE_INPUT_BYTES)
        .clamp(1, 16);
    let su_pub_form = HashingSingleUseInputForm {
        single_use_form: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: su_len,
        },
    };
    let dt_su = domain_tag.clone();
    let c_su = run_seeded_consumer_proptest(
        params,
        check,
        HashingOperationKind::DigestBytes64,
        arb_malformed_hashing_single_use_input_product(su_pub_form),
        |bad_su_prod| {
            assert_port_value_refusal(
                deps,
                check,
                HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: tier,
                    domain_tag: dt_su.clone(),
                    secret_output_form: None,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::SingleUseMaterial(bad_su_prod),
                    }),
                },
                None,
                "malformed_single_use_input",
            )
        },
    )?;
    checked_consumer_tally(&mut total, c_su, HashingOperationKind::DigestBytes64)?;

    if decl
        .cross_slot_relations()
        .contains(&HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput)
    {
        let sec_len = decl
            .max_secret_input_bytes()
            .min(MAX_HASHING_SECRET_INPUT_BYTES)
            .clamp(1, 16);
        let sec_form = HashingSecretInputForm {
            secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: sec_len,
            },
        };
        let dt_sec = domain_tag.clone();
        let c_sec = run_seeded_consumer_proptest(
            params,
            check,
            HashingOperationKind::ExpandXof,
            arb_malformed_hashing_secret_input_product(sec_form),
            |bad_sec_prod| {
                assert_port_value_refusal(
                    deps,
                    check,
                    HashingStagePlanParams::ExpandXof {
                        expected_security_tier: tier,
                        domain_tag: dt_sec.clone(),
                        output_target: HashingXofOutputTarget::SecretMaterial {
                            output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: 1,
                            },
                        },
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SecretMaterial(bad_sec_prod),
                        }),
                    },
                    None,
                    "malformed_secret_input",
                )
            },
        )?;
        checked_consumer_tally(&mut total, c_sec, HashingOperationKind::ExpandXof)?;

        let (su_sec_form, sent_sec_su, expected_sec_su) = build_matching_su_pair(true, su_len);
        let su_sec_prod =
            HashingSingleUseInputProduct::try_new(HashingSingleUseInputProductConstructorParams {
                form: HashingSingleUseInputForm {
                    single_use_form: su_sec_form,
                },
                view: HashingSingleUseInputView {
                    single_use_input: sent_sec_su,
                },
            })
            .expect("valid secret-backed single-use input");
        checked_consumer_tally(
            &mut total,
            assert_port_value_refusal(
                deps,
                HashingConsumerContractCheck::SingleUseInputsRecoveredOnRefusal,
                HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: tier,
                    domain_tag,
                    secret_output_form: None,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::SingleUseMaterial(su_sec_prod),
                    }),
                },
                Some(&[expected_sec_su]),
                "confidential_single_use_refusal_recovery",
            )?,
            HashingOperationKind::DigestBytes64,
        )?;
    }

    let merkle_verified = verify_merkle_malformed_and_corrupted_refusals(call_deps, deps, params)?;
    checked_consumer_tally(
        &mut total,
        merkle_verified,
        HashingOperationKind::CommitMerkle,
    )?;
    Ok(total)
}
