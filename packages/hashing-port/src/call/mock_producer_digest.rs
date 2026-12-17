//! Seeded `proptest` `DigestBytes64` and `ExpandXof` producer-contract sweeps across public, secret, and single-use
//! input sources for [`super::run_hashing_producer_contract`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use proptest::prelude::Strategy;

use crate::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingByteInputForm, HashingCrossSlotRelation,
    HashingDigestSourceInput, HashingInput, HashingMemberDeclaration, HashingOperationKind,
    HashingSecretInputForm, HashingSingleUseInputForm, HashingStagePlanParams,
    HashingXofOutputTarget, MAX_HASHING_PUBLIC_INPUT_BYTES, MAX_HASHING_SECRET_INPUT_BYTES,
    MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
    MAX_HASHING_XOF_OUTPUT_BYTES, arb_hashing_byte_input_product, arb_hashing_secret_input_product,
    arb_hashing_single_use_input_product,
};
use crate::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::interface::HashingCallDeps;
use super::mock_contract_impls::build_domain_tag_for_mode;
use super::mock_contract_interface::{
    HashingProducerContractCheck, HashingProducerContractError, HashingProducerContractParams,
};
use super::mock_producer_runner::{
    checked_producer_tally_pub, invoke_and_verify_producer_case, run_seeded_producer_proptest_pub,
};

pub(super) fn run_digest_and_xof_producer_profiles(
    call_deps: &HashingCallDeps,
    decl: &HashingMemberDeclaration,
    params: HashingProducerContractParams,
) -> Result<usize, HashingProducerContractError> {
    let mut total = 0_usize;
    let Some(&byte_role) = decl.accepted_byte_input_roles().iter().next() else {
        return Err(HashingProducerContractError {
            failed_check: HashingProducerContractCheck::NoAcceptedOperationCovered,
            operation: HashingOperationKind::DigestBytes64,
            detail: String::from("declaration accepted zero byte_input_roles"),
        });
    };
    let max_pub = decl
        .max_public_input_bytes()
        .min(MAX_HASHING_PUBLIC_INPUT_BYTES)
        .min(4_096);
    let pub_form = HashingByteInputForm {
        input_role: byte_role,
        max_payload_bytes: u32::try_from(max_pub).unwrap_or(1_024),
    };
    let prefix_form = HashingByteInputForm {
        input_role: byte_role,
        max_payload_bytes: u32::try_from(max_pub.min(256)).unwrap_or(64),
    };
    let pub_xof_len = u32::try_from(
        decl.max_xof_output_bytes()
            .min(MAX_HASHING_XOF_OUTPUT_BYTES)
            .clamp(1, 96),
    )
    .unwrap_or(32);
    let tier = decl.security_tier();
    let key = build_stage_idempotency_key(Default::default());
    let admits_confidential = decl
        .cross_slot_relations()
        .contains(&HashingCrossSlotRelation::ConfidentialSourceRequiresSecretOutput);

    for &cust_mode in decl.accepted_customization_modes() {
        let domain_tag = build_domain_tag_for_mode(cust_mode, decl.max_domain_tag_bytes());

        let pub_strategy = (
            arb_hashing_byte_input_product(pub_form),
            arb_hashing_byte_input_product(prefix_form),
        )
            .boxed();
        let dt_pub = domain_tag.clone();
        let c_pub = run_seeded_producer_proptest_pub(
            params,
            HashingOperationKind::DigestBytes64,
            pub_strategy,
            |(src_prod, pfx_prod)| {
                let mut cnt = 0_usize;
                for pfx in [None, Some(pfx_prod)] {
                    let _ = invoke_and_verify_producer_case(
                        call_deps,
                        decl,
                        HashingStagePlanParams::DigestBytes64 {
                            expected_security_tier: tier,
                            domain_tag: dt_pub.clone(),
                            secret_output_form: None,
                        },
                        HashingPortPayload {
                            idempotency_key: key,
                            envelope: HashingInvocationEnvelope::Fresh(
                                HashingInput::DigestBytes64 {
                                    public_prefix: pfx.clone(),
                                    source: HashingDigestSourceInput::PublicBytes(src_prod.clone()),
                                },
                            ),
                        },
                        None,
                    )?;
                    checked_producer_tally_pub(&mut cnt, 1, HashingOperationKind::DigestBytes64)?;

                    let _ = invoke_and_verify_producer_case(
                        call_deps,
                        decl,
                        HashingStagePlanParams::ExpandXof {
                            expected_security_tier: tier,
                            domain_tag: dt_pub.clone(),
                            output_target: HashingXofOutputTarget::PublicBytes {
                                output_byte_length: pub_xof_len,
                            },
                        },
                        HashingPortPayload {
                            idempotency_key: key,
                            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                                public_prefix: pfx,
                                source: HashingDigestSourceInput::PublicBytes(src_prod.clone()),
                            }),
                        },
                        None,
                    )?;
                    checked_producer_tally_pub(&mut cnt, 1, HashingOperationKind::ExpandXof)?;
                }
                Ok(cnt)
            },
        )?;
        checked_producer_tally_pub(&mut total, c_pub, HashingOperationKind::DigestBytes64)?;

        let su_pub_len = decl
            .max_single_use_input_bytes()
            .min(MAX_HASHING_SINGLE_USE_INPUT_BYTES)
            .clamp(1, 48);
        let su_pub_form = HashingSingleUseInputForm {
            single_use_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: su_pub_len,
            },
        };
        let dt_su_pub = domain_tag.clone();
        let c_su_pub = run_seeded_producer_proptest_pub(
            params,
            HashingOperationKind::DigestBytes64,
            (
                arb_hashing_single_use_input_product(su_pub_form),
                arb_hashing_single_use_input_product(su_pub_form),
            )
                .boxed(),
            |(su_d, su_x)| {
                let _ = invoke_and_verify_producer_case(
                    call_deps,
                    decl,
                    HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: tier,
                        domain_tag: dt_su_pub.clone(),
                        secret_output_form: None,
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SingleUseMaterial(su_d),
                        }),
                    },
                    None,
                )?;
                let _ = invoke_and_verify_producer_case(
                    call_deps,
                    decl,
                    HashingStagePlanParams::ExpandXof {
                        expected_security_tier: tier,
                        domain_tag: dt_su_pub.clone(),
                        output_target: HashingXofOutputTarget::PublicBytes {
                            output_byte_length: pub_xof_len,
                        },
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                            public_prefix: None,
                            source: HashingDigestSourceInput::SingleUseMaterial(su_x),
                        }),
                    },
                    None,
                )?;
                Ok(2)
            },
        )?;
        checked_producer_tally_pub(&mut total, c_su_pub, HashingOperationKind::ExpandXof)?;

        if admits_confidential {
            let sec_in_len = decl
                .max_secret_input_bytes()
                .min(MAX_HASHING_SECRET_INPUT_BYTES)
                .clamp(1, 32);
            let sec_in_form = HashingSecretInputForm {
                secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: sec_in_len,
                },
            };
            let sec_xof_len = decl
                .max_secret_xof_output_bytes()
                .min(MAX_HASHING_SECRET_XOF_OUTPUT_BYTES)
                .clamp(1, 48);
            let sec_xof_out_form = SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: sec_xof_len,
            };
            let su_sec_len = decl
                .max_single_use_input_bytes()
                .min(MAX_HASHING_SINGLE_USE_INPUT_BYTES)
                .clamp(1, 32);
            let su_sec_form = HashingSingleUseInputForm {
                single_use_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::EntropyDraw {
                        declared_byte_length: su_sec_len,
                    },
                },
            };
            let can_secret_digest = decl
                .max_secret_xof_output_bytes()
                .min(MAX_HASHING_SECRET_XOF_OUTPUT_BYTES)
                >= BYTES64_DIGEST_BYTE_LENGTH;
            let dt_sec = domain_tag;
            let c_sec = run_seeded_producer_proptest_pub(
                params,
                HashingOperationKind::ExpandXof,
                (
                    arb_hashing_secret_input_product(sec_in_form),
                    arb_hashing_single_use_input_product(su_sec_form),
                    arb_hashing_single_use_input_product(su_sec_form),
                )
                    .boxed(),
                |(sec_prod, su_sec_a, su_sec_b)| {
                    let mut cnt = 0_usize;
                    if can_secret_digest {
                        let digest_sec_out = SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: BYTES64_DIGEST_BYTE_LENGTH,
                        };
                        let _ = invoke_and_verify_producer_case(
                            call_deps,
                            decl,
                            HashingStagePlanParams::DigestBytes64 {
                                expected_security_tier: tier,
                                domain_tag: dt_sec.clone(),
                                secret_output_form: Some(digest_sec_out),
                            },
                            HashingPortPayload {
                                idempotency_key: key,
                                envelope: HashingInvocationEnvelope::Fresh(
                                    HashingInput::DigestBytes64 {
                                        public_prefix: None,
                                        source: HashingDigestSourceInput::SecretMaterial(
                                            sec_prod.clone(),
                                        ),
                                    },
                                ),
                            },
                            None,
                        )?;
                        let _ = invoke_and_verify_producer_case(
                            call_deps,
                            decl,
                            HashingStagePlanParams::DigestBytes64 {
                                expected_security_tier: tier,
                                domain_tag: dt_sec.clone(),
                                secret_output_form: Some(digest_sec_out),
                            },
                            HashingPortPayload {
                                idempotency_key: key,
                                envelope: HashingInvocationEnvelope::Fresh(
                                    HashingInput::DigestBytes64 {
                                        public_prefix: None,
                                        source: HashingDigestSourceInput::SingleUseMaterial(
                                            su_sec_a,
                                        ),
                                    },
                                ),
                            },
                            None,
                        )?;
                        checked_producer_tally_pub(
                            &mut cnt,
                            2,
                            HashingOperationKind::DigestBytes64,
                        )?;
                    }
                    let _ = invoke_and_verify_producer_case(
                        call_deps,
                        decl,
                        HashingStagePlanParams::ExpandXof {
                            expected_security_tier: tier,
                            domain_tag: dt_sec.clone(),
                            output_target: HashingXofOutputTarget::SecretMaterial {
                                output_secret_form: sec_xof_out_form,
                            },
                        },
                        HashingPortPayload {
                            idempotency_key: key,
                            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                                public_prefix: None,
                                source: HashingDigestSourceInput::SecretMaterial(sec_prod),
                            }),
                        },
                        None,
                    )?;
                    let _ = invoke_and_verify_producer_case(
                        call_deps,
                        decl,
                        HashingStagePlanParams::ExpandXof {
                            expected_security_tier: tier,
                            domain_tag: dt_sec.clone(),
                            output_target: HashingXofOutputTarget::SecretMaterial {
                                output_secret_form: sec_xof_out_form,
                            },
                        },
                        HashingPortPayload {
                            idempotency_key: key,
                            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                                public_prefix: None,
                                source: HashingDigestSourceInput::SingleUseMaterial(su_sec_b),
                            }),
                        },
                        None,
                    )?;
                    checked_producer_tally_pub(&mut cnt, 2, HashingOperationKind::ExpandXof)?;
                    Ok(cnt)
                },
            )?;
            checked_producer_tally_pub(&mut total, c_sec, HashingOperationKind::ExpandXof)?;
        }
    }
    Ok(total)
}
