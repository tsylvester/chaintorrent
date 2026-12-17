//! Declared byte-ceiling exact-bound acceptance and just-outside-bound refusal checks across all eight `hashing-port`
//! byte ceilings for [`super::run_hashing_consumer_contract`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

use crate::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputView, HashingCustomizationMode, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingInput, HashingOperationKind,
    HashingSingleUseInputForm, HashingSingleUseInputProduct,
    HashingSingleUseInputProductConstructorParams, HashingSingleUseInputView,
    HashingStagePlanParams, HashingXofOutputTarget, MAX_HASHING_DOMAIN_TAG_BYTES,
    MAX_HASHING_PUBLIC_INPUT_BYTES, MAX_HASHING_SINGLE_USE_INPUT_BYTES,
    MAX_HASHING_XOF_OUTPUT_BYTES, arb_malformed_hashing_byte_input_product,
    arb_malformed_hashing_single_use_input_product,
};
use crate::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::interface::HashingCallDeps;
use super::mock_consumer_bounds_secret_and_slice::verify_confidential_and_slice_bounds;
use super::mock_consumer_runner::{
    assert_call_accepted, assert_port_value_refusal, checked_consumer_tally,
};
use super::mock_contract_impls::build_domain_tag_for_mode;
use super::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
};

pub(super) fn verify_declared_boundary_acceptance_and_refusal(
    call_deps: &HashingCallDeps,
    deps: &HashingConsumerContractDeps,
) -> Result<usize, HashingConsumerContractError> {
    let decl = &deps.declaration;
    let check = HashingConsumerContractCheck::DeclaredBoundaryAcceptanceAndRefusal;
    let key = build_stage_idempotency_key(Default::default());
    let mut runner = TestRunner::deterministic();
    let mut total = 0_usize;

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

    // 1. max_public_input_bytes: 0 and max accepted; max + 1 refused.
    let max_pub = decl
        .max_public_input_bytes()
        .min(MAX_HASHING_PUBLIC_INPUT_BYTES);
    let max_pub_u32 = u32::try_from(max_pub).expect("max_public_input_bytes fits u32");
    for (bound_max, payload_len) in [(0_u32, 0_usize), (max_pub_u32, max_pub.min(65_536))] {
        let prod = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role: byte_role,
                max_payload_bytes: bound_max,
            },
            view: HashingByteInputView {
                input_role: byte_role,
                payload_bytes: vec![0x31_u8; payload_len],
            },
        })
        .expect("valid exact-bound public byte input");
        checked_consumer_tally(
            &mut total,
            assert_call_accepted(
                call_deps,
                deps,
                check,
                HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: tier,
                    domain_tag: domain_tag.clone(),
                    secret_output_form: None,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(prod),
                    }),
                },
                "public_input_exact_bound",
            )?,
            HashingOperationKind::DigestBytes64,
        )?;
    }
    let over_pub_prod = if max_pub < MAX_HASHING_PUBLIC_INPUT_BYTES {
        HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role: byte_role,
                max_payload_bytes: max_pub_u32 + 1,
            },
            view: HashingByteInputView {
                input_role: byte_role,
                payload_bytes: vec![0x32_u8; (max_pub + 1).min(65_537)],
            },
        })
        .expect("valid product above member public bound")
    } else {
        arb_malformed_hashing_byte_input_product(HashingByteInputForm {
            input_role: byte_role,
            max_payload_bytes: max_pub_u32.saturating_add(1),
        })
        .new_tree(&mut runner)
        .expect("over-ceiling public byte form")
        .current()
    };
    checked_consumer_tally(
        &mut total,
        assert_port_value_refusal(
            deps,
            check,
            HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: tier,
                domain_tag: domain_tag.clone(),
                secret_output_form: None,
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(over_pub_prod),
                }),
            },
            None,
            "public_input_over_bound",
        )?,
        HashingOperationKind::DigestBytes64,
    )?;

    // 2. max_domain_tag_bytes: exact bounds accepted; max + 1 refused.
    if decl
        .accepted_customization_modes()
        .contains(&HashingCustomizationMode::DomainSeparated)
    {
        let max_dom = decl
            .max_domain_tag_bytes()
            .min(MAX_HASHING_DOMAIN_TAG_BYTES);
        for len in [1_usize, max_dom] {
            let dt = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
                customization_mode: HashingCustomizationMode::DomainSeparated,
                tag_bytes: vec![b'd'; len],
            })
            .expect("valid exact-bound domain tag");
            let byte_prod =
                HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                    form: HashingByteInputForm {
                        input_role: byte_role,
                        max_payload_bytes: 8,
                    },
                    view: HashingByteInputView {
                        input_role: byte_role,
                        payload_bytes: vec![0x10_u8; 2],
                    },
                })
                .expect("valid small byte input");
            checked_consumer_tally(
                &mut total,
                assert_call_accepted(
                    call_deps,
                    deps,
                    check,
                    HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: tier,
                        domain_tag: dt,
                        secret_output_form: None,
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                            public_prefix: None,
                            source: HashingDigestSourceInput::PublicBytes(byte_prod),
                        }),
                    },
                    "domain_tag_exact_bound",
                )?,
                HashingOperationKind::DigestBytes64,
            )?;
        }
        if max_dom < MAX_HASHING_DOMAIN_TAG_BYTES {
            let over_dt = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
                customization_mode: HashingCustomizationMode::DomainSeparated,
                tag_bytes: vec![b'd'; max_dom + 1],
            })
            .expect("valid domain tag above member bound");
            let byte_prod =
                HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                    form: HashingByteInputForm {
                        input_role: byte_role,
                        max_payload_bytes: 8,
                    },
                    view: HashingByteInputView {
                        input_role: byte_role,
                        payload_bytes: vec![0x10_u8; 2],
                    },
                })
                .expect("valid small byte input");
            checked_consumer_tally(
                &mut total,
                assert_port_value_refusal(
                    deps,
                    check,
                    HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: tier,
                        domain_tag: over_dt,
                        secret_output_form: None,
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                            public_prefix: None,
                            source: HashingDigestSourceInput::PublicBytes(byte_prod),
                        }),
                    },
                    None,
                    "domain_tag_over_bound",
                )?,
                HashingOperationKind::DigestBytes64,
            )?;
        } else if HashingDomainTag::try_new(HashingDomainTagConstructorParams {
            customization_mode: HashingCustomizationMode::DomainSeparated,
            tag_bytes: vec![b'd'; max_dom + 1],
        })
        .is_ok()
        {
            return Err(HashingConsumerContractError {
                failed_check: check,
                operation: HashingOperationKind::DigestBytes64,
                detail: String::from("domain tag ceiling max + 1 was unexpectedly admitted"),
            });
        } else {
            checked_consumer_tally(&mut total, 1, HashingOperationKind::DigestBytes64)?;
        }
    }

    // 3. max_xof_output_bytes: 1 and max accepted; 0 and max + 1 refused.
    let max_xof = decl
        .max_xof_output_bytes()
        .min(MAX_HASHING_XOF_OUTPUT_BYTES);
    let max_xof_u32 = u32::try_from(max_xof).expect("max_xof_output_bytes fits u32");
    let small_pub_src = || {
        HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role: byte_role,
                max_payload_bytes: 16,
            },
            view: HashingByteInputView {
                input_role: byte_role,
                payload_bytes: vec![0x44_u8; 4],
            },
        })
        .expect("valid 4B byte input")
    };
    for ok_len in [1_u32, max_xof_u32] {
        checked_consumer_tally(
            &mut total,
            assert_call_accepted(
                call_deps,
                deps,
                check,
                HashingStagePlanParams::ExpandXof {
                    expected_security_tier: tier,
                    domain_tag: domain_tag.clone(),
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: ok_len,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(small_pub_src()),
                    }),
                },
                "xof_output_exact_bound",
            )?,
            HashingOperationKind::ExpandXof,
        )?;
    }
    for bad_len in [0_u32, max_xof_u32.saturating_add(1)] {
        checked_consumer_tally(
            &mut total,
            assert_port_value_refusal(
                deps,
                check,
                HashingStagePlanParams::ExpandXof {
                    expected_security_tier: tier,
                    domain_tag: domain_tag.clone(),
                    output_target: HashingXofOutputTarget::PublicBytes {
                        output_byte_length: bad_len,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(small_pub_src()),
                    }),
                },
                None,
                "xof_output_outside_bound",
            )?,
            HashingOperationKind::ExpandXof,
        )?;
    }

    // 4. max_single_use_input_bytes: 1 and max accepted; 0 and max + 1 refused with recovery.
    let max_su = decl
        .max_single_use_input_bytes()
        .min(MAX_HASHING_SINGLE_USE_INPUT_BYTES);
    for ok_su_len in [1_usize, max_su] {
        let su_form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: ok_su_len,
        };
        let su_wrap = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(vec![0x51_u8; ok_su_len])),
        });
        let su_prod =
            HashingSingleUseInputProduct::try_new(HashingSingleUseInputProductConstructorParams {
                form: HashingSingleUseInputForm {
                    single_use_form: su_form,
                },
                view: HashingSingleUseInputView {
                    single_use_input: su_wrap,
                },
            })
            .expect("valid exact-bound single-use product");
        checked_consumer_tally(
            &mut total,
            assert_call_accepted(
                call_deps,
                deps,
                check,
                HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: tier,
                    domain_tag: domain_tag.clone(),
                    secret_output_form: None,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::SingleUseMaterial(su_prod),
                    }),
                },
                "single_use_exact_bound",
            )?,
            HashingOperationKind::DigestBytes64,
        )?;
    }
    for bad_su_len in [0_usize, max_su + 1] {
        let bad_su_form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: bad_su_len,
        };
        let bad_su_prod = if (1..=MAX_HASHING_SINGLE_USE_INPUT_BYTES).contains(&bad_su_len) {
            let wrap = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(bad_su_form),
                material: Some(SingleUseMaterial::Public(vec![0x52_u8; bad_su_len])),
            });
            HashingSingleUseInputProduct::try_new(HashingSingleUseInputProductConstructorParams {
                form: HashingSingleUseInputForm {
                    single_use_form: bad_su_form,
                },
                view: HashingSingleUseInputView {
                    single_use_input: wrap,
                },
            })
            .expect("valid product above member single-use ceiling")
        } else {
            arb_malformed_hashing_single_use_input_product(HashingSingleUseInputForm {
                single_use_form: bad_su_form,
            })
            .new_tree(&mut runner)
            .expect("out-of-bounds single-use form product")
            .current()
        };
        checked_consumer_tally(
            &mut total,
            assert_port_value_refusal(
                deps,
                check,
                HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: tier,
                    domain_tag: domain_tag.clone(),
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
                "single_use_outside_bound",
            )?,
            HashingOperationKind::DigestBytes64,
        )?;
    }

    let more_verified = verify_confidential_and_slice_bounds(call_deps, deps, &domain_tag)?;
    checked_consumer_tally(&mut total, more_verified, HashingOperationKind::ExpandXof)?;
    Ok(total)
}
