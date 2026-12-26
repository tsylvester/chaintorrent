//! Unit tests proving `DigestBytes64` and `ExpandXof` malformed receipt refusals and pre-effect `SingleUseWrapper`
//! move recovery for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor,
};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputRole, HashingCustomizationMode, HashingDigestSourceInput,
    HashingDomainTag, HashingDomainTagConstructorParams, HashingInput, HashingSecretInputForm,
    HashingSecurityTier, HashingSingleUseInputForm, HashingStagePlanParams, HashingXofOutputTarget,
    arb_malformed_hashing_byte_input_product, arb_malformed_hashing_secret_input_product,
    arb_malformed_hashing_single_use_input_product,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, IHashingPort,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;

use crate::error::CtMerkleError;

use super::build_ct_merkle_hashing_concrete;
use super::test::{
    assert_member_value_refusal_with_recovery, make_secret_single_use, make_single_use_product,
    test_key,
};

/// Covers: CR-11, EC-02, BRANCH-DIGEST-BYTES64-RECEIPT-OR-ENGINE-REFUSED@v2, BRANCH-EXPAND-XOF-RECEIPT-OR-ENGINE-REFUSED@v2
/// Contract: DigestBytes64 and ExpandXof refuse malformed public_prefix, SecretMaterial, and SingleUseMaterial receipts with ValueRefusal while returning every unconsumed SingleUseWrapper intact by move for clean single commit.
/// Arrange: deterministic minimal malformed public_prefix, malformed SecretMaterial, and malformed SingleUseMaterial products paired with intact SingleUseWrapper custody.
/// Act: invoke DigestBytes64 and ExpandXof across malformed prefix (with valid single-use source), malformed secret source, and malformed single-use source, then commit each recovered SingleUseWrapper.
/// Assert: every call matches whole outer PreEffectMember ValueRefusal HashingError equality (including intact SingleUseWrapper content equality), downcasts to CtMerkleError::HashingDeclaration with Error::source().is_some(), and every recovered SingleUseWrapper commits cleanly once under OutputEmission.
#[test]
fn digest_and_xof_refuse_malformed_receipts_and_recover_single_use_by_move() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let mut runner = TestRunner::deterministic();
    let tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::Uncustomized,
        tag_bytes: Vec::new(),
    })
    .expect("valid tag");

    let mut bad_prefix_tree = arb_malformed_hashing_byte_input_product(HashingByteInputForm {
        input_role: HashingByteInputRole::DomainMessage,
        max_payload_bytes: 64,
    })
    .new_tree(&mut runner)
    .expect("malformed prefix tree");
    while bad_prefix_tree.simplify() {}
    let malformed_prefix = bad_prefix_tree.current();

    let sec_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    let mut bad_sec_tree = arb_malformed_hashing_secret_input_product(HashingSecretInputForm {
        secret_form: sec_form,
    })
    .new_tree(&mut runner)
    .expect("malformed secret tree");
    while bad_sec_tree.simplify() {}
    let malformed_secret = bad_sec_tree.current();

    let su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: sec_form,
    };
    let mut bad_su_digest_tree =
        arb_malformed_hashing_single_use_input_product(HashingSingleUseInputForm {
            single_use_form: su_form,
        })
        .new_tree(&mut runner)
        .expect("malformed su digest tree");
    while bad_su_digest_tree.simplify() {}
    let malformed_su_digest = bad_su_digest_tree.current();
    let expected_su_d = bad_su_digest_tree
        .current()
        .into_unconsumed_single_use_wrapper();

    let mut bad_su_xof_tree =
        arb_malformed_hashing_single_use_input_product(HashingSingleUseInputForm {
            single_use_form: su_form,
        })
        .new_tree(&mut runner)
        .expect("malformed su xof tree");
    while bad_su_xof_tree.simplify() {}
    let malformed_su_xof = bad_su_xof_tree.current();
    let expected_su_x = bad_su_xof_tree
        .current()
        .into_unconsumed_single_use_wrapper();

    // Act & Assert 1: malformed public_prefix on DigestBytes64 recovers valid SingleUseMaterial by move
    let err_d_prefix = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: tag.clone(),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: Some(malformed_prefix.clone()),
                    source: HashingDigestSourceInput::SingleUseMaterial(make_single_use_product(
                        make_secret_single_use(vec![0xAA; 16]),
                    )),
                }),
            },
        )
        .expect_err("malformed prefix on DigestBytes64 must fail");
    let mut recovered_d_prefix = assert_member_value_refusal_with_recovery(
        err_d_prefix,
        vec![make_secret_single_use(vec![0xAA; 16])],
        |ct_err| {
            assert!(matches!(ct_err, CtMerkleError::HashingDeclaration(_)));
            assert!(ct_err.source().is_some());
        },
    );
    assert_eq!(recovered_d_prefix.len(), 1);
    let _ = recovered_d_prefix
        .pop()
        .expect("recovered wrapper")
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered wrapper commits cleanly");

    // Act & Assert 2: malformed public_prefix on ExpandXof recovers valid SingleUseMaterial by move
    let err_x_prefix = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: tag.clone(),
                    output_target: HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 64,
                        },
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: Some(malformed_prefix),
                    source: HashingDigestSourceInput::SingleUseMaterial(make_single_use_product(
                        make_secret_single_use(vec![0xBB; 16]),
                    )),
                }),
            },
        )
        .expect_err("malformed prefix on ExpandXof must fail");
    let mut recovered_x_prefix = assert_member_value_refusal_with_recovery(
        err_x_prefix,
        vec![make_secret_single_use(vec![0xBB; 16])],
        |ct_err| {
            assert!(matches!(ct_err, CtMerkleError::HashingDeclaration(_)));
            assert!(ct_err.source().is_some());
        },
    );
    assert_eq!(recovered_x_prefix.len(), 1);
    let _ = recovered_x_prefix
        .pop()
        .expect("recovered wrapper")
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered wrapper commits cleanly");

    // Act & Assert 3: malformed SecretMaterial on DigestBytes64
    let err_sec = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: tag.clone(),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SecretMaterial(malformed_secret),
                }),
            },
        )
        .expect_err("malformed SecretMaterial must fail");
    let _ = assert_member_value_refusal_with_recovery(err_sec, Vec::new(), |ct_err| {
        assert!(matches!(ct_err, CtMerkleError::HashingDeclaration(_)));
        assert!(ct_err.source().is_some());
    });

    // Act & Assert 4: malformed SingleUseMaterial header on DigestBytes64 and ExpandXof recovers SingleUseWrapper
    let err_su_d = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: tag.clone(),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(malformed_su_digest),
                }),
            },
        )
        .expect_err("malformed SingleUseMaterial header on DigestBytes64 must fail");
    let mut rec_su_d =
        assert_member_value_refusal_with_recovery(err_su_d, vec![expected_su_d], |ct_err| {
            assert!(matches!(ct_err, CtMerkleError::HashingDeclaration(_)));
            assert!(ct_err.source().is_some());
        });
    assert_eq!(rec_su_d.len(), 1);
    let rec_d_wrapper = rec_su_d.pop().expect("recovered su");
    assert_eq!(rec_d_wrapper.form_descriptor(), su_form);
    let _ = rec_d_wrapper
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered su commits cleanly");

    let err_su_x = concrete
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExpandXof {
                    expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: tag,
                    output_target: HashingXofOutputTarget::SecretMaterial {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 48,
                        },
                    },
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(malformed_su_xof),
                }),
            },
        )
        .expect_err("malformed SingleUseMaterial header on ExpandXof must fail");
    let mut rec_su_x =
        assert_member_value_refusal_with_recovery(err_su_x, vec![expected_su_x], |ct_err| {
            assert!(matches!(ct_err, CtMerkleError::HashingDeclaration(_)));
            assert!(ct_err.source().is_some());
        });
    assert_eq!(rec_su_x.len(), 1);
    let rec_x_wrapper = rec_su_x.pop().expect("recovered su");
    assert_eq!(rec_x_wrapper.form_descriptor(), su_form);
    let _ = rec_x_wrapper
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered su commits cleanly");
} // digest_and_xof_refuse_malformed_receipts_and_recover_single_use_by_move
