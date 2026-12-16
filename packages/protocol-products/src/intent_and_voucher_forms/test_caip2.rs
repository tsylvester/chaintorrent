//! Unit tests for `Caip2ChainId`, closed bounded form descriptors (`SignedIntentFormDescriptor`, `ClaimVoucherFormDescriptor`), and typed-view `CAIP-2` / nonce / verifier projections (`BS32@v2`, `LC-13@v2`, `PC-03@v2`, `X33@v2`, `XA-01@v2`).

#![allow(clippy::expect_used)]

use std::cmp::Ordering;
use std::collections::BTreeSet;

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, FieldDescriptor, build_byte_length_bounds,
};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};

use super::{
    BaseDualSignedClaimVoucherViewOverrides, Caip2ChainId, Caip2ChainIdConstructorParamsOverrides,
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, ClaimVoucherView,
    EvmSignedIntentViewOverrides, IntentAndVoucherDomain, IntentAndVoucherFormsError,
    IntentNonceConstructorParamsOverrides, MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES,
    MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES, MAX_CAIP2_CHAIN_ID_BYTES,
    MAX_CLASSICAL_SIGNATURE_BYTES, MAX_EVM_SIGNED_INTENT_ABI_BYTES,
    MAX_EVM_SIGNED_INTENT_ENCODED_BYTES, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MAX_PQ_SIGNED_INTENT_ABI_BYTES, MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, MAX_SIGNATURE_BYTES,
    MIN_CAIP2_CHAIN_ID_BYTES, MIN_CLASSICAL_SIGNATURE_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
    MIN_SIGNATURE_BYTES, PQ_CLAIM_VOUCHER_ABI_BYTES, PQ_CLAIM_VOUCHER_ENCODED_BYTES,
    PqClaimVoucherViewOverrides, PqSignedIntentViewOverrides, SignedIntentFormDescriptor,
    SignedIntentView, VoucherNonceConstructorParamsOverrides,
    build_base_dual_signed_claim_voucher_view, build_caip2_chain_id,
    build_caip2_chain_id_constructor_params, build_evm_signed_intent_view, build_intent_nonce,
    build_pq_claim_voucher_view, build_pq_signed_intent_view, build_voucher_nonce,
};

/// Covers: BS32@v2, XA-01@v2, BRANCH-CAIP2-CHAIN-ID-TRY-NEW-ZERO-REFUSAL, BRANCH-CAIP2-CHAIN-ID-TRY-NEW-VALID, BRANCH-CAIP2-CHAIN-ID-PARSE-SYNTAX-REFUSAL, BRANCH-CAIP2-CHAIN-ID-PARSE-UNKNOWN-NAMESPACE, BRANCH-CAIP2-CHAIN-ID-PARSE-INVALID-REFERENCE, BRANCH-CAIP2-CHAIN-ID-PARSE-ZERO-CHAIN-ID, BRANCH-CAIP2-CHAIN-ID-PARSE-VALID-AND-PROJECTION
/// Contract: Caip2ChainId::try_new refuses zero chain IDs and formats canonical <namespace>:<chain_id>, while Caip2ChainId::try_from_caip2_text enforces 5..=41B CAIP-2 ASCII syntax, admitted {"eip155", "chainpq"} namespaces, canonical non-leading-zero decimal u64 references, and chain_id >= 1.
/// Arrange: zero and positive Caip2ChainIdConstructorParams, built Caip2ChainId defaults, syntax-invalid strings (4B, 42B, no colon, double colon, uppercase namespace, invalid reference char), unknown namespace "solana:101", invalid decimal references ("eip155:mainnet", "chainpq:01", "eip155:18446744073709551616"), zero chain ID "chainpq:0", and valid "eip155:8453" and "chainpq:18446744073709551615".
/// Act: invoke Caip2ChainId::try_new, Caip2ChainId::try_from_caip2_text, TryFrom<&str>, and accessor/Display projections.
/// Assert: bounds equal 5..=41, every malformed input returns its exact typed IntentAndVoucherFormsError variant, and valid constructed/parsed Caip2ChainId values match across namespace, chain_id, reference, as_caip2_text, and Display.
#[test]
fn caip2_chain_id_try_new_and_parse_enforce_grammar_namespace_canonical_decimal_and_nonzero_chain_id()
 {
    // Arrange
    let zero_params =
        build_caip2_chain_id_constructor_params(Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::Eip155),
            chain_id: Some(0),
        });
    let built_default = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default());
    let max_pq = Caip2ChainId::try_new(build_caip2_chain_id_constructor_params(
        Caip2ChainIdConstructorParamsOverrides {
            namespace: Some(Caip2ChainNamespace::ChainPq),
            chain_id: Some(u64::MAX),
        },
    ))
    .expect("valid max chain_id");
    let over_max_str = format!("chainpq:{}", "1".repeat(34));

    // Act
    let r_zero_new = Caip2ChainId::try_new(zero_params);
    let r_too_short = Caip2ChainId::try_from_caip2_text("ab:1");
    let r_too_long = Caip2ChainId::try_from_caip2_text(&over_max_str);
    let r_no_colon = Caip2ChainId::try_from_caip2_text("eip1558453");
    let r_two_colons = Caip2ChainId::try_from_caip2_text("eip155:84:53");
    let r_upper_ns = Caip2ChainId::try_from_caip2_text("EIP155:8453");
    let r_bad_ref_char = Caip2ChainId::try_from_caip2_text("eip155:84+53");
    let r_unknown_ns = Caip2ChainId::try_from_caip2_text("solana:101");
    let r_alpha_ref = Caip2ChainId::try_from_caip2_text("eip155:mainnet");
    let r_leading_zero = Caip2ChainId::try_from("chainpq:01");
    let r_u64_overflow = Caip2ChainId::try_from_caip2_text("eip155:18446744073709551616");
    let r_zero_parsed = Caip2ChainId::try_from_caip2_text("chainpq:0");
    let parsed_base = Caip2ChainId::try_from("eip155:8453").expect("valid eip155:8453");
    let parsed_max_pq =
        Caip2ChainId::try_from_caip2_text("chainpq:18446744073709551615").expect("valid max pq");

    // Assert
    assert_eq!(MIN_CAIP2_CHAIN_ID_BYTES, 5);
    assert_eq!(MAX_CAIP2_CHAIN_ID_BYTES, 41);
    assert_eq!(r_zero_new, Err(IntentAndVoucherFormsError::ZeroChainId));
    assert_eq!(
        r_too_short,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length: 4 })
    );
    assert_eq!(
        r_too_long,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length: 42 })
    );
    assert_eq!(
        r_no_colon,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length: 10 })
    );
    assert_eq!(
        r_two_colons,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length: 12 })
    );
    assert_eq!(
        r_upper_ns,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length: 11 })
    );
    assert_eq!(
        r_bad_ref_char,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length: 12 })
    );
    assert_eq!(
        r_unknown_ns,
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::Caip2ChainNamespace,
            unrecognized_name: String::from("solana"),
        })
    );
    assert_eq!(
        r_alpha_ref,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainReference {
            namespace: Caip2ChainNamespace::Eip155,
            byte_length: 7,
        })
    );
    assert_eq!(
        r_leading_zero,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainReference {
            namespace: Caip2ChainNamespace::ChainPq,
            byte_length: 2,
        })
    );
    assert_eq!(
        r_u64_overflow,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainReference {
            namespace: Caip2ChainNamespace::Eip155,
            byte_length: 20,
        })
    );
    assert_eq!(r_zero_parsed, Err(IntentAndVoucherFormsError::ZeroChainId));
    assert_eq!(parsed_base, built_default);
    assert_eq!(parsed_base.namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(parsed_base.chain_id(), 8_453);
    assert_eq!(parsed_base.reference(), "8453");
    assert_eq!(parsed_base.as_caip2_text(), "eip155:8453");
    assert_eq!(parsed_base.to_string(), "eip155:8453");
    assert_eq!(parsed_max_pq, max_pq);
    assert_eq!(parsed_max_pq.namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(parsed_max_pq.chain_id(), u64::MAX);
    assert_eq!(
        parsed_max_pq.as_caip2_text(),
        "chainpq:18446744073709551615"
    );
} // caip2_chain_id_try_new_and_parse_enforce_grammar_namespace_canonical_decimal_and_nonzero_chain_id

/// Covers: BS32@v2, LC-13@v2, XA-01@v2, BRANCH-SIGNED-INTENT-ADMIT-CAIP2-PARSE-REFUSAL, BRANCH-SIGNED-INTENT-ADMIT-CAIP2-NAMESPACE-MISMATCH, BRANCH-SIGNED-INTENT-ADMIT-CAIP2-VALID, BRANCH-SIGNED-INTENT-VIEW-CAIP2-ZERO-CHAIN-ID, BRANCH-SIGNED-INTENT-VIEW-CAIP2-VALID
/// Contract: SignedIntentFormDescriptor::admit_caip2_chain_id propagates CAIP-2 parse errors, refuses cross-namespace chain IDs between EvmEip712 (eip155) and PqNativeMlDsa87 (chainpq), and admits matching chain IDs, while SignedIntentView::caip2_chain_id refuses zero chain IDs and projects canonical eip155:<chain_id> and chainpq:<chain_id> identifiers.
/// Arrange: EvmEip712 and PqNativeMlDsa87 descriptors plus zero-chain and positive-chain (8453, 512001) SignedIntentView instances.
/// Act: invoke admit_caip2_chain_id across invalid syntax, cross-namespace, and matching-namespace strings, and invoke caip2_chain_id on zero-chain and valid SignedIntentView variants.
/// Assert: syntax refusals propagate unchanged, cross-namespace inputs return Caip2NamespaceMismatch, zero-chain views return ZeroChainId, and valid admissions/projections yield exact Caip2ChainId values.
#[test]
fn signed_intent_form_descriptor_and_view_enforce_caip2_namespace_isolation() {
    // Arrange
    let evm_form = SignedIntentFormDescriptor::EvmEip712;
    let pq_form = SignedIntentFormDescriptor::PqNativeMlDsa87;
    let zero_evm_view =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            chain_id: Some(0),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let zero_pq_view = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            chain_id: Some(0),
            ..PqSignedIntentViewOverrides::default()
        },
    ));
    let valid_evm_view =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            chain_id: Some(8_453),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let valid_pq_view = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            chain_id: Some(512_001),
            ..PqSignedIntentViewOverrides::default()
        },
    ));

    // Act
    let r_parse_fail = evm_form.admit_caip2_chain_id("bad");
    let r_evm_rejects_pq = evm_form.admit_caip2_chain_id("chainpq:512001");
    let r_pq_rejects_evm = pq_form.admit_caip2_chain_id("eip155:8453");
    let admitted_evm = evm_form
        .admit_caip2_chain_id("eip155:8453")
        .expect("admit eip155:8453");
    let admitted_pq = pq_form
        .admit_caip2_chain_id("chainpq:512001")
        .expect("admit chainpq:512001");
    let r_zero_evm = zero_evm_view.caip2_chain_id();
    let r_zero_pq = zero_pq_view.caip2_chain_id();
    let projected_evm = valid_evm_view
        .caip2_chain_id()
        .expect("project valid evm caip2");
    let projected_pq = valid_pq_view
        .caip2_chain_id()
        .expect("project valid pq caip2");

    // Assert
    assert_eq!(
        r_parse_fail,
        Err(IntentAndVoucherFormsError::InvalidCaip2ChainIdSyntax { byte_length: 3 })
    );
    assert_eq!(
        r_evm_rejects_pq,
        Err(IntentAndVoucherFormsError::Caip2NamespaceMismatch {
            form_descriptor: SignedIntentFormDescriptor::EvmEip712,
            expected_namespace: Caip2ChainNamespace::Eip155,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        r_pq_rejects_evm,
        Err(IntentAndVoucherFormsError::Caip2NamespaceMismatch {
            form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
            expected_namespace: Caip2ChainNamespace::ChainPq,
            actual_namespace: Caip2ChainNamespace::Eip155,
        })
    );
    assert_eq!(r_zero_evm, Err(IntentAndVoucherFormsError::ZeroChainId));
    assert_eq!(r_zero_pq, Err(IntentAndVoucherFormsError::ZeroChainId));
    assert_eq!(admitted_evm, projected_evm);
    assert_eq!(admitted_pq, projected_pq);
    assert_eq!(projected_evm.as_caip2_text(), "eip155:8453");
    assert_eq!(projected_pq.as_caip2_text(), "chainpq:512001");
} // signed_intent_form_descriptor_and_view_enforce_caip2_namespace_isolation

/// Covers: BS32@v2, LC-13@v2, PC-03@v2, X33@v2, XA-01@v2, BRANCH-FORM-DESCRIPTOR-SPELLING-CODE-AND-PROJECTION@v2, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN, BRANCH-FORM-DESCRIPTOR-SCHEMA@v2
/// Contract: SignedIntentFormDescriptor and ClaimVoucherFormDescriptor expose exact spellings, wire codes, principal_form and caip2_namespace projections, boundary admissions, validated FieldFrameSchemas bounded by inner *_ABI_BYTES ceilings alongside 1-byte-prefixed *_ENCODED_BYTES ceilings, and view nonce/verifier projections.
/// Arrange: ALL variants of SignedIntentFormDescriptor and ClaimVoucherFormDescriptor plus built SignedIntentView (counters 17 and 29) and ClaimVoucherView (nonces 19 and 31, verifier_key_ids 0xA1 and 0xB2) variants.
/// Act: inspect name, wire_code, principal_form, try_from_name, try_from_wire_code, schema, and view projections (form_descriptor, intent_nonce, voucher_nonce, verifier_key_id).
/// Assert: descriptors match exact (name, wire_code) pairs, round-trip known spellings/codes, refuse unknowns with domain-tagged errors, project EvmBytes20 vs ProtocolBytes64, emit exact 12/11/18/14-field schemas with declared byte ceilings and dynamic bounds, and project exact overridden view nonces and whole 64-byte verifier key IDs.
#[test]
fn form_descriptors_and_views_project_principals_nonces_admissions_and_exact_evm_abi_schemas() {
    // Arrange
    let evm_intent_view =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: None,
                counter: Some(17),
            })),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let pq_intent_view = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: None,
                counter: Some(29),
            })),
            ..PqSignedIntentViewOverrides::default()
        },
    ));
    let dual_voucher_view = ClaimVoucherView::BaseDualSigned(
        build_base_dual_signed_claim_voucher_view(BaseDualSignedClaimVoucherViewOverrides {
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: None,
                    nonce: Some(19),
                },
            )),
            verifier_key_id: Some([0xA1_u8; BYTES64_IDENTIFIER_BYTES]),
            ..BaseDualSignedClaimVoucherViewOverrides::default()
        }),
    );
    let pq_voucher_view =
        ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: None,
                    nonce: Some(31),
                },
            )),
            verifier_key_id: Some([0xB2_u8; BYTES64_IDENTIFIER_BYTES]),
            ..PqClaimVoucherViewOverrides::default()
        }));

    // Act
    let intent_pairs = SignedIntentFormDescriptor::ALL.map(|f| (f.name(), f.wire_code()));
    let voucher_pairs = ClaimVoucherFormDescriptor::ALL.map(|f| (f.name(), f.wire_code()));
    let evm_schema = SignedIntentFormDescriptor::EvmEip712
        .schema()
        .expect("evm intent schema");
    let pq_intent_schema = SignedIntentFormDescriptor::PqNativeMlDsa87
        .schema()
        .expect("pq intent schema");
    let dual_schema = ClaimVoucherFormDescriptor::BaseDualSigned
        .schema()
        .expect("dual voucher schema");
    let pq_voucher_schema = ClaimVoucherFormDescriptor::PqPureMlDsa87
        .schema()
        .expect("pq voucher schema");

    // Assert
    assert_eq!(
        intent_pairs,
        [
            ("signed_intent_evm_eip712", 1_u8),
            ("signed_intent_pq_native_ml_dsa_87", 2_u8),
        ]
    );
    assert_eq!(
        voucher_pairs,
        [
            ("claim_voucher_base_dual_signed", 1_u8),
            ("claim_voucher_pq_pure_ml_dsa_87", 2_u8),
        ]
    );
    assert_eq!(
        SignedIntentFormDescriptor::EvmEip712.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        SignedIntentFormDescriptor::PqNativeMlDsa87.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::BaseDualSigned.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::PqPureMlDsa87.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    for form in SignedIntentFormDescriptor::ALL {
        assert_eq!(SignedIntentFormDescriptor::try_from(form.name()), Ok(form));
        assert_eq!(
            SignedIntentFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    for form in ClaimVoucherFormDescriptor::ALL {
        assert_eq!(ClaimVoucherFormDescriptor::try_from(form.name()), Ok(form));
        assert_eq!(
            ClaimVoucherFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    assert_eq!(
        SignedIntentFormDescriptor::try_from_name("bogus"),
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::SignedIntentForm,
            unrecognized_name: String::from("bogus"),
        })
    );
    assert_eq!(
        SignedIntentFormDescriptor::try_from_wire_code(9),
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::SignedIntentForm,
            wire_code: 9,
        })
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::try_from_name("bogus"),
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::ClaimVoucherForm,
            unrecognized_name: String::from("bogus"),
        })
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::try_from_wire_code(0),
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::ClaimVoucherForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        SignedIntentFormDescriptor::EvmEip712.caip2_namespace(),
        Caip2ChainNamespace::Eip155
    );
    assert_eq!(
        SignedIntentFormDescriptor::PqNativeMlDsa87.caip2_namespace(),
        Caip2ChainNamespace::ChainPq
    );
    assert_eq!(evm_schema.field_count(), 12);
    assert_eq!(
        evm_schema.max_encoded_bytes(),
        MAX_EVM_SIGNED_INTENT_ABI_BYTES
    );
    assert_eq!(MAX_EVM_SIGNED_INTENT_ENCODED_BYTES, 1_578_081);
    assert_eq!(
        evm_schema.descriptors()[8],
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(MIN_INTENT_CALL_PAYLOAD_BYTES),
            max_bytes: Some(MAX_INTENT_CALL_PAYLOAD_BYTES),
        }))
    );
    assert_eq!(
        evm_schema.descriptors()[11],
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(MIN_SIGNATURE_BYTES),
            max_bytes: Some(MAX_SIGNATURE_BYTES),
        }))
    );
    assert_eq!(pq_intent_schema.field_count(), 11);
    assert_eq!(
        pq_intent_schema.max_encoded_bytes(),
        MAX_PQ_SIGNED_INTENT_ABI_BYTES
    );
    assert_eq!(MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, 1_578_049);
    assert_eq!(dual_schema.field_count(), 18);
    assert_eq!(
        dual_schema.max_encoded_bytes(),
        MAX_BASE_DUAL_CLAIM_VOUCHER_ABI_BYTES
    );
    assert_eq!(MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES, 5_633);
    assert_eq!(
        dual_schema.descriptors()[17],
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(MIN_CLASSICAL_SIGNATURE_BYTES),
            max_bytes: Some(MAX_CLASSICAL_SIGNATURE_BYTES),
        }))
    );
    assert_eq!(pq_voucher_schema.field_count(), 14);
    assert_eq!(
        pq_voucher_schema.max_encoded_bytes(),
        PQ_CLAIM_VOUCHER_ABI_BYTES
    );
    assert_eq!(PQ_CLAIM_VOUCHER_ENCODED_BYTES, 5_345);
    assert_eq!(
        SignedIntentView::form_descriptor(&evm_intent_view),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        SignedIntentView::form_descriptor(&pq_intent_view),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(evm_intent_view.intent_nonce().counter(), 17);
    assert_eq!(pq_intent_view.intent_nonce().counter(), 29);
    assert_eq!(
        ClaimVoucherView::form_descriptor(&dual_voucher_view),
        ClaimVoucherFormDescriptor::BaseDualSigned
    );
    assert_eq!(
        ClaimVoucherView::form_descriptor(&pq_voucher_view),
        ClaimVoucherFormDescriptor::PqPureMlDsa87
    );
    assert_eq!(dual_voucher_view.voucher_nonce().nonce(), 19);
    assert_eq!(pq_voucher_view.voucher_nonce().nonce(), 31);
    assert_eq!(
        dual_voucher_view.verifier_key_id(),
        [0xA1_u8; BYTES64_IDENTIFIER_BYTES]
    );
    assert_eq!(
        pq_voucher_view.verifier_key_id(),
        [0xB2_u8; BYTES64_IDENTIFIER_BYTES]
    );
} // form_descriptors_and_views_project_principals_nonces_admissions_and_exact_evm_abi_schemas

/// Covers: BS32@v2, BRANCH-CAIP2-CHAIN-ID-CANONICAL-ORDER
/// Contract: derived PartialOrd and Ord on Caip2ChainId order all Eip155 identifiers strictly before ChainPq identifiers, order same-namespace identifiers by ascending numeric u64 chain_id rather than ASCII string order, and deduplicate and iterate BTreeSet<Caip2ChainId> in canonical ascending order independent of insertion order.
/// Arrange: built Caip2ChainId fixtures across Eip155 (chain_id 2, 10, default 8453, u64::MAX) and ChainPq (chain_id 1, 2, 10) plus a parsed "eip155:8453" duplicate.
/// Act: evaluate Ord::cmp and PartialOrd::partial_cmp across multi-digit same-namespace, cross-namespace, and equal pairs, and collect two differently ordered slices containing duplicate identifiers into BTreeSet<Caip2ChainId>.
/// Assert: Ord::cmp and PartialOrd::partial_cmp return exact Less/Equal/Greater orderings with eip155:2 < eip155:10, chainpq:2 < chainpq:10, and eip155:u64::MAX < chainpq:1, every adjacent canonical pair is strictly ascending, and both BTreeSet collections deduplicate to the exact 7-element canonical sequence.
#[test]
fn caip2_chain_id_orders_canonically_by_namespace_then_numeric_chain_id_across_btreeset() {
    // Arrange
    let eip155_2 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(2),
        ..Caip2ChainIdConstructorParamsOverrides::default()
    });
    let eip155_10 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(10),
        ..Caip2ChainIdConstructorParamsOverrides::default()
    });
    let eip155_default = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default());
    let eip155_max = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        chain_id: Some(u64::MAX),
        ..Caip2ChainIdConstructorParamsOverrides::default()
    });
    let chainpq_1 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(1),
    });
    let chainpq_2 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(2),
    });
    let chainpq_10 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(10),
    });
    let parsed_eip155_8453 =
        Caip2ChainId::try_from_caip2_text("eip155:8453").expect("valid eip155:8453");
    let expected_canonical = vec![
        eip155_2.clone(),
        eip155_10.clone(),
        eip155_default.clone(),
        eip155_max.clone(),
        chainpq_1.clone(),
        chainpq_2.clone(),
        chainpq_10.clone(),
    ];

    // Act
    let cmp_eip155_2_vs_10 = eip155_2.cmp(&eip155_10);
    let partial_eip155_10_vs_2 = eip155_10.partial_cmp(&eip155_2);
    let cmp_chainpq_2_vs_10 = chainpq_2.cmp(&chainpq_10);
    let cmp_cross_namespace = eip155_max.cmp(&chainpq_1);
    let partial_cross_namespace = eip155_max.partial_cmp(&chainpq_1);
    let cmp_equal_built_vs_parsed = eip155_default.cmp(&parsed_eip155_8453);
    let partial_equal_built_vs_parsed = eip155_default.partial_cmp(&parsed_eip155_8453);
    let set_from_shuffled: BTreeSet<Caip2ChainId> = [
        chainpq_10.clone(),
        eip155_10.clone(),
        parsed_eip155_8453,
        chainpq_1.clone(),
        eip155_2.clone(),
        chainpq_2.clone(),
        eip155_default.clone(),
        eip155_max.clone(),
        eip155_2.clone(),
    ]
    .into_iter()
    .collect();
    let set_from_reverse: BTreeSet<Caip2ChainId> = expected_canonical
        .iter()
        .rev()
        .cloned()
        .chain(std::iter::once(chainpq_1.clone()))
        .collect();

    // Assert
    assert_eq!(cmp_eip155_2_vs_10, Ordering::Less);
    assert_eq!(partial_eip155_10_vs_2, Some(Ordering::Greater));
    assert_eq!(cmp_chainpq_2_vs_10, Ordering::Less);
    assert_eq!(cmp_cross_namespace, Ordering::Less);
    assert_eq!(partial_cross_namespace, Some(Ordering::Less));
    assert_eq!(cmp_equal_built_vs_parsed, Ordering::Equal);
    assert_eq!(partial_equal_built_vs_parsed, Some(Ordering::Equal));
    assert!(expected_canonical.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(set_from_shuffled.len(), 7);
    assert_eq!(
        set_from_shuffled.into_iter().collect::<Vec<_>>(),
        expected_canonical
    );
    assert_eq!(
        set_from_reverse.into_iter().collect::<Vec<_>>(),
        expected_canonical
    );
} // caip2_chain_id_orders_canonically_by_namespace_then_numeric_chain_id_across_btreeset
