//! Unit tests for `Caip2ChainId`, namespace-narrowed `Eip155Caip2ChainId` and `ChainPqCaip2ChainId`, `Caip2ChainIdNarrowing`, and `SignedIntentFormDescriptor` / `SignedIntentView` `CAIP-2` namespace isolation (`BS32@v3`, `LC-13@v2`, `XA-01@v3`).

#![allow(clippy::expect_used)]

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

use super::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainIdNarrowing,
    Caip2ChainNamespace, ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParamsOverrides,
    Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParamsOverrides, EvmSignedIntentViewOverrides,
    IntentAndVoucherDomain, IntentAndVoucherFormsError, MAX_CAIP2_CHAIN_ID_BYTES,
    MIN_CAIP2_CHAIN_ID_BYTES, PqSignedIntentViewOverrides, SignedIntentFormDescriptor,
    SignedIntentView, ValidatedCaip2ChainIdParamsOverrides,
    ValidatedChainPqCaip2ChainIdParamsOverrides, ValidatedEip155Caip2ChainIdParamsOverrides,
    build_caip2_chain_id, build_caip2_chain_id_constructor_params, build_chain_pq_caip2_chain_id,
    build_chain_pq_caip2_chain_id_constructor_params, build_eip155_caip2_chain_id,
    build_eip155_caip2_chain_id_constructor_params, build_evm_signed_intent_view,
    build_pq_signed_intent_view, build_validated_caip2_chain_id_params,
    build_validated_chain_pq_caip2_chain_id_params, build_validated_eip155_caip2_chain_id_params,
};

/// Covers: BS32@v3, XA-01@v3, BRANCH-CAIP2-CHAIN-ID-TRY-NEW-ZERO-REFUSAL, BRANCH-CAIP2-CHAIN-ID-TRY-NEW-VALID@v2, BRANCH-CAIP2-CHAIN-ID-FROM-VALIDATED, BRANCH-CAIP2-CHAIN-ID-PARSE-SYNTAX-REFUSAL, BRANCH-CAIP2-CHAIN-ID-PARSE-UNKNOWN-NAMESPACE, BRANCH-CAIP2-CHAIN-ID-PARSE-INVALID-REFERENCE, BRANCH-CAIP2-CHAIN-ID-PARSE-ZERO-CHAIN-ID, BRANCH-CAIP2-CHAIN-ID-PARSE-VALID-AND-PROJECTION@v2
/// Contract: Caip2ChainId::try_new refuses zero chain IDs and delegates positive chain IDs to infallible Caip2ChainId::from_validated, while Caip2ChainId::try_from_caip2_text enforces 5..=41B CAIP-2 ASCII syntax, admitted {"eip155", "chainpq"} namespaces, canonical non-leading-zero decimal u64 references, and chain_id >= 1.
/// Arrange: zero and positive Caip2ChainIdConstructorParams, built Caip2ChainId and ValidatedCaip2ChainIdParams defaults plus ChainPq NonZeroU64(u64::MAX), syntax-invalid strings (4B, 42B, no colon, double colon, uppercase namespace, invalid reference char), unknown namespace "solana:101", invalid decimal references ("eip155:mainnet", "chainpq:01", "eip155:18446744073709551616"), zero chain ID "chainpq:0", and valid "eip155:8453" and "chainpq:18446744073709551615".
/// Act: invoke Caip2ChainId::try_new, Caip2ChainId::from_validated, Caip2ChainId::try_from_caip2_text, TryFrom<&str>, and accessor/Display projections (including nonzero_chain_id).
/// Assert: bounds equal 5..=41, every malformed input returns its exact typed IntentAndVoucherFormsError variant, and valid try_new, from_validated, and parsed Caip2ChainId values match across namespace, chain_id, nonzero_chain_id, reference, as_caip2_text, and Display.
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
    let validated_default_params =
        build_validated_caip2_chain_id_params(ValidatedCaip2ChainIdParamsOverrides::default());
    let nonzero_max = NonZeroU64::new(u64::MAX).expect("u64::MAX is non-zero");
    let validated_max_pq_params =
        build_validated_caip2_chain_id_params(ValidatedCaip2ChainIdParamsOverrides {
            namespace: Some(Caip2ChainNamespace::ChainPq),
            chain_id: Some(nonzero_max),
        });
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
    let from_validated_default = Caip2ChainId::from_validated(validated_default_params);
    let from_validated_max_pq = Caip2ChainId::from_validated(validated_max_pq_params);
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
    assert_eq!(from_validated_default, built_default);
    assert_eq!(parsed_base.namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(parsed_base.chain_id(), 8_453);
    assert_eq!(parsed_base.nonzero_chain_id().get(), 8_453);
    assert_eq!(parsed_base.reference(), "8453");
    assert_eq!(parsed_base.as_caip2_text(), "eip155:8453");
    assert_eq!(parsed_base.to_string(), "eip155:8453");
    assert_eq!(parsed_max_pq, max_pq);
    assert_eq!(from_validated_max_pq, max_pq);
    assert_eq!(parsed_max_pq.namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(parsed_max_pq.chain_id(), u64::MAX);
    assert_eq!(parsed_max_pq.nonzero_chain_id(), nonzero_max);
    assert_eq!(
        parsed_max_pq.as_caip2_text(),
        "chainpq:18446744073709551615"
    );
} // caip2_chain_id_try_new_and_parse_enforce_grammar_namespace_canonical_decimal_and_nonzero_chain_id

/// Covers: BS32@v3, LC-13@v2, XA-01@v3, BRANCH-SIGNED-INTENT-ADMIT-CAIP2-PARSE-REFUSAL, BRANCH-SIGNED-INTENT-ADMIT-CAIP2-NAMESPACE-MISMATCH, BRANCH-SIGNED-INTENT-ADMIT-CAIP2-VALID, BRANCH-SIGNED-INTENT-VIEW-CAIP2-ZERO-CHAIN-ID, BRANCH-SIGNED-INTENT-VIEW-CAIP2-VALID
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

/// Covers: BS32@v3, BRANCH-CAIP2-CHAIN-ID-CANONICAL-ORDER@v2
/// Contract: derived PartialOrd and Ord on Caip2ChainId, Eip155Caip2ChainId, ChainPqCaip2ChainId, and Caip2ChainIdNarrowing order all Eip155 identifiers strictly before ChainPq identifiers, order same-namespace identifiers by ascending numeric NonZeroU64 chain_id rather than ASCII string order, and deduplicate and iterate BTreeSet collections in canonical ascending order independent of insertion order.
/// Arrange: built Caip2ChainId, Eip155Caip2ChainId, ChainPqCaip2ChainId, and Caip2ChainIdNarrowing fixtures across Eip155 (chain_id 2, 10, default 8453, u64::MAX) and ChainPq (chain_id 1, 2, 10) plus a parsed "eip155:8453" duplicate.
/// Act: evaluate Ord::cmp and PartialOrd::partial_cmp across multi-digit same-namespace, cross-namespace, and equal pairs, and collect shuffled and reversed slices containing duplicates into BTreeSet<Caip2ChainId>, BTreeSet<Eip155Caip2ChainId>, BTreeSet<ChainPqCaip2ChainId>, and BTreeSet<Caip2ChainIdNarrowing>.
/// Assert: Ord::cmp and PartialOrd::partial_cmp return exact Less/Equal/Greater orderings with eip155:2 < eip155:10, chainpq:2 < chainpq:10, and eip155:u64::MAX < chainpq:1 across wide, narrowed, and narrowing sum types, every adjacent canonical pair is strictly ascending, and all BTreeSet collections deduplicate to the exact canonical sequences.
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
    let narrowed_eip155_expected = vec![
        build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
            chain_id: Some(2),
        }),
        build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides {
            chain_id: Some(10),
        }),
        build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides::default()),
    ];
    let narrowed_pq_expected = vec![
        build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
            chain_id: Some(1),
        }),
        build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
            chain_id: Some(2),
        }),
        build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides {
            chain_id: Some(10),
        }),
    ];
    let expected_narrowing_canonical: Vec<Caip2ChainIdNarrowing> = expected_canonical
        .iter()
        .cloned()
        .map(Caip2ChainId::into_narrowing)
        .collect();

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
    let narrowed_eip155_set: BTreeSet<Eip155Caip2ChainId> =
        narrowed_eip155_expected.iter().rev().cloned().collect();
    let narrowed_pq_set: BTreeSet<ChainPqCaip2ChainId> =
        narrowed_pq_expected.iter().rev().cloned().collect();
    let narrowing_set: BTreeSet<Caip2ChainIdNarrowing> = expected_narrowing_canonical
        .iter()
        .rev()
        .cloned()
        .chain(std::iter::once(eip155_2.clone().into_narrowing()))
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
    assert!(
        narrowed_eip155_expected
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        narrowed_pq_expected
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        expected_narrowing_canonical
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert_eq!(set_from_shuffled.len(), 7);
    assert_eq!(
        set_from_shuffled.into_iter().collect::<Vec<_>>(),
        expected_canonical
    );
    assert_eq!(
        set_from_reverse.into_iter().collect::<Vec<_>>(),
        expected_canonical
    );
    assert_eq!(
        narrowed_eip155_set.into_iter().collect::<Vec<_>>(),
        narrowed_eip155_expected
    );
    assert_eq!(
        narrowed_pq_set.into_iter().collect::<Vec<_>>(),
        narrowed_pq_expected
    );
    assert_eq!(
        narrowing_set.into_iter().collect::<Vec<_>>(),
        expected_narrowing_canonical
    );
} // caip2_chain_id_orders_canonically_by_namespace_then_numeric_chain_id_across_btreeset

/// Covers: BS32@v3, XA-01@v3, BRANCH-CAIP2-CHAIN-ID-NARROW-EIP155, BRANCH-CAIP2-CHAIN-ID-NARROW-CHAIN-PQ, BRANCH-NARROWED-CAIP2-CHAIN-ID-TRY-NEW-ZERO-REFUSAL, BRANCH-NARROWED-CAIP2-CHAIN-ID-VALID-INFALLIBLE-AND-WIDENING
/// Contract: Eip155Caip2ChainId::try_new and ChainPqCaip2ChainId::try_new refuse zero chain IDs, from_validated constructs namespace-locked identifiers infallibly from NonZeroU64, and Caip2ChainId::into_narrowing partitions validated Caip2ChainId values into Caip2ChainIdNarrowing via one exhaustive consuming match and widens losslessly back to Caip2ChainId.
/// Arrange: zero and positive Eip155Caip2ChainIdConstructorParams and ChainPqCaip2ChainIdConstructorParams, ValidatedEip155Caip2ChainIdParams and ValidatedChainPqCaip2ChainIdParams fixtures, and validated Caip2ChainId fixtures across Eip155 (8453) and ChainPq (512001).
/// Act: invoke try_new on zero and positive params, invoke from_validated, inspect namespace, chain_id, nonzero_chain_id, reference, as_caip2_text, Display, and as_caip2_chain_id, widen via into_caip2_chain_id, and consume wide Caip2ChainId values via into_narrowing followed by narrowing projections and into_caip2_chain_id.
/// Assert: zero chain_id returns Err(ZeroChainId) on both narrowed types, try_new and from_validated yield identical narrowed values with exact namespace-locked projections and lossless widening, and into_narrowing emits Caip2ChainIdNarrowing::Eip155 and Caip2ChainIdNarrowing::ChainPq preserving exact inner Caip2ChainId values across round-trips.
#[test]
fn narrowed_caip2_chain_ids_and_into_narrowing_enforce_zero_refusal_infallible_construction_and_lossless_round_trips()
 {
    // Arrange
    let zero_eip155 = build_eip155_caip2_chain_id_constructor_params(
        Eip155Caip2ChainIdConstructorParamsOverrides { chain_id: Some(0) },
    );
    let zero_pq = build_chain_pq_caip2_chain_id_constructor_params(
        ChainPqCaip2ChainIdConstructorParamsOverrides { chain_id: Some(0) },
    );
    let built_eip155 =
        build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides::default());
    let built_pq =
        build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides::default());
    let validated_eip155_params = build_validated_eip155_caip2_chain_id_params(
        ValidatedEip155Caip2ChainIdParamsOverrides::default(),
    );
    let validated_pq_params = build_validated_chain_pq_caip2_chain_id_params(
        ValidatedChainPqCaip2ChainIdParamsOverrides::default(),
    );
    let wide_eip155 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default());
    let wide_pq = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });

    // Act
    let r_zero_eip155 = Eip155Caip2ChainId::try_new(zero_eip155);
    let r_zero_pq = ChainPqCaip2ChainId::try_new(zero_pq);
    let infall_eip155 = Eip155Caip2ChainId::from_validated(validated_eip155_params);
    let infall_pq = ChainPqCaip2ChainId::from_validated(validated_pq_params);
    let narrowed_from_eip155 = wide_eip155.clone().into_narrowing();
    let narrowed_from_pq = wide_pq.clone().into_narrowing();

    // Assert
    assert_eq!(r_zero_eip155, Err(IntentAndVoucherFormsError::ZeroChainId));
    assert_eq!(r_zero_pq, Err(IntentAndVoucherFormsError::ZeroChainId));
    assert_eq!(infall_eip155, built_eip155);
    assert_eq!(infall_pq, built_pq);
    assert_eq!(built_eip155.namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(built_eip155.chain_id(), 8_453);
    assert_eq!(
        built_eip155.nonzero_chain_id(),
        NonZeroU64::new(8_453).expect("8453 is non-zero")
    );
    assert_eq!(built_eip155.reference(), "8453");
    assert_eq!(built_eip155.as_caip2_text(), "eip155:8453");
    assert_eq!(built_eip155.to_string(), "eip155:8453");
    assert_eq!(built_eip155.as_caip2_chain_id(), &wide_eip155);
    assert_eq!(built_eip155.clone().into_caip2_chain_id(), wide_eip155);
    assert_eq!(built_pq.namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(built_pq.chain_id(), 512_001);
    assert_eq!(
        built_pq.nonzero_chain_id(),
        NonZeroU64::new(512_001).expect("512001 is non-zero")
    );
    assert_eq!(built_pq.reference(), "512001");
    assert_eq!(built_pq.as_caip2_text(), "chainpq:512001");
    assert_eq!(built_pq.to_string(), "chainpq:512001");
    assert_eq!(built_pq.as_caip2_chain_id(), &wide_pq);
    assert_eq!(built_pq.clone().into_caip2_chain_id(), wide_pq);
    assert_eq!(
        narrowed_from_eip155,
        Caip2ChainIdNarrowing::Eip155(built_eip155)
    );
    assert_eq!(
        narrowed_from_eip155.namespace(),
        Caip2ChainNamespace::Eip155
    );
    assert_eq!(narrowed_from_eip155.as_caip2_chain_id(), &wide_eip155);
    assert_eq!(narrowed_from_eip155.into_caip2_chain_id(), wide_eip155);
    assert_eq!(narrowed_from_pq, Caip2ChainIdNarrowing::ChainPq(built_pq));
    assert_eq!(narrowed_from_pq.namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(narrowed_from_pq.as_caip2_chain_id(), &wide_pq);
    assert_eq!(narrowed_from_pq.into_caip2_chain_id(), wide_pq);
} // narrowed_caip2_chain_ids_and_into_narrowing_enforce_zero_refusal_infallible_construction_and_lossless_round_trips
