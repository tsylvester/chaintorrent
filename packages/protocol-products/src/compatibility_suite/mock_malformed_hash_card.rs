//! Shrinking malformed-encoding and unadmitted-release `proptest` generators for [`DeploymentHashCardProduct`] and `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pairs.

#![allow(clippy::expect_used)]

use canonical_codec::evm_abi::{MalformedEvmAbiStrategyParams, arb_malformed_evm_abi_bytes};
use canonical_codec::field_frame::FieldValue;
use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, SettlementTierIdentifier,
};
use crate::merkle_commitment::PlaintextRootDisclosureMode;
use crate::piece_geometry::CounterLayout;

use super::interface::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS, RawBytesStrategy, ReleaseCompatibilitySetFormDescriptor,
    SuiteCanonicalCodecIdentifier,
};
use super::interface_error::{
    DeploymentHashCardProductStrategy, RelatedReleaseAndHashCardPair,
    RelatedReleaseAndHashCardPairStrategy,
};
use super::interface_hash_card::{DeploymentHashCardProduct, DeploymentHashCardReceiptParams};
use super::interface_products::{
    CompatibilityStatementConstructorParams, CompatibilityStatementProduct,
    CompatibilityStatementReceiptParams, CompatibilityStatementView,
};
use super::mock::suite_id_raw_bytes;
use super::mock_hash_card::{
    DeploymentHashCardConstructorParamsOverrides, build_deployment_hash_card_product,
};
use super::mock_malformed::{
    arb_malformed_release_compatibility_set_product, decode_raw_evm_fields, encode_raw_evm_fields,
};
use super::mock_proptest_hash_card::arb_deployment_hash_card_product_for_form;
use super::mock_release_and_conformance::build_admitting_release_set_for_statement;

/// Shrinking malformed-encoding `proptest` generator for [`DeploymentHashCardProduct`] wrapped under `form_descriptor`.
pub fn arb_malformed_deployment_hash_card_product(
    form_descriptor: DeploymentHashCardFormDescriptor,
) -> DeploymentHashCardProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("hash-card schema builds validly");
    let valid = build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let base_fields = decode_raw_evm_fields(&schema, &valid.encoding);

    let mut arms: Vec<RawBytesStrategy> =
        vec![arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes: valid.encoding.clone(),
        })];

    // Unknown and mismatched hash_card_form (slot 0) and authority_posture (slot 1).
    let mut unknown_form = base_fields.clone();
    unknown_form[0] = FieldValue::Uint8(0);
    arms.push(Just(encode_raw_evm_fields(&schema, unknown_form)).boxed());

    let wrong_posture = match form_descriptor.authority_posture() {
        DeploymentAuthorityPosture::FirstFinderEscrow => {
            DeploymentAuthorityPosture::ExplicitPublisher.wire_code()
        }
        DeploymentAuthorityPosture::ExplicitPublisher => {
            DeploymentAuthorityPosture::FirstFinderEscrow.wire_code()
        }
    };
    let mut bad_posture = base_fields.clone();
    bad_posture[1] = FieldValue::Uint8(wrong_posture);
    arms.push(Just(encode_raw_evm_fields(&schema, bad_posture)).boxed());

    // All-zero deployment_id (slot 2).
    let mut zero_dep = base_fields.clone();
    zero_dep[2] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    arms.push(Just(encode_raw_evm_fields(&schema, zero_dep)).boxed());

    // All-zero IV and wrong IV length for counter_layout (slot 6).
    let mut zero_iv = base_fields.clone();
    zero_iv[6] = FieldValue::Bytes(vec![0_u8; 8]);
    arms.push(Just(encode_raw_evm_fields(&schema, zero_iv)).boxed());

    let mut bad_iv_len = base_fields.clone();
    bad_iv_len[6] = FieldValue::Bytes(vec![0x33_u8; 10]);
    arms.push(Just(encode_raw_evm_fields(&schema, bad_iv_len)).boxed());

    // CounterLayout mismatch against embedded geometry (slot 5).
    let mut bad_layout = base_fields.clone();
    bad_layout[5] = FieldValue::Uint8(CounterLayout::AesCtr96Iv32Block.wire_code());
    arms.push(Just(encode_raw_evm_fields(&schema, bad_layout)).boxed());

    // Disallowed Option C1 PlaintextRootDisclosureMode (slot 12) and non-zero Absent root (slot 13).
    let mut bad_mode = base_fields.clone();
    bad_mode[12] = FieldValue::Uint8(match form_descriptor {
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
            PlaintextRootDisclosureMode::Public.wire_code()
        }
        _ => PlaintextRootDisclosureMode::Absent.wire_code(),
    });
    arms.push(Just(encode_raw_evm_fields(&schema, bad_mode)).boxed());

    // Zero or over-ceiling attempt freshness windows (slots 14, 15).
    let mut zero_tau_soft = base_fields.clone();
    zero_tau_soft[14] = FieldValue::Uint32(0);
    arms.push(Just(encode_raw_evm_fields(&schema, zero_tau_soft)).boxed());

    let mut over_tau_wallet = base_fields.clone();
    over_tau_wallet[15] = FieldValue::Uint32(MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS + 1);
    arms.push(Just(encode_raw_evm_fields(&schema, over_tau_wallet)).boxed());

    // Priced deployment with Included settlement tier (slots 16, 17).
    let mut priced_included = base_fields.clone();
    priced_included[16] = FieldValue::Bool(true);
    priced_included[17] = FieldValue::Uint8(SettlementTierIdentifier::Included.wire_code());
    arms.push(Just(encode_raw_evm_fields(&schema, priced_included)).boxed());

    // Interior 32-byte (21..=63) principal slice (slot 19).
    let mut interior_principal = base_fields.clone();
    interior_principal[19] = FieldValue::Bytes(vec![0xAB_u8; 32]);
    arms.push(Just(encode_raw_evm_fields(&schema, interior_principal)).boxed());

    // All-zero authority_pq_anchor_commitment (slot 22).
    let mut zero_anchor = base_fields.clone();
    zero_anchor[22] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    arms.push(Just(encode_raw_evm_fields(&schema, zero_anchor)).boxed());

    // Non-canonical trailing word on extensions_and_bindings_bundle (slot 23).
    let mut dirty_bundle = base_fields;
    if let FieldValue::Bytes(mut raw_bundle) = dirty_bundle[23].clone() {
        raw_bundle.extend_from_slice(&[0_u8; 32]);
        dirty_bundle[23] = FieldValue::Bytes(raw_bundle);
    }
    arms.push(Just(encode_raw_evm_fields(&schema, dirty_bundle)).boxed());

    Union::new(arms)
        .prop_map(move |encoding| DeploymentHashCardProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

fn collide_statement_canonical_codec(
    statement: &CompatibilityStatementProduct,
) -> CompatibilityStatementProduct {
    let mut view = statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: statement.form_descriptor(),
        })
        .expect("statement decodes");
    let flipped_codec = match view.canonical_codec() {
        SuiteCanonicalCodecIdentifier::EvmAbi => SuiteCanonicalCodecIdentifier::FieldFrame,
        SuiteCanonicalCodecIdentifier::FieldFrame => SuiteCanonicalCodecIdentifier::EvmAbi,
    };
    match &mut view {
        CompatibilityStatementView::PurePostQuantumLattice(inner) => {
            inner.common.canonical_codec = flipped_codec;
        }
        CompatibilityStatementView::HybridDualCombiner(inner)
        | CompatibilityStatementView::ClassicalPairingLaunch(inner) => {
            inner.common.canonical_codec = flipped_codec;
        }
    }
    CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor: statement.form_descriptor(),
        view,
    })
    .expect("colliding statement encodes validly")
}

fn shift_statement_suite_id(
    statement: &CompatibilityStatementProduct,
) -> CompatibilityStatementProduct {
    let mut view = statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: statement.form_descriptor(),
        })
        .expect("statement decodes");
    let mut bytes = suite_id_raw_bytes(view.suite_id());
    bytes[BYTES64_IDENTIFIER_BYTES - 1] =
        bytes[BYTES64_IDENTIFIER_BYTES - 1].wrapping_add(1).max(1);
    if bytes == suite_id_raw_bytes(view.suite_id()) {
        bytes[BYTES64_IDENTIFIER_BYTES - 1] = 2;
    }
    let shifted_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes },
    })
    .expect("shifted non-zero suite_id builds validly");
    match &mut view {
        CompatibilityStatementView::PurePostQuantumLattice(inner) => {
            inner.common.suite_id = shifted_id;
        }
        CompatibilityStatementView::HybridDualCombiner(inner)
        | CompatibilityStatementView::ClassicalPairingLaunch(inner) => {
            inner.common.suite_id = shifted_id;
        }
    }
    CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor: statement.form_descriptor(),
        view,
    })
    .expect("shifted statement encodes validly")
}

/// Shrinking unadmitted-suite and malformed-relation `proptest` generator for `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pairs under `hash_card_form`.
pub fn arb_unadmitted_release_and_hash_card_pair(
    hash_card_form: DeploymentHashCardFormDescriptor,
) -> RelatedReleaseAndHashCardPairStrategy {
    let mut arms: Vec<RelatedReleaseAndHashCardPairStrategy> = Vec::new();

    // 1. Valid hash card whose suite_id is absent from the release compatibility set (StatementNotAdmittedByRelease).
    arms.push(
        arb_deployment_hash_card_product_for_form(hash_card_form)
            .prop_map(|hash_card| {
                let hc_view = hash_card
                    .decode_receipt(DeploymentHashCardReceiptParams {
                        accepted_form: hash_card.form_descriptor(),
                        admitted_release_set: None,
                    })
                    .expect("seeded hash_card decodes");
                let other_stmt = shift_statement_suite_id(&hc_view.compatibility_statement);
                let release_set = build_admitting_release_set_for_statement(
                    ReleaseCompatibilitySetFormDescriptor::DualStageRelease,
                    &other_stmt,
                    0xE1,
                );
                RelatedReleaseAndHashCardPair {
                    release_set,
                    hash_card,
                }
            })
            .boxed(),
    );

    // 2. Valid hash card colliding on suite_id with a differing CompatibilityStatementProduct in the release set (ReleaseSetSuiteIdCollision).
    arms.push(
        arb_deployment_hash_card_product_for_form(hash_card_form)
            .prop_map(|hash_card| {
                let hc_view = hash_card
                    .decode_receipt(DeploymentHashCardReceiptParams {
                        accepted_form: hash_card.form_descriptor(),
                        admitted_release_set: None,
                    })
                    .expect("seeded hash_card decodes");
                let colliding_stmt =
                    collide_statement_canonical_codec(&hc_view.compatibility_statement);
                let release_set = build_admitting_release_set_for_statement(
                    ReleaseCompatibilitySetFormDescriptor::DualStageRelease,
                    &colliding_stmt,
                    0xE2,
                );
                RelatedReleaseAndHashCardPair {
                    release_set,
                    hash_card,
                }
            })
            .boxed(),
    );

    // 3. Malformed release set paired with a valid hash card.
    arms.push(
        (
            arb_malformed_release_compatibility_set_product(
                ReleaseCompatibilitySetFormDescriptor::DualStageRelease,
            ),
            arb_deployment_hash_card_product_for_form(hash_card_form),
        )
            .prop_map(|(release_set, hash_card)| RelatedReleaseAndHashCardPair {
                release_set,
                hash_card,
            })
            .boxed(),
    );

    // 4. Valid release set paired with a malformed hash card.
    let fixed_valid_hc =
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(hash_card_form),
            view: None,
        });
    let fixed_hc_view = fixed_valid_hc
        .decode_receipt(DeploymentHashCardReceiptParams {
            accepted_form: hash_card_form,
            admitted_release_set: None,
        })
        .expect("fixed hash_card decodes");
    let fixed_release = build_admitting_release_set_for_statement(
        ReleaseCompatibilitySetFormDescriptor::DualStageRelease,
        &fixed_hc_view.compatibility_statement,
        0xE3,
    );
    arms.push(
        arb_malformed_deployment_hash_card_product(hash_card_form)
            .prop_map(move |hash_card| RelatedReleaseAndHashCardPair {
                release_set: fixed_release.clone(),
                hash_card,
            })
            .boxed(),
    );

    Union::new(arms).boxed()
}
