//! Shrinking malformed-encoding and unadmitted-release `proptest` generators for [`DeploymentHashCardProduct`] and `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pairs.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use canonical_codec::evm_abi::{MalformedEvmAbiStrategyParams, arb_malformed_evm_abi_bytes};
use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
    FieldValue,
};
use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, ENCODING_VERSION_TAG_BYTES,
    MAX_CONTENT_TERMS_ENCODED_BYTES, SettlementTierIdentifier,
};
use crate::merkle_commitment::PlaintextRootDisclosureMode;
use crate::piece_geometry::CounterLayout;
use crate::swarm_locators::MAX_SWARM_LOCATOR_ENCODED_BYTES;

use super::interface::{
    CompatibilityStatementFormDescriptor, CompatibilitySuiteEncodingVersion,
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS, MAX_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES,
    MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES, MAX_LOCATOR_SUBFRAME_ENCODED_BYTES,
    MAX_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES, MAX_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
    MAX_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES, MIN_CONTENT_TERMS_SUBFRAME_ENCODED_BYTES,
    MIN_LOCATOR_SET_BUNDLE_ENCODED_BYTES, MIN_LOCATOR_SUBFRAME_ENCODED_BYTES,
    MIN_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES, MIN_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
    MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES, RawBytesStrategy,
    ReleaseCompatibilitySetFormDescriptor, SuiteCanonicalCodecIdentifier,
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
use super::mock::{
    CompatibilityStatementConstructorParamsOverrides, build_compatibility_statement_product,
    suite_id_raw_bytes,
};
use super::mock_hash_card::{
    DeploymentHashCardConstructorParamsOverrides, build_deployment_hash_card_product,
};
use super::mock_malformed::{
    arb_malformed_release_compatibility_set_product, decode_raw_evm_fields,
    decode_v1_raw_evm_fields, encode_raw_evm_fields, encode_v1_raw_evm_fields,
    prepend_encoding_version,
};
use super::mock_proptest_hash_card::arb_deployment_hash_card_product_for_form;
use super::mock_release_and_conformance::build_admitting_release_set_for_statement;

fn build_extensions_raw_schema() -> FieldFrameSchema {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_CONTENT_TERMS_SUBFRAME_ENCODED_BYTES,
                max_bytes: MAX_CONTENT_TERMS_ENCODED_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
                max_bytes: MAX_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
            }),
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES,
                max_bytes: MAX_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES,
            }),
        ],
        max_encoded_bytes: MAX_EXTENSIONS_AND_BINDINGS_BUNDLE_ENCODED_BYTES,
    })
    .expect("extensions raw schema valid")
}

fn corrupt_embedded_terms_or_locator_version(
    base_ext_bytes: &[u8],
    corrupt_locator: bool,
) -> Vec<u8> {
    let ext_schema = build_extensions_raw_schema();
    let mut ext_fields = decode_raw_evm_fields(&ext_schema, base_ext_bytes);
    if !corrupt_locator {
        if let FieldValue::Bytes(mut raw_terms) = ext_fields[1].clone() {
            raw_terms[0] = 2_u8;
            ext_fields[1] = FieldValue::Bytes(raw_terms);
        }
        return encode_raw_evm_fields(&ext_schema, ext_fields);
    }
    let loc_side_schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
                max_bytes: MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
            }),
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
                max_bytes: MAX_SIDECAR_SET_BUNDLE_ENCODED_BYTES,
            }),
        ],
        max_encoded_bytes: MAX_LOCATORS_AND_SIDECARS_BUNDLE_ENCODED_BYTES,
    })
    .expect("locators_and_sidecars raw schema valid");
    let one_loc_bundle_schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: MIN_LOCATOR_SUBFRAME_ENCODED_BYTES,
            max_bytes: MAX_LOCATOR_SUBFRAME_ENCODED_BYTES,
        })],
        max_encoded_bytes: MAX_LOCATOR_SET_BUNDLE_ENCODED_BYTES,
    })
    .expect("single locator set bundle schema valid");
    let loc_subframe_schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_SWARM_LOCATOR_ENCODED_BYTES,
            }),
        ],
        max_encoded_bytes: MAX_LOCATOR_SUBFRAME_ENCODED_BYTES,
    })
    .expect("locator subframe raw schema valid");

    if let FieldValue::Bytes(raw_ls) = ext_fields[5].clone() {
        let mut ls_fields = decode_raw_evm_fields(&loc_side_schema, &raw_ls);
        if let FieldValue::Bytes(raw_loc_bundle) = ls_fields[1].clone() {
            let mut bundle_fields = decode_raw_evm_fields(&one_loc_bundle_schema, &raw_loc_bundle);
            if let FieldValue::Bytes(raw_loc_sub) = bundle_fields[0].clone() {
                let mut sub_fields = decode_raw_evm_fields(&loc_subframe_schema, &raw_loc_sub);
                if let FieldValue::Bytes(mut raw_inner) = sub_fields[4].clone() {
                    raw_inner[0] = 2_u8;
                    sub_fields[4] = FieldValue::Bytes(raw_inner);
                }
                bundle_fields[0] =
                    FieldValue::Bytes(encode_raw_evm_fields(&loc_subframe_schema, sub_fields));
            }
            ls_fields[1] =
                FieldValue::Bytes(encode_raw_evm_fields(&one_loc_bundle_schema, bundle_fields));
        }
        ext_fields[5] = FieldValue::Bytes(encode_raw_evm_fields(&loc_side_schema, ls_fields));
    }
    encode_raw_evm_fields(&ext_schema, ext_fields)
}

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
    let canonical_abi = valid.encoding[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let base_fields = decode_v1_raw_evm_fields(&schema, &valid.encoding);

    let abi_for_zero_ver = canonical_abi.clone();
    let abi_for_high_ver = canonical_abi.clone();
    let mut arms: Vec<RawBytesStrategy> = vec![
        Just(Vec::new()).boxed(),
        Just(vec![CompatibilitySuiteEncodingVersion::V1.wire_code()]).boxed(),
        Just(prepend_encoding_version(0_u8, abi_for_zero_ver)).boxed(),
        (2_u8..=u8::MAX)
            .prop_map(move |ver| prepend_encoding_version(ver, abi_for_high_ver.clone()))
            .boxed(),
        arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes: canonical_abi,
        })
        .prop_map(|abi| {
            prepend_encoding_version(CompatibilitySuiteEncodingVersion::V1.wire_code(), abi)
        })
        .boxed(),
    ];

    // Unknown and mismatched hash_card_form (slot 0) and authority_posture (slot 1).
    let mut unknown_form = base_fields.clone();
    unknown_form[0] = FieldValue::Uint8(0);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, unknown_form)).boxed());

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
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_posture)).boxed());

    // All-zero deployment_id (slot 2).
    let mut zero_dep = base_fields.clone();
    zero_dep[2] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, zero_dep)).boxed());

    // Unsupported embedded sub-frame encoding versions (statement, geometry, content_terms, locator).
    let mut bad_stmt_ver = base_fields.clone();
    if let FieldValue::Bytes(mut raw_stmt) = bad_stmt_ver[4].clone() {
        raw_stmt[0] = 2_u8;
        bad_stmt_ver[4] = FieldValue::Bytes(raw_stmt);
    }
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_stmt_ver)).boxed());

    let mut bad_geom_ver = base_fields.clone();
    if let FieldValue::Bytes(mut raw_geom) = bad_geom_ver[9].clone() {
        raw_geom[0] = 2_u8;
        bad_geom_ver[9] = FieldValue::Bytes(raw_geom);
    }
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_geom_ver)).boxed());

    if let FieldValue::Bytes(ref raw_ext) = base_fields[23] {
        let mut bad_terms_ver = base_fields.clone();
        bad_terms_ver[23] =
            FieldValue::Bytes(corrupt_embedded_terms_or_locator_version(raw_ext, false));
        arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_terms_ver)).boxed());

        let mut bad_loc_ver = base_fields.clone();
        bad_loc_ver[23] =
            FieldValue::Bytes(corrupt_embedded_terms_or_locator_version(raw_ext, true));
        arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_loc_ver)).boxed());
    }

    // Escrow scope/pricing and classical/confidential policy corruptions.
    match form_descriptor {
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic => {
            let hybrid_ent = build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides {
                    form_descriptor: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
                    view: None,
                },
            );
            let mut escrow_ent = base_fields.clone();
            escrow_ent[3] = FieldValue::Uint8(
                CompatibilityStatementFormDescriptor::HybridDualCombiner.wire_code(),
            );
            escrow_ent[4] = FieldValue::Bytes(hybrid_ent.encoding);
            arms.push(Just(encode_v1_raw_evm_fields(&schema, escrow_ent)).boxed());

            let mut escrow_priced = base_fields.clone();
            escrow_priced[16] = FieldValue::Bool(true);
            escrow_priced[17] = FieldValue::Uint8(SettlementTierIdentifier::Soft.wire_code());
            arms.push(Just(encode_v1_raw_evm_fields(&schema, escrow_priced)).boxed());
        }
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
        | DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {}
    }

    // All-zero IV and wrong IV length for counter_layout (slot 6).
    let mut zero_iv = base_fields.clone();
    zero_iv[6] = FieldValue::Bytes(vec![0_u8; 8]);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, zero_iv)).boxed());

    let mut bad_iv_len = base_fields.clone();
    bad_iv_len[6] = FieldValue::Bytes(vec![0x33_u8; 10]);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_iv_len)).boxed());

    // CounterLayout mismatch against embedded geometry (slot 5).
    let mut bad_layout = base_fields.clone();
    bad_layout[5] = FieldValue::Uint8(CounterLayout::NinetySixIvThirtyTwo.wire_code());
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_layout)).boxed());

    // Disallowed Option C1 PlaintextRootDisclosureMode (slot 12).
    let mut bad_mode = base_fields.clone();
    bad_mode[12] = FieldValue::Uint8(match form_descriptor {
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
            PlaintextRootDisclosureMode::Public.wire_code()
        }
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
            PlaintextRootDisclosureMode::Absent.wire_code()
        }
    });
    arms.push(Just(encode_v1_raw_evm_fields(&schema, bad_mode)).boxed());

    // Zero or over-ceiling attempt freshness windows (slots 14, 15).
    let mut zero_tau_soft = base_fields.clone();
    zero_tau_soft[14] = FieldValue::Uint32(0);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, zero_tau_soft)).boxed());

    let mut over_tau_wallet = base_fields.clone();
    over_tau_wallet[15] = FieldValue::Uint32(MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS + 1);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, over_tau_wallet)).boxed());

    // Priced deployment with Included settlement tier (slots 16, 17).
    let mut priced_included = base_fields.clone();
    priced_included[16] = FieldValue::Bool(true);
    priced_included[17] = FieldValue::Uint8(SettlementTierIdentifier::Included.wire_code());
    arms.push(Just(encode_v1_raw_evm_fields(&schema, priced_included)).boxed());

    // Interior 32-byte (21..=63) principal slice (slot 19).
    let mut interior_principal = base_fields.clone();
    interior_principal[19] = FieldValue::Bytes(vec![0xAB_u8; 32]);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, interior_principal)).boxed());

    // All-zero authority_pq_anchor_commitment (slot 22).
    let mut zero_anchor = base_fields.clone();
    zero_anchor[22] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
    arms.push(Just(encode_v1_raw_evm_fields(&schema, zero_anchor)).boxed());

    // Non-canonical trailing word on extensions_and_bindings_bundle (slot 23).
    let mut dirty_bundle = base_fields;
    if let FieldValue::Bytes(mut raw_bundle) = dirty_bundle[23].clone() {
        raw_bundle.extend_from_slice(&[0_u8; 32]);
        dirty_bundle[23] = FieldValue::Bytes(raw_bundle);
    }
    arms.push(Just(encode_v1_raw_evm_fields(&schema, dirty_bundle)).boxed());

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
                    ReleaseCompatibilitySetFormDescriptor::DualStage,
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
                    ReleaseCompatibilitySetFormDescriptor::DualStage,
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
                ReleaseCompatibilitySetFormDescriptor::DualStage,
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
        ReleaseCompatibilitySetFormDescriptor::DualStage,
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
