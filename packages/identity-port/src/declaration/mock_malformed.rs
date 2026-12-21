//! Shrinking malformed-encoding `proptest` generators wrapped under valid closed form descriptors for [`super`].

#![allow(clippy::arithmetic_side_effects)]

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyFormDescriptor;

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityEncodingVersion,
    MAX_DID_ANCHOR_RECORD_ENCODED_BYTES, MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES,
    MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES, PublisherAuthorityBindingFormDescriptor,
    RawBytesStrategy, U8Strategy,
};
use super::interface_conformance::{
    DidAnchorRecordProductStrategy, EscrowIdentityCommitmentProductStrategy,
    PublisherAuthorityBindingProductStrategy,
};
use super::interface_products::{
    DidAnchorRecordProduct, EscrowIdentityCommitmentProduct, PublisherAuthorityBindingProduct,
};
use super::mock::{
    DidAnchorRecordConstructorParamsOverrides, EscrowIdentityCommitmentConstructorParamsOverrides,
    PublisherAuthorityBindingConstructorParamsOverrides, build_did_anchor_record_product,
    build_escrow_identity_commitment_product, build_publisher_authority_binding_product,
};

fn arb_unsupported_version_byte() -> U8Strategy {
    prop_oneof![
        1 => Just(0_u8),
        3 => 2_u8..=u8::MAX,
    ]
    .boxed()
}

fn arb_structural_corruptions(base: Vec<u8>, max_bytes: usize) -> RawBytesStrategy {
    let base_len = base.len();
    let empty = Just(Vec::new());
    let oversized = Just(vec![IdentityEncodingVersion::V1.wire_code(); max_bytes + 1]);
    let bad_version =
        (arb_unsupported_version_byte(), Just(base.clone())).prop_map(|(v, mut b)| {
            b[0] = v;
            b
        });
    let truncated = (1_usize..base_len, Just(base.clone())).prop_map(|(cut, mut b)| {
        b.truncate(cut);
        b
    });
    let trailing = (any::<u8>(), Just(base.clone())).prop_map(|(extra, mut b)| {
        b.push(extra);
        b
    });
    let bad_inner_form = (Just(base), 0_u8..=u8::MAX).prop_map(|(mut b, bad_code)| {
        let corrupted = if bad_code == b[1] {
            bad_code.wrapping_add(1)
        } else {
            bad_code
        };
        b[1] = corrupted;
        b
    });
    prop_oneof![
        2 => empty,
        1 => oversized,
        3 => bad_version,
        3 => truncated,
        3 => trailing,
        3 => bad_inner_form,
    ]
    .boxed()
}

/// Shrinking malformed-encoding generator emitting invalid [`PublisherAuthorityBindingProduct`] encodings wrapped under valid form descriptors.
pub fn arb_malformed_publisher_authority_binding_product()
-> PublisherAuthorityBindingProductStrategy {
    select(PublisherAuthorityBindingFormDescriptor::ALL.to_vec())
        .prop_flat_map(|form_descriptor| {
            let valid = build_publisher_authority_binding_product(
                PublisherAuthorityBindingConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: None,
                },
            );
            let base = valid.encoding;
            let structural = arb_structural_corruptions(
                base.clone(),
                MAX_PUBLISHER_AUTHORITY_BINDING_ENCODED_BYTES,
            );
            let bad_posture = Just({
                let mut mutated = base.clone();
                mutated[2] = DeploymentAuthorityPosture::FirstFinderEscrow.wire_code();
                mutated
            });
            let bad_chain_wire = Just({
                let mut mutated = base.clone();
                mutated[3] = 0xFF_u8;
                mutated
            });
            let bad_layer_tail = Just({
                let mut mutated = base;
                let len = mutated.len();
                if len >= 4 {
                    // Corrupt the trailing capability layer wire code ahead of replay_keying_mode.
                    mutated[len - 2] = 0xFF_u8;
                }
                mutated
            });
            prop_oneof![
                6 => structural,
                2 => bad_posture,
                2 => bad_chain_wire,
                2 => bad_layer_tail,
            ]
            .prop_map(move |encoding| PublisherAuthorityBindingProduct {
                form_descriptor,
                encoding,
            })
        })
        .boxed()
}

/// Shrinking malformed-encoding generator emitting invalid [`EscrowIdentityCommitmentProduct`] encodings wrapped under valid form descriptors.
pub fn arb_malformed_escrow_identity_commitment_product() -> EscrowIdentityCommitmentProductStrategy
{
    select(EscrowIdentityCommitmentFormDescriptor::ALL.to_vec())
        .prop_flat_map(|form_descriptor| {
            let valid = build_escrow_identity_commitment_product(
                EscrowIdentityCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: None,
                },
            );
            let base = valid.encoding;
            let structural = arb_structural_corruptions(
                base.clone(),
                MAX_ESCROW_IDENTITY_COMMITMENT_ENCODED_BYTES,
            );
            let bad_posture = Just({
                let mut mutated = base.clone();
                mutated[2] = DeploymentAuthorityPosture::ExplicitPublisher.wire_code();
                mutated
            });
            let zero_asset_root = Just({
                let mut mutated = base.clone();
                // Offset: version(1) + form(1) + posture(1) + chain(1) + deployment_id(64) = 68.
                mutated[68..68 + BYTES64_IDENTIFIER_BYTES].fill(0_u8);
                mutated
            });
            let bad_utf8_provenance = Just({
                let mut mutated = base;
                // Offset: 68 + asset_root(64) + param_set(64) + prov_len(4) = 200.
                if mutated.len() > 200 {
                    mutated[200] = 0xFF_u8;
                }
                mutated
            });
            prop_oneof![
                6 => structural,
                2 => bad_posture,
                2 => zero_asset_root,
                2 => bad_utf8_provenance,
            ]
            .prop_map(move |encoding| EscrowIdentityCommitmentProduct {
                form_descriptor,
                encoding,
            })
        })
        .boxed()
}

/// Shrinking malformed-encoding generator emitting invalid [`DidAnchorRecordProduct`] encodings wrapped under valid form descriptors.
pub fn arb_malformed_did_anchor_record_product() -> DidAnchorRecordProductStrategy {
    select(DidAnchorRecordFormDescriptor::ALL.to_vec())
        .prop_flat_map(|form_descriptor| {
            let valid =
                build_did_anchor_record_product(DidAnchorRecordConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: None,
                });
            let base = valid.encoding;
            let structural =
                arb_structural_corruptions(base.clone(), MAX_DID_ANCHOR_RECORD_ENCODED_BYTES);
            let bad_chain = Just({
                let mut mutated = base.clone();
                mutated[2] = 0xFF_u8;
                mutated
            });
            let bad_envelope_form = Just({
                let mut mutated = base;
                if let Some(last) = mutated.last_mut() {
                    *last = EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral.wire_code();
                }
                mutated
            });
            prop_oneof![
                6 => structural,
                2 => bad_chain,
                2 => bad_envelope_form,
            ]
            .prop_map(move |encoding| DidAnchorRecordProduct {
                form_descriptor,
                encoding,
            })
        })
        .boxed()
}
