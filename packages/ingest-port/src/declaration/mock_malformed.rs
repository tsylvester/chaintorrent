//! Shrinking malformed-encoding `proptest` generators wrapped under valid form descriptors for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};
use protocol_products::key_commitment::{
    SignatureSchemeId, TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier,
    TlsPeerAuthenticationMode,
};

use super::interface::{
    EscrowProvenanceFormDescriptor, EscrowProvenanceProduct, IngestEncodingVersion,
    MAX_ESCROW_PROVENANCE_ENCODED_BYTES, MAX_RELEASE_ATTESTATION_ENCODED_BYTES,
    MAX_UPSTREAM_TARBALL_ENCODED_BYTES, ReleaseAttestationFormDescriptor,
    ReleaseAttestationProduct, UpstreamTarballFormDescriptor, UpstreamTarballProduct,
};
use super::mock_proptest::{
    arb_escrow_provenance_product, arb_release_attestation_product, arb_upstream_tarball_product,
};

fn bad_version_tag_strategy() -> BoxedStrategy<u8> {
    prop_oneof![Just(0_u8), 2_u8..=u8::MAX].boxed()
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_sample_alias(out: &mut Vec<u8>) {
    out.push(1_u8);
    push_len_prefixed(out, b"lodash");
    push_len_prefixed(out, b"1.0.0");
}

fn mutate_valid_encoding_to_malformed(
    valid_bytes: Vec<u8>,
    max_bytes: usize,
) -> BoxedStrategy<Vec<u8>> {
    let truncated = if valid_bytes.len() > 2 {
        valid_bytes[..valid_bytes.len() / 2].to_vec()
    } else {
        vec![IngestEncodingVersion::V1.wire_code()]
    };
    let mut with_trailing = valid_bytes.clone();
    with_trailing.push(0xFF_u8);

    let bad_tag_with_payload = bad_version_tag_strategy().prop_map({
        let base = valid_bytes.clone();
        move |bad_tag| {
            let mut bytes = base.clone();
            if bytes.is_empty() {
                bytes.push(bad_tag);
            } else {
                bytes[0] = bad_tag;
            }
            bytes
        }
    });

    let unknown_arm_tag = {
        let mut bytes = valid_bytes.clone();
        if bytes.len() > 1 {
            bytes[1] = 0xFE_u8;
        } else {
            bytes = vec![IngestEncodingVersion::V1.wire_code(), 0xFE_u8];
        }
        bytes
    };

    let over_ceiling_len = max_bytes.saturating_add(1);
    let mut over_ceiling = vec![IngestEncodingVersion::V1.wire_code(); over_ceiling_len];
    if over_ceiling.len() > 1 {
        over_ceiling[1] = 1_u8;
    }

    prop_oneof![
        Just(Vec::new()),
        bad_tag_with_payload,
        Just(truncated),
        Just(with_trailing),
        Just(unknown_arm_tag),
        Just(over_ceiling),
    ]
    .boxed()
}

/// Returns a shrinking `proptest` strategy emitting malformed [`UpstreamTarballProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_upstream_tarball_product(
    form_descriptor: UpstreamTarballFormDescriptor,
) -> BoxedStrategy<UpstreamTarballProduct> {
    let zero_rtt_tls_fetch = {
        let mut bytes = vec![IngestEncodingVersion::V1.wire_code(), 1_u8];
        push_sample_alias(&mut bytes);
        push_len_prefixed(
            &mut bytes,
            b"https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz",
        );
        bytes.push(0_u8);
        bytes.extend_from_slice(
            &TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024
                .wire_code()
                .to_be_bytes(),
        );
        bytes.extend_from_slice(
            &TlsKeyExchangeGroupIdentifier::X25519MlKem768
                .wire_code()
                .to_be_bytes(),
        );
        bytes.extend_from_slice(
            &TlsCipherSuiteIdentifier::TlsAes256GcmSha384
                .wire_code()
                .to_be_bytes(),
        );
        bytes.push(TlsPeerAuthenticationMode::WebPkiHybridChain.wire_code());
        bytes.push(0_u8);
        bytes.push(0_u8);
        bytes.push(1_u8);
        bytes.push(1_u8);
        bytes.push(1_u8); // zero_rtt_early_data_enabled == true (forbidden)
        bytes
    };
    let pinned_tls_fetch = {
        let mut bytes = vec![IngestEncodingVersion::V1.wire_code(), 1_u8];
        push_sample_alias(&mut bytes);
        push_len_prefixed(
            &mut bytes,
            b"https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz",
        );
        bytes.push(0_u8);
        bytes.extend_from_slice(
            &TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024
                .wire_code()
                .to_be_bytes(),
        );
        bytes.extend_from_slice(
            &TlsKeyExchangeGroupIdentifier::X25519MlKem768
                .wire_code()
                .to_be_bytes(),
        );
        bytes.extend_from_slice(
            &TlsCipherSuiteIdentifier::TlsAes256GcmSha384
                .wire_code()
                .to_be_bytes(),
        );
        bytes.push(TlsPeerAuthenticationMode::PinnedPureMlDsa87.wire_code());
        bytes.push(0_u8);
        bytes.push(0_u8);
        bytes.push(1_u8);
        bytes.push(1_u8);
        bytes.push(0_u8);
        bytes
    };
    let all_zero_root_verified = {
        let mut bytes = vec![IngestEncodingVersion::V1.wire_code(), 2_u8];
        push_sample_alias(&mut bytes);
        push_len_prefixed(
            &mut bytes,
            b"https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz",
        );
        bytes.extend_from_slice(&[0_u8; 64]);
        bytes.push(1_u8);
        bytes.extend_from_slice(&[0x5A_u8; 64]);
        push_len_prefixed(&mut bytes, b"tarball-bytes");
        bytes
    };
    prop_oneof![
        arb_upstream_tarball_product(form_descriptor).prop_flat_map(move |valid| {
            mutate_valid_encoding_to_malformed(
                valid.canonical_bytes,
                MAX_UPSTREAM_TARBALL_ENCODED_BYTES,
            )
        }),
        Just(zero_rtt_tls_fetch),
        Just(pinned_tls_fetch),
        Just(all_zero_root_verified),
    ]
    .prop_map(move |canonical_bytes| UpstreamTarballProduct {
        form_descriptor,
        canonical_bytes,
    })
    .boxed()
}

/// Returns a shrinking `proptest` strategy emitting malformed [`ReleaseAttestationProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_release_attestation_product(
    form_descriptor: ReleaseAttestationFormDescriptor,
) -> BoxedStrategy<ReleaseAttestationProduct> {
    let disallowed_scheme_and_non_sec1 = {
        let mut bytes = vec![IngestEncodingVersion::V1.wire_code(), 1_u8];
        push_sample_alias(&mut bytes);
        bytes.extend_from_slice(&[0x11_u8; 64]);
        bytes.push(1_u8);
        bytes.extend_from_slice(&[0x22_u8; 64]);
        bytes.extend_from_slice(&1_000_u64.to_be_bytes());
        bytes.extend_from_slice(&1_u32.to_be_bytes());
        bytes.extend_from_slice(&[0x33_u8; 64]);
        bytes.push(1_u8);
        bytes.extend_from_slice(&SignatureSchemeId::MlDsa87.wire_code().to_be_bytes());
        bytes.extend_from_slice(&[0x33_u8; 64]);
        push_len_prefixed(&mut bytes, &[0x44_u8; 40]); // non-SEC1 width
        bytes.extend_from_slice(&500_u64.to_be_bytes());
        bytes.push(0_u8);
        bytes.push(0_u8);
        bytes
    };
    let non_ascending_source_keys = {
        let mut bytes = vec![IngestEncodingVersion::V1.wire_code(), 1_u8];
        push_sample_alias(&mut bytes);
        bytes.extend_from_slice(&[0x11_u8; 64]);
        bytes.push(1_u8);
        bytes.extend_from_slice(&[0x22_u8; 64]);
        bytes.extend_from_slice(&1_000_u64.to_be_bytes());
        bytes.extend_from_slice(&2_u32.to_be_bytes());
        for key_byte in [0x99_u8, 0x11_u8] {
            bytes.extend_from_slice(&[key_byte; 64]);
            bytes.push(1_u8);
            bytes.extend_from_slice(&SignatureSchemeId::EcdsaP256.wire_code().to_be_bytes());
            bytes.extend_from_slice(&[key_byte; 64]);
            let mut pk = vec![0x22_u8; 33];
            pk[0] = 0x02_u8;
            push_len_prefixed(&mut bytes, &pk);
            bytes.extend_from_slice(&500_u64.to_be_bytes());
            bytes.push(0_u8);
        }
        bytes.push(0_u8);
        bytes
    };
    let mismatched_preimage_validated = {
        let mut bytes = vec![IngestEncodingVersion::V1.wire_code(), 2_u8];
        push_sample_alias(&mut bytes);
        bytes.extend_from_slice(&[0x11_u8; 64]);
        bytes.push(1_u8);
        bytes.extend_from_slice(&[0x22_u8; 64]);
        push_len_prefixed(&mut bytes, b"other@2.0.0:sha512-invalid");
        bytes.push(0_u8);
        bytes.push(0_u8);
        bytes
    };
    prop_oneof![
        arb_release_attestation_product(form_descriptor).prop_flat_map(move |valid| {
            mutate_valid_encoding_to_malformed(
                valid.canonical_bytes,
                MAX_RELEASE_ATTESTATION_ENCODED_BYTES,
            )
        }),
        Just(disallowed_scheme_and_non_sec1),
        Just(non_ascending_source_keys),
        Just(mismatched_preimage_validated),
    ]
    .prop_map(move |canonical_bytes| ReleaseAttestationProduct {
        form_descriptor,
        canonical_bytes,
    })
    .boxed()
}

/// Returns a shrinking `proptest` strategy emitting malformed [`EscrowProvenanceProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_escrow_provenance_product(
    form_descriptor: EscrowProvenanceFormDescriptor,
) -> BoxedStrategy<EscrowProvenanceProduct> {
    let all_zero_deployment_id_record = {
        let mut bytes = vec![IngestEncodingVersion::V1.wire_code(), 2_u8];
        bytes.extend_from_slice(&[0_u8; 64]); // all-zero DeploymentId
        bytes.extend_from_slice(&[0x11_u8; 64]);
        push_sample_alias(&mut bytes);
        push_len_prefixed(
            &mut bytes,
            b"https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz",
        );
        bytes.push(1_u8);
        bytes.extend_from_slice(&[0x22_u8; 64]);
        bytes.push(0_u8);
        bytes.extend_from_slice(&[0x33_u8; 64]);
        bytes.extend_from_slice(&0_u32.to_be_bytes());
        bytes
    };
    let live_root_in_dead_roots = {
        let mut bytes = vec![IngestEncodingVersion::V1.wire_code(), 2_u8];
        bytes.extend_from_slice(&[0x10_u8; 64]);
        bytes.extend_from_slice(&[0x55_u8; 64]); // asset_root
        push_sample_alias(&mut bytes);
        push_len_prefixed(
            &mut bytes,
            b"https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz",
        );
        bytes.push(1_u8);
        bytes.extend_from_slice(&[0x22_u8; 64]);
        bytes.push(0_u8);
        bytes.extend_from_slice(&[0x33_u8; 64]);
        bytes.extend_from_slice(&1_u32.to_be_bytes());
        bytes.extend_from_slice(&[0x55_u8; 64]); // contains live asset_root
        bytes
    };
    let non_ascending_dead_roots = {
        let mut bytes = vec![IngestEncodingVersion::V1.wire_code(), 2_u8];
        bytes.extend_from_slice(&[0x10_u8; 64]);
        bytes.extend_from_slice(&[0x11_u8; 64]);
        push_sample_alias(&mut bytes);
        push_len_prefixed(
            &mut bytes,
            b"https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz",
        );
        bytes.push(1_u8);
        bytes.extend_from_slice(&[0x22_u8; 64]);
        bytes.push(0_u8);
        bytes.extend_from_slice(&[0x33_u8; 64]);
        bytes.extend_from_slice(&2_u32.to_be_bytes());
        bytes.extend_from_slice(&[0x88_u8; 64]);
        bytes.extend_from_slice(&[0x22_u8; 64]);
        bytes
    };
    prop_oneof![
        arb_escrow_provenance_product(form_descriptor).prop_flat_map(move |valid| {
            mutate_valid_encoding_to_malformed(
                valid.canonical_bytes,
                MAX_ESCROW_PROVENANCE_ENCODED_BYTES,
            )
        }),
        Just(all_zero_deployment_id_record),
        Just(live_root_in_dead_roots),
        Just(non_ascending_dead_roots),
    ]
    .prop_map(move |canonical_bytes| EscrowProvenanceProduct {
        form_descriptor,
        canonical_bytes,
    })
    .boxed()
}
