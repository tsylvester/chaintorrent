//! Shrinking malformed-encoding `proptest` generators wrapped under valid form descriptors for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};

use super::interface::{
    ClientEvidenceAliasFormDescriptor, ClientEvidenceAliasProduct, LoopbackRegistryFormDescriptor,
    LoopbackRegistryProduct, MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES,
    MAX_LOOPBACK_REGISTRY_ENCODED_BYTES, MAX_PORTABLE_PACKUMENT_ENCODED_BYTES,
    PackageHostEncodingVersion, PortablePackumentFormDescriptor, PortablePackumentProduct,
};
use super::mock_proptest::{
    arb_client_evidence_alias_product, arb_loopback_registry_product,
    arb_portable_packument_product,
};

fn bad_version_tag_strategy() -> BoxedStrategy<u8> {
    prop_oneof![Just(0_u8), 2_u8..=u8::MAX].boxed()
}

fn mutate_valid_encoding_to_malformed(
    valid_bytes: Vec<u8>,
    max_bytes: usize,
) -> BoxedStrategy<Vec<u8>> {
    let truncated = if valid_bytes.len() > 2 {
        valid_bytes[..valid_bytes.len() / 2].to_vec()
    } else {
        vec![PackageHostEncodingVersion::V1.wire_code()]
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
            bytes = vec![PackageHostEncodingVersion::V1.wire_code(), 0xFE_u8];
        }
        bytes
    };

    let over_ceiling_len = max_bytes.saturating_add(1);
    let mut over_ceiling = vec![PackageHostEncodingVersion::V1.wire_code(); over_ceiling_len];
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

/// Returns a shrinking `proptest` strategy emitting malformed [`LoopbackRegistryProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_loopback_registry_product(
    form_descriptor: LoopbackRegistryFormDescriptor,
) -> BoxedStrategy<LoopbackRegistryProduct> {
    let invalid_http_verb_frame = vec![
        PackageHostEncodingVersion::V1.wire_code(),
        1_u8,
        9_u8,
        1_u8,
        0_u8,
        0_u8,
        0_u8,
        16_u8,
    ];
    let path_traversal_frame = {
        let mut bytes = vec![PackageHostEncodingVersion::V1.wire_code(), 1_u8, 1_u8, 2_u8];
        let bad_pkg = b"../etc/passwd";
        bytes.extend_from_slice(&u32::try_from(bad_pkg.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(bad_pkg);
        bytes.extend_from_slice(&32_u32.to_be_bytes());
        bytes
    };
    let zero_length_inbound = vec![
        PackageHostEncodingVersion::V1.wire_code(),
        1_u8,
        1_u8,
        1_u8,
        0_u8,
        0_u8,
        0_u8,
        0_u8,
    ];
    prop_oneof![
        arb_loopback_registry_product(form_descriptor).prop_flat_map(move |valid| {
            mutate_valid_encoding_to_malformed(
                valid.canonical_bytes,
                MAX_LOOPBACK_REGISTRY_ENCODED_BYTES,
            )
        }),
        Just(invalid_http_verb_frame),
        Just(path_traversal_frame),
        Just(zero_length_inbound),
    ]
    .prop_map(move |canonical_bytes| LoopbackRegistryProduct {
        form_descriptor,
        canonical_bytes,
    })
    .boxed()
}

/// Returns a shrinking `proptest` strategy emitting malformed [`ClientEvidenceAliasProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_client_evidence_alias_product(
    form_descriptor: ClientEvidenceAliasFormDescriptor,
) -> BoxedStrategy<ClientEvidenceAliasProduct> {
    let all_zero_root_resolution = {
        let mut bytes = vec![PackageHostEncodingVersion::V1.wire_code(), 2_u8, 2_u8, 1_u8];
        let pkg = b"lodash";
        bytes.extend_from_slice(&u32::try_from(pkg.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(pkg);
        let ver = b"1.0.0";
        bytes.extend_from_slice(&u32::try_from(ver.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(ver);
        bytes.extend_from_slice(&[0_u8; 64]);
        bytes.extend_from_slice(&[0_u8; 64]);
        bytes.push(1_u8);
        bytes
    };
    let bad_semver_absent = {
        let mut bytes = vec![PackageHostEncodingVersion::V1.wire_code(), 2_u8, 1_u8, 1_u8];
        let pkg = b"lodash";
        bytes.extend_from_slice(&u32::try_from(pkg.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(pkg);
        let ver = b"01.0.0";
        bytes.extend_from_slice(&u32::try_from(ver.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(ver);
        bytes
    };
    prop_oneof![
        arb_client_evidence_alias_product(form_descriptor).prop_flat_map(move |valid| {
            mutate_valid_encoding_to_malformed(
                valid.canonical_bytes,
                MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES,
            )
        }),
        Just(all_zero_root_resolution),
        Just(bad_semver_absent),
    ]
    .prop_map(move |canonical_bytes| ClientEvidenceAliasProduct {
        form_descriptor,
        canonical_bytes,
    })
    .boxed()
}

/// Returns a shrinking `proptest` strategy emitting malformed [`PortablePackumentProduct`] encodings wrapped under `form_descriptor`.
pub fn arb_malformed_portable_packument_product(
    form_descriptor: PortablePackumentFormDescriptor,
) -> BoxedStrategy<PortablePackumentProduct> {
    let loopback_host_packument = {
        let mut bytes = vec![PackageHostEncodingVersion::V1.wire_code(), 2_u8];
        let pkg = b"lodash";
        bytes.extend_from_slice(&u32::try_from(pkg.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(pkg);
        let host = b"http://127.0.0.1:4873";
        bytes.extend_from_slice(&u32::try_from(host.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(host);
        bytes.extend_from_slice(&0_u32.to_be_bytes());
        bytes.extend_from_slice(&0_u32.to_be_bytes());
        bytes
    };
    let empty_versions_packument = {
        let mut bytes = vec![PackageHostEncodingVersion::V1.wire_code(), 2_u8];
        let pkg = b"lodash";
        bytes.extend_from_slice(&u32::try_from(pkg.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(pkg);
        let host = b"https://registry.npmjs.org";
        bytes.extend_from_slice(&u32::try_from(host.len()).unwrap_or(0).to_be_bytes());
        bytes.extend_from_slice(host);
        bytes.extend_from_slice(&0_u32.to_be_bytes());
        bytes.extend_from_slice(&0_u32.to_be_bytes());
        bytes
    };
    prop_oneof![
        arb_portable_packument_product(form_descriptor).prop_flat_map(move |valid| {
            mutate_valid_encoding_to_malformed(
                valid.canonical_bytes,
                MAX_PORTABLE_PACKUMENT_ENCODED_BYTES,
            )
        }),
        Just(loopback_host_packument),
        Just(empty_versions_packument),
    ]
    .prop_map(move |canonical_bytes| PortablePackumentProduct {
        form_descriptor,
        canonical_bytes,
    })
    .boxed()
}
