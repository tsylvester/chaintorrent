//! Deterministic seeded multi-sample batch builders for all three boundary products in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, ClientEvidenceAliasProduct,
    DistTagsTrustClass, LoopbackRegistryFormDescriptor, LoopbackRegistryProduct,
    MAX_PRE_PARSE_REQUEST_CEILING_BYTES, MIN_PRE_PARSE_REQUEST_CEILING_BYTES, MetadataStorePolicy,
    PackageHostAuthorityScope, PackageNamespaceIdentifier, PortablePackumentFormDescriptor,
    PortablePackumentProduct, PreParseRequestCeiling, PreParseRequestCeilingConstructorParams,
    UpstreamRegistryAvailability,
};
use super::mock_proptest::{
    arb_client_evidence_alias_product, arb_loopback_registry_product,
    arb_portable_packument_product,
};

fn collect_seeded_samples<T: std::fmt::Debug>(
    strategy: BoxedStrategy<T>,
    seed: [u8; 32],
    count: usize,
) -> Vec<T> {
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("valid form strategy produces value tree");
        out.push(tree.current());
    }
    out
}

/// Generates a deterministic seeded batch of valid [`LoopbackRegistryProduct`] instances spanning every closed form descriptor variant and ceiling extreme.
#[must_use]
pub fn build_loopback_registry_form_samples(
    seed: [u8; 32],
    samples_per_variant: usize,
) -> Vec<LoopbackRegistryProduct> {
    let min_ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
        max_bytes: MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
    })
    .expect("minimum ceiling is valid");
    let max_ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
        max_bytes: MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
    })
    .expect("maximum ceiling is valid");
    let descriptors = [
        LoopbackRegistryFormDescriptor::InboundRequest {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            pre_parse_ceiling: min_ceiling,
        },
        LoopbackRegistryFormDescriptor::InboundRequest {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            pre_parse_ceiling: max_ceiling,
        },
        LoopbackRegistryFormDescriptor::OutboundResponse {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        },
    ];
    let mut out = Vec::new();
    for (idx, desc) in descriptors.into_iter().enumerate() {
        let mut local_seed = seed;
        local_seed[0] ^= u8::try_from(idx).unwrap_or(0);
        out.extend(collect_seeded_samples(
            arb_loopback_registry_product(desc),
            local_seed,
            samples_per_variant,
        ));
    }
    out
}

/// Generates a deterministic seeded batch of valid [`ClientEvidenceAliasProduct`] instances spanning every closed form descriptor variant and policy.
#[must_use]
pub fn build_client_evidence_alias_form_samples(
    seed: [u8; 32],
    samples_per_variant: usize,
) -> Vec<ClientEvidenceAliasProduct> {
    let mut out = Vec::new();
    let mut idx = 0_u8;
    for policy in AliasEvidencePolicy::ALL {
        let descriptors = [
            ClientEvidenceAliasFormDescriptor::LookupQuery {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ];
        for desc in descriptors {
            let mut local_seed = seed;
            local_seed[0] ^= idx;
            idx = idx.wrapping_add(1);
            out.extend(collect_seeded_samples(
                arb_client_evidence_alias_product(desc),
                local_seed,
                samples_per_variant,
            ));
        }
    }
    out
}

/// Generates a deterministic seeded batch of valid [`PortablePackumentProduct`] instances spanning every closed form descriptor variant and upstream availability mode.
#[must_use]
pub fn build_portable_packument_form_samples(
    seed: [u8; 32],
    samples_per_variant: usize,
) -> Vec<PortablePackumentProduct> {
    let mut out = Vec::new();
    let mut idx = 0_u8;
    for availability in UpstreamRegistryAvailability::ALL {
        let descriptors = [
            PortablePackumentFormDescriptor::SynthesisInput {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: availability,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            PortablePackumentFormDescriptor::AssembledPackument {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: availability,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ];
        for desc in descriptors {
            let mut local_seed = seed;
            local_seed[0] ^= idx;
            idx = idx.wrapping_add(1);
            out.extend(collect_seeded_samples(
                arb_portable_packument_product(desc),
                local_seed,
                samples_per_variant,
            ));
        }
    }
    out
}
