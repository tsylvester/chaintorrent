//! Deterministic seeded multi-sample batch builders for all three boundary products in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use package_host_port::declaration::PackageNamespaceIdentifier;
use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, EscrowProvenanceProduct,
    IngestAttestationSchemePolicy, IngestCallBudget, IngestCallBudgetConstructorParams,
    IngestIdentifier, MAX_INGEST_DEADLINE_MILLIS, MAX_INGEST_RETRY_ATTEMPTS,
    MAX_INGEST_RETRY_BACKOFF_MILLIS, MAX_UPSTREAM_TARBALL_CEILING_BYTES,
    MIN_INGEST_DEADLINE_MILLIS, MIN_INGEST_RETRY_BACKOFF_MILLIS,
    MIN_UPSTREAM_TARBALL_CEILING_BYTES, ReleaseAttestationFormDescriptor,
    ReleaseAttestationProduct, TarballMutabilityPosture, UpstreamTarballFormDescriptor,
    UpstreamTarballProduct, UpstreamTarballSizeCeiling,
    UpstreamTarballSizeCeilingConstructorParams,
};
use super::mock_proptest::{
    arb_escrow_provenance_product, arb_release_attestation_product, arb_upstream_tarball_product,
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

/// Generates a deterministic seeded batch of valid [`UpstreamTarballProduct`] instances spanning every closed form descriptor variant and ceiling/budget extreme.
#[must_use]
pub fn build_upstream_tarball_form_samples(
    seed: [u8; 32],
    samples_per_variant: usize,
) -> Vec<UpstreamTarballProduct> {
    let min_ceiling =
        UpstreamTarballSizeCeiling::try_new(UpstreamTarballSizeCeilingConstructorParams {
            max_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES,
        })
        .expect("minimum ceiling is valid");
    let max_ceiling =
        UpstreamTarballSizeCeiling::try_new(UpstreamTarballSizeCeilingConstructorParams {
            max_bytes: MAX_UPSTREAM_TARBALL_CEILING_BYTES,
        })
        .expect("maximum ceiling is valid");
    let min_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: MIN_INGEST_DEADLINE_MILLIS,
        max_attempts: 1,
        base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
    })
    .expect("minimum call budget is valid");
    let max_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: MAX_INGEST_DEADLINE_MILLIS,
        max_attempts: MAX_INGEST_RETRY_ATTEMPTS,
        base_backoff_millis: MAX_INGEST_RETRY_BACKOFF_MILLIS,
    })
    .expect("maximum call budget is valid");

    let descriptors = [
        UpstreamTarballFormDescriptor::FetchRequest {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            tarball_ceiling: min_ceiling,
            call_budget: min_budget,
            mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
            tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        },
        UpstreamTarballFormDescriptor::FetchRequest {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            tarball_ceiling: max_ceiling,
            call_budget: max_budget,
            mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
            tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        },
        UpstreamTarballFormDescriptor::VerifiedTarball {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            tarball_ceiling: min_ceiling,
            mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
        UpstreamTarballFormDescriptor::VerifiedTarball {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            tarball_ceiling: max_ceiling,
            mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
    ];
    let mut out = Vec::new();
    for (idx, desc) in descriptors.into_iter().enumerate() {
        let mut local_seed = seed;
        local_seed[0] ^= u8::try_from(idx).unwrap_or(0);
        out.extend(collect_seeded_samples(
            arb_upstream_tarball_product(desc),
            local_seed,
            samples_per_variant,
        ));
    }
    out
}

/// Generates a deterministic seeded batch of valid [`ReleaseAttestationProduct`] instances spanning every closed form descriptor variant and policy.
#[must_use]
pub fn build_release_attestation_form_samples(
    seed: [u8; 32],
    samples_per_variant: usize,
) -> Vec<ReleaseAttestationProduct> {
    let mut out = Vec::new();
    let mut idx = 0_u8;
    for scheme_policy in IngestAttestationSchemePolicy::ALL {
        let descriptors = [
            ReleaseAttestationFormDescriptor::VerificationQuery {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            ReleaseAttestationFormDescriptor::ValidatedAttestation {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ];
        for desc in descriptors {
            let mut local_seed = seed;
            local_seed[0] ^= idx;
            idx = idx.wrapping_add(1);
            out.extend(collect_seeded_samples(
                arb_release_attestation_product(desc),
                local_seed,
                samples_per_variant,
            ));
        }
    }
    out
}

/// Generates a deterministic seeded batch of valid [`EscrowProvenanceProduct`] instances spanning every closed form descriptor variant and policy.
#[must_use]
pub fn build_escrow_provenance_form_samples(
    seed: [u8; 32],
    samples_per_variant: usize,
) -> Vec<EscrowProvenanceProduct> {
    let mut out = Vec::new();
    let mut idx = 0_u8;
    for scheme_policy in IngestAttestationSchemePolicy::ALL {
        let descriptors = [
            EscrowProvenanceFormDescriptor::BindingInput {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            },
            EscrowProvenanceFormDescriptor::EscrowRecord {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            },
        ];
        for desc in descriptors {
            let mut local_seed = seed;
            local_seed[0] ^= idx;
            idx = idx.wrapping_add(1);
            out.extend(collect_seeded_samples(
                arb_escrow_provenance_product(desc),
                local_seed,
                samples_per_variant,
            ));
        }
    }
    out
}
