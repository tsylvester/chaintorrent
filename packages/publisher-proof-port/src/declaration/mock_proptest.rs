//! Deterministic seeded `proptest` valid-form product builders covering every closed evidence and verdict form combination, boundary extreme, and interior range in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::collection::vec as prop_vec;
use proptest::prelude::{BoxedStrategy, Strategy, any, prop_oneof};
use proptest::sample;
use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
};

use super::interface::{
    MAX_COVERED_VERSION_COUNT, MAX_OAUTH_TOKEN_BYTES, MAX_PACKAGE_NAME_BYTES,
    MAX_PACKAGE_NAMESPACE_BYTES, MAX_PROOF_VALIDITY_WINDOW_SECONDS, MAX_REPOSITORY_URI_BYTES,
    MAX_SIGSTORE_BUNDLE_BYTES, MIN_COVERED_VERSION_COUNT, MIN_OAUTH_TOKEN_BYTES,
    MIN_PACKAGE_NAME_BYTES, MIN_PACKAGE_NAMESPACE_BYTES, MIN_PROOF_VALIDITY_WINDOW_SECONDS,
    MIN_SIGSTORE_BUNDLE_BYTES, OAuthProviderScope, PublisherProofEvidenceFormDescriptor,
    PublisherProofPurpose, PublisherProofVerdictFormDescriptor,
};
use super::interface_error::{
    PublisherProofEvidenceProductStrategy, PublisherProofVerdictProductStrategy,
};
use super::interface_products::{
    MaintainerOauthEvidenceView, PublisherProofEvidenceConstructorParams,
    PublisherProofEvidenceProduct, PublisherProofEvidenceView,
    PublisherProofVerdictConstructorParams, PublisherProofVerdictProduct,
    PublisherProofVerdictView, SigstoreProvenanceEvidenceView, VerifiedMaintainerOauthVerdictView,
    VerifiedProvenanceVerdictView,
};
use super::mock::{ALL_EVIDENCE_FORM_DESCRIPTORS, ALL_VERDICT_FORM_DESCRIPTORS};

const NAMESPACE_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._-";
const ADMITTED_SIGSTORE_SCHEMES: [SignatureSchemeId; 4] = [
    SignatureSchemeId::EcdsaP256,
    SignatureSchemeId::EcdsaP384,
    SignatureSchemeId::Ed25519,
    SignatureSchemeId::MlDsa87,
];

fn arb_nonzero_bytes20() -> BoxedStrategy<[u8; EVM_PRINCIPAL_ID_BYTES]> {
    prop_oneof![
        1 => proptest::strategy::Just({
            let mut b = [0_u8; EVM_PRINCIPAL_ID_BYTES];
            b[EVM_PRINCIPAL_ID_BYTES - 1] = 1;
            b
        }),
        1 => proptest::strategy::Just([0xFF_u8; EVM_PRINCIPAL_ID_BYTES]),
        6 => any::<[u8; EVM_PRINCIPAL_ID_BYTES]>().prop_map(|mut b| {
            if b == [0_u8; EVM_PRINCIPAL_ID_BYTES] {
                b[0] = 1;
            }
            b
        }),
    ]
    .boxed()
}

fn arb_nonzero_bytes64() -> BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]> {
    prop_oneof![
        1 => proptest::strategy::Just({
            let mut b = [0_u8; BYTES64_IDENTIFIER_BYTES];
            b[BYTES64_IDENTIFIER_BYTES - 1] = 1;
            b
        }),
        1 => proptest::strategy::Just([0xFF_u8; BYTES64_IDENTIFIER_BYTES]),
        6 => any::<[u8; BYTES64_IDENTIFIER_BYTES]>().prop_map(|mut b| {
            if b == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                b[0] = 1;
            }
            b
        }),
    ]
    .boxed()
}

fn arb_principal(form: PrincipalIdFormDescriptor) -> BoxedStrategy<PrincipalId> {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => arb_nonzero_bytes20()
            .prop_map(|bytes| {
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
                })
                .expect("non-zero 20-byte principal satisfies PrincipalId invariants")
            })
            .boxed(),
        PrincipalIdFormDescriptor::ProtocolBytes64 => arb_nonzero_bytes64()
            .prop_map(|bytes| {
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
                })
                .expect("non-zero 64-byte principal satisfies PrincipalId invariants")
            })
            .boxed(),
    }
}

fn arb_ct_root() -> BoxedStrategy<CtMerkle512Root> {
    arb_nonzero_bytes64()
        .prop_map(|bytes| {
            let mut root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            root_bytes.copy_from_slice(&bytes);
            CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes: root_bytes })
                .expect("non-zero 64-byte root satisfies CtMerkle512Root invariants")
        })
        .boxed()
}

fn arb_namespace() -> BoxedStrategy<String> {
    let char_strat = sample::select(NAMESPACE_ALPHABET.to_vec());
    prop_oneof![
        1 => proptest::strategy::Just("a".to_owned()),
        1 => proptest::strategy::Just("a".repeat(MAX_PACKAGE_NAMESPACE_BYTES)),
        6 => prop_vec(char_strat, MIN_PACKAGE_NAMESPACE_BYTES..=MAX_PACKAGE_NAMESPACE_BYTES)
            .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII alphabet is valid UTF-8")),
    ]
    .boxed()
}

fn arb_package_name() -> BoxedStrategy<String> {
    prop_oneof![
        1 => proptest::strategy::Just("x".to_owned()),
        1 => proptest::strategy::Just("p".repeat(MAX_PACKAGE_NAME_BYTES)),
        6 => prop_vec(0x21_u8..=0x7E_u8, MIN_PACKAGE_NAME_BYTES..=MAX_PACKAGE_NAME_BYTES)
            .prop_map(|bytes| String::from_utf8(bytes).expect("printable ASCII is valid UTF-8")),
    ]
    .boxed()
}

fn arb_repository_uri() -> BoxedStrategy<String> {
    let suffix_max = MAX_REPOSITORY_URI_BYTES - 8;
    prop_oneof![
        1 => proptest::strategy::Just("https://a".to_owned()),
        1 => proptest::strategy::Just(format!("https://{}", "r".repeat(suffix_max))),
        6 => prop_vec(0x21_u8..=0x7E_u8, 1..=suffix_max).prop_map(|bytes| {
            let suffix = String::from_utf8(bytes).expect("printable ASCII is valid UTF-8");
            format!("https://{suffix}")
        }),
    ]
    .boxed()
}

fn arb_sigstore_bundle() -> BoxedStrategy<Vec<u8>> {
    prop_oneof![
        1 => proptest::strategy::Just(vec![0x01_u8; MIN_SIGSTORE_BUNDLE_BYTES]),
        1 => proptest::strategy::Just(vec![0xAA_u8; MAX_SIGSTORE_BUNDLE_BYTES]),
        6 => prop_vec(any::<u8>(), MIN_SIGSTORE_BUNDLE_BYTES..=128),
        2 => (MIN_SIGSTORE_BUNDLE_BYTES..=MAX_SIGSTORE_BUNDLE_BYTES).prop_map(|len| vec![0x5A_u8; len]),
    ]
    .boxed()
}

fn arb_oauth_token() -> BoxedStrategy<SecretWrapper> {
    prop_oneof![
        1 => proptest::strategy::Just(vec![0x55_u8; MIN_OAUTH_TOKEN_BYTES]),
        1 => proptest::strategy::Just(vec![0x77_u8; MAX_OAUTH_TOKEN_BYTES]),
        6 => prop_vec(any::<u8>(), MIN_OAUTH_TOKEN_BYTES..=96),
        2 => (MIN_OAUTH_TOKEN_BYTES..=MAX_OAUTH_TOKEN_BYTES).prop_map(|len| vec![0x66_u8; len]),
    ]
    .prop_map(|secret_bytes| {
        let declared_byte_length = secret_bytes.len();
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::VerificationSecret {
                declared_byte_length,
            },
            secret_bytes,
        })
        .expect("bounded OAuth token bytes construct a valid VerificationSecret")
    })
    .boxed()
}

fn arb_timestamp() -> BoxedStrategy<u64> {
    prop_oneof![
        1 => proptest::strategy::Just(1_u64),
        1 => proptest::strategy::Just(u64::MAX - MAX_PROOF_VALIDITY_WINDOW_SECONDS),
        6 => 1_000_000_000_u64..=2_000_000_000_u64,
    ]
    .boxed()
}

fn arb_validity_span() -> BoxedStrategy<u64> {
    prop_oneof![
        1 => proptest::strategy::Just(MIN_PROOF_VALIDITY_WINDOW_SECONDS),
        1 => proptest::strategy::Just(MAX_PROOF_VALIDITY_WINDOW_SECONDS),
        6 => MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS,
    ]
    .boxed()
}

fn arb_covered_versions(purpose: PublisherProofPurpose) -> BoxedStrategy<u32> {
    match purpose {
        PublisherProofPurpose::ExplicitPublishing => proptest::strategy::Just(1_u32).boxed(),
        PublisherProofPurpose::EscrowClaim => prop_oneof![
            1 => proptest::strategy::Just(MIN_COVERED_VERSION_COUNT),
            1 => proptest::strategy::Just(MAX_COVERED_VERSION_COUNT),
            6 => MIN_COVERED_VERSION_COUNT..=MAX_COVERED_VERSION_COUNT,
        ]
        .boxed(),
    }
}

/// Deterministic seeded valid-form `proptest` builder for a specific [`PublisherProofEvidenceFormDescriptor`].
pub fn arb_publisher_proof_evidence_product_for_form(
    form: PublisherProofEvidenceFormDescriptor,
) -> PublisherProofEvidenceProductStrategy {
    match form {
        PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
            purpose,
            principal_form,
            transparency_policy,
        } => (
            arb_principal(principal_form),
            arb_namespace(),
            arb_package_name(),
            arb_ct_root(),
            sample::select(ADMITTED_SIGSTORE_SCHEMES.to_vec()),
            arb_sigstore_bundle(),
            arb_repository_uri(),
            arb_oauth_token(),
            arb_timestamp(),
        )
            .prop_map(
                move |(
                    claimant_principal,
                    package_namespace,
                    package_name,
                    target_version_range_digest,
                    sigstore_signature_scheme,
                    sigstore_bundle_bytes,
                    repository_uri,
                    github_oauth_token,
                    presented_at_unix_seconds,
                )| {
                    PublisherProofEvidenceProduct::try_new(
                        PublisherProofEvidenceConstructorParams {
                            form_descriptor: form,
                            view: PublisherProofEvidenceView::SigstoreProvenance(
                                SigstoreProvenanceEvidenceView {
                                    purpose,
                                    transparency_policy,
                                    claimant_principal,
                                    package_namespace,
                                    package_name,
                                    target_version_range_digest,
                                    upstream_attestation_presence:
                                        UpstreamAttestationPresence::SignedSourceStatement,
                                    sigstore_signature_scheme,
                                    sigstore_bundle_bytes,
                                    repository_uri,
                                    github_oauth_token,
                                    presented_at_unix_seconds,
                                },
                            ),
                        },
                    )
                    .expect("generated SigstoreProvenance evidence satisfies every invariant")
                },
            )
            .boxed(),
        PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
            purpose,
            principal_form,
        } => (
            arb_principal(principal_form),
            arb_namespace(),
            arb_package_name(),
            arb_ct_root(),
            sample::select(UpstreamAttestationPresence::ALL.to_vec()),
            arb_oauth_token(),
            arb_timestamp(),
        )
            .prop_map(
                move |(
                    claimant_principal,
                    package_namespace,
                    package_name,
                    target_version_range_digest,
                    upstream_attestation_presence,
                    maintainer_oauth_token,
                    presented_at_unix_seconds,
                )| {
                    PublisherProofEvidenceProduct::try_new(
                        PublisherProofEvidenceConstructorParams {
                            form_descriptor: form,
                            view: PublisherProofEvidenceView::MaintainerOauth(
                                MaintainerOauthEvidenceView {
                                    purpose,
                                    claimant_principal,
                                    package_namespace,
                                    package_name,
                                    target_version_range_digest,
                                    upstream_attestation_presence,
                                    oauth_provider_scope: OAuthProviderScope::NpmMaintainerListing,
                                    maintainer_oauth_token,
                                    presented_at_unix_seconds,
                                },
                            ),
                        },
                    )
                    .expect("generated NpmMaintainerOauth evidence satisfies every invariant")
                },
            )
            .boxed(),
    }
}

/// Deterministic seeded valid-form `proptest` builder spanning all eight [`ALL_EVIDENCE_FORM_DESCRIPTORS`] combinations.
pub fn arb_publisher_proof_evidence_product() -> PublisherProofEvidenceProductStrategy {
    sample::select(ALL_EVIDENCE_FORM_DESCRIPTORS.to_vec())
        .prop_flat_map(arb_publisher_proof_evidence_product_for_form)
        .boxed()
}

/// Deterministic seeded valid-form `proptest` builder for a specific [`PublisherProofVerdictFormDescriptor`].
pub fn arb_publisher_proof_verdict_product_for_form(
    form: PublisherProofVerdictFormDescriptor,
) -> PublisherProofVerdictProductStrategy {
    match form {
        PublisherProofVerdictFormDescriptor::Provenance {
            purpose,
            principal_form,
            transparency_policy,
        } => (
            arb_principal(principal_form),
            arb_namespace(),
            arb_package_name(),
            arb_ct_root(),
            arb_covered_versions(purpose),
            arb_repository_uri(),
            arb_ct_root(),
            arb_timestamp(),
            arb_validity_span(),
        )
            .prop_map(
                move |(
                    claimant_principal,
                    package_namespace,
                    package_name,
                    claim_set_root,
                    covered_version_count,
                    verified_repository_uri,
                    sigstore_bundle_digest,
                    verified_at_unix_seconds,
                    validity_span,
                )| {
                    let expires_at_unix_seconds = verified_at_unix_seconds + validity_span;
                    PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
                        form_descriptor: form,
                        view: PublisherProofVerdictView::Provenance(
                            VerifiedProvenanceVerdictView {
                                purpose,
                                transparency_policy,
                                authority_posture: purpose.required_authority_posture(),
                                proof_class: ClaimProofClassIdentifier::Provenance,
                                claimant_principal,
                                package_namespace,
                                package_name,
                                claim_set_root,
                                covered_version_count,
                                upstream_attestation_presence:
                                    UpstreamAttestationPresence::SignedSourceStatement,
                                verified_repository_uri,
                                sigstore_bundle_digest,
                                verified_at_unix_seconds,
                                expires_at_unix_seconds,
                            },
                        ),
                    })
                    .expect("generated Provenance verdict satisfies every invariant")
                },
            )
            .boxed(),
        PublisherProofVerdictFormDescriptor::MaintainerOauth {
            purpose,
            principal_form,
        } => (
            arb_principal(principal_form),
            arb_namespace(),
            arb_package_name(),
            arb_ct_root(),
            arb_covered_versions(purpose),
            sample::select(UpstreamAttestationPresence::ALL.to_vec()),
            arb_ct_root(),
            arb_timestamp(),
            arb_validity_span(),
        )
            .prop_map(
                move |(
                    claimant_principal,
                    package_namespace,
                    package_name,
                    claim_set_root,
                    covered_version_count,
                    upstream_attestation_presence,
                    maintainer_verification_digest,
                    verified_at_unix_seconds,
                    validity_span,
                )| {
                    let expires_at_unix_seconds = verified_at_unix_seconds + validity_span;
                    PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
                        form_descriptor: form,
                        view: PublisherProofVerdictView::MaintainerOauth(
                            VerifiedMaintainerOauthVerdictView {
                                purpose,
                                authority_posture: purpose.required_authority_posture(),
                                proof_class: ClaimProofClassIdentifier::MaintainerOauth,
                                claimant_principal,
                                package_namespace,
                                package_name,
                                claim_set_root,
                                covered_version_count,
                                upstream_attestation_presence,
                                maintainer_verification_digest,
                                verified_at_unix_seconds,
                                expires_at_unix_seconds,
                            },
                        ),
                    })
                    .expect("generated MaintainerOauth verdict satisfies every invariant")
                },
            )
            .boxed(),
    }
}

/// Deterministic seeded valid-form `proptest` builder spanning all eight [`ALL_VERDICT_FORM_DESCRIPTORS`] combinations.
pub fn arb_publisher_proof_verdict_product() -> PublisherProofVerdictProductStrategy {
    sample::select(ALL_VERDICT_FORM_DESCRIPTORS.to_vec())
        .prop_flat_map(arb_publisher_proof_verdict_product_for_form)
        .boxed()
}
