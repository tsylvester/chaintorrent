//! Shared deterministic `proptest` primitive strategies backing [`super::mock_proptest`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use package_host_port::declaration::{
    CanonicalRegistryHost, CanonicalRegistryHostConstructorParams, IntegrityAlgorithmIdentifier,
    PackageAliasKey, PackageIntegrityDigest, PackageIntegrityDigestConstructorParams, PackageName,
    PackageNameConstructorParams, PackageNamespaceIdentifier, PackageVersion,
    PackageVersionConstructorParams, SignedAliasStatement, SignedAliasStatementConstructorParams,
    ValidatedPackageAliasKeyParams,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, any, prop_oneof};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdFormDescriptor, DeploymentIdViewOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestFormDescriptor,
    ParameterSetDigestViewOverrides, build_deployment_id, build_deployment_id_view,
    build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::key_commitment::{
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, SignatureSchemeId, TlsKeyExchangeGroupIdentifier,
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView, WebPkiTlsProfileViewOverrides,
    build_handshake_key_commitment, build_handshake_key_commitment_view,
    build_tls_profile_descriptor, build_webpki_tls_profile_view,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use super::interface::{
    AttestationStatementFromPartsParams, AttestationStatementPreimage,
    IngestAttestationSchemePolicy, IngestIdentifier, MAX_INGEST_ATTESTATION_SIGNATURE_BYTES,
    MIN_ECDSA_SIGNATURE_BYTES, PublishedSourceKey, PublishedSourceKeyConstructorParams,
    UpstreamReleaseAttestation, ValidatedReleaseAttestationView,
};

pub(super) fn arb_non_zero_bytes64() -> BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]> {
    (1_u8..=u8::MAX, any::<u8>())
        .prop_map(|(lead, fill)| {
            let mut out = [fill; BYTES64_IDENTIFIER_BYTES];
            out[0] = lead;
            out
        })
        .boxed()
}

pub(super) fn arb_ct_root() -> BoxedStrategy<CtMerkle512Root> {
    arb_non_zero_bytes64()
        .prop_map(|bytes| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some(bytes),
            })
        })
        .boxed()
}

pub(super) fn arb_deployment_id() -> BoxedStrategy<DeploymentId> {
    arb_non_zero_bytes64()
        .prop_map(|bytes| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides {
                form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some(bytes),
                })),
            })
        })
        .boxed()
}

pub(super) fn arb_parameter_set_digest() -> BoxedStrategy<ParameterSetDigest> {
    arb_non_zero_bytes64()
        .prop_map(|bytes| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
                view: Some(build_parameter_set_digest_view(
                    ParameterSetDigestViewOverrides { bytes: Some(bytes) },
                )),
            })
        })
        .boxed()
}

pub(super) fn arb_integrity_digest() -> BoxedStrategy<PackageIntegrityDigest> {
    arb_non_zero_bytes64()
        .prop_map(|digest_bytes| {
            PackageIntegrityDigest::try_new(PackageIntegrityDigestConstructorParams {
                algorithm: IntegrityAlgorithmIdentifier::Sha512,
                digest_bytes,
            })
            .expect("non-zero 64-byte digest satisfies PackageIntegrityDigest invariants")
        })
        .boxed()
}

fn arb_package_name() -> BoxedStrategy<PackageName> {
    prop_oneof![
        proptest::sample::select(vec![
            "a".to_owned(),
            "lodash".to_owned(),
            "left-pad.js".to_owned(),
            "@chaintorrent/ingest-pkg".to_owned(),
            "@scope-1/sub.pkg_2".to_owned(),
        ]),
        (0_u8..=20_u8, 0_u8..=20_u8).prop_map(|(a, b)| format!("@scope{a}/pkg-{b}")),
    ]
    .prop_map(|name| {
        PackageName::try_new(PackageNameConstructorParams { name })
            .expect("generated npm package name satisfies PackageName invariants")
    })
    .boxed()
}

fn arb_package_version() -> BoxedStrategy<PackageVersion> {
    prop_oneof![
        proptest::sample::select(vec![
            "0.0.0".to_owned(),
            "1.0.0".to_owned(),
            "1.2.3-0".to_owned(),
            "1.2.3-alpha.1".to_owned(),
            "2.4.8-rc.2+build.42".to_owned(),
        ]),
        (0_u64..=50_u64, 0_u64..=50_u64, 0_u64..=50_u64, 0_u8..=2_u8).prop_map(
            |(maj, min, pat, suffix)| match suffix {
                0 => format!("{maj}.{min}.{pat}"),
                1 => format!("{maj}.{min}.{pat}-beta.{pat}"),
                _ => format!("{maj}.{min}.{pat}+sha.{maj}{min}"),
            },
        ),
    ]
    .prop_map(|version| {
        PackageVersion::try_new(PackageVersionConstructorParams { version })
            .expect("generated SemVer 2.0.0 string satisfies PackageVersion invariants")
    })
    .boxed()
}

pub(super) fn arb_alias_key(
    namespace: PackageNamespaceIdentifier,
) -> BoxedStrategy<PackageAliasKey> {
    (arb_package_name(), arb_package_version())
        .prop_map(move |(package_name, version)| {
            PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
                namespace,
                package_name,
                version,
            })
        })
        .boxed()
}

pub(super) fn arb_canonical_host() -> BoxedStrategy<CanonicalRegistryHost> {
    proptest::sample::select(vec![
        "https://registry.npmjs.org".to_owned(),
        "https://npm.pkg.github.com".to_owned(),
        "https://a.b".to_owned(),
    ])
    .prop_map(|origin| {
        CanonicalRegistryHost::try_new(CanonicalRegistryHostConstructorParams { origin })
            .expect("generated canonical host satisfies CanonicalRegistryHost invariants")
    })
    .boxed()
}

pub(super) fn arb_webpki_tls_profile() -> BoxedStrategy<TlsProfileDescriptor> {
    proptest::sample::select(vec![
        TlsKeyExchangeGroupIdentifier::X25519MlKem768,
        TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
    ])
    .prop_map(|fallback_floor_group| {
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            view: Some(TlsProfileDescriptorView::WebPkiBrowserEndpoint(
                build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides {
                    fallback_floor_group: Some(fallback_floor_group),
                    ..WebPkiTlsProfileViewOverrides::default()
                }),
            )),
        })
    })
    .boxed()
}

pub(super) fn arb_scheme_for_policy(
    policy: IngestAttestationSchemePolicy,
) -> BoxedStrategy<SignatureSchemeId> {
    match policy {
        IngestAttestationSchemePolicy::EcdsaP256Only => Just(SignatureSchemeId::EcdsaP256).boxed(),
        IngestAttestationSchemePolicy::EcdsaP256OrP384 => prop_oneof![
            Just(SignatureSchemeId::EcdsaP256),
            Just(SignatureSchemeId::EcdsaP384),
        ]
        .boxed(),
    }
}

fn arb_sec1_public_key(scheme_id: SignatureSchemeId) -> BoxedStrategy<Vec<u8>> {
    (any::<bool>(), 1_u8..=u8::MAX)
        .prop_map(move |(compressed, fill)| {
            let (prefix, len) = match (scheme_id, compressed) {
                (SignatureSchemeId::EcdsaP384, true) => {
                    (0x02_u8, ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES)
                }
                (SignatureSchemeId::EcdsaP384, false) => {
                    (0x04_u8, ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES)
                }
                (
                    SignatureSchemeId::EcdsaP256
                    | SignatureSchemeId::MlDsa87
                    | SignatureSchemeId::MlDsa65
                    | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                    | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                    | SignatureSchemeId::Ed25519
                    | SignatureSchemeId::Secp256k1,
                    true,
                ) => (0x02_u8, ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES),
                (
                    SignatureSchemeId::EcdsaP256
                    | SignatureSchemeId::MlDsa87
                    | SignatureSchemeId::MlDsa65
                    | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
                    | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
                    | SignatureSchemeId::Ed25519
                    | SignatureSchemeId::Secp256k1,
                    false,
                ) => (0x04_u8, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES),
            };
            let mut bytes = vec![fill; len];
            bytes[0] = prefix;
            bytes
        })
        .boxed()
}

pub(super) fn arb_published_source_key(
    source_id: IngestIdentifier,
    scheme_policy: IngestAttestationSchemePolicy,
) -> BoxedStrategy<PublishedSourceKey> {
    arb_scheme_for_policy(scheme_policy)
        .prop_flat_map(move |scheme_id| {
            (
                arb_non_zero_bytes64(),
                arb_sec1_public_key(scheme_id),
                1_000_u64..=1_700_000_000_000_u64,
                proptest::option::of(0_u64..=500_000_u64),
            )
                .prop_map(move |(key_id, public_key_bytes, active_from, delta)| {
                    let revoked_at_unix_millis = delta.map(|d| active_from.saturating_add(d));
                    PublishedSourceKey::try_new(PublishedSourceKeyConstructorParams {
                        source_id,
                        scheme_id,
                        key_id,
                        public_key_bytes,
                        active_from_unix_millis: active_from,
                        revoked_at_unix_millis,
                    })
                    .expect("generated PublishedSourceKey satisfies invariants")
                })
        })
        .boxed()
}

pub(super) fn arb_ecdsa_signed_statement(
    alias_key: PackageAliasKey,
    covered_integrity: PackageIntegrityDigest,
    source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
) -> BoxedStrategy<SignedAliasStatement> {
    (
        MIN_ECDSA_SIGNATURE_BYTES..=MAX_INGEST_ATTESTATION_SIGNATURE_BYTES,
        1_u8..=u8::MAX,
    )
        .prop_map(move |(sig_len, fill)| {
            SignedAliasStatement::try_new(SignedAliasStatementConstructorParams {
                source_key_id,
                covered_alias: alias_key.clone(),
                covered_integrity,
                signature_bytes: vec![fill; sig_len],
            })
            .expect("generated ECDSA SignedAliasStatement satisfies invariants")
        })
        .boxed()
}

pub(super) fn arb_validated_attestation_view(
    namespace: PackageNamespaceIdentifier,
    scheme_policy: IngestAttestationSchemePolicy,
) -> BoxedStrategy<ValidatedReleaseAttestationView> {
    (
        arb_alias_key(namespace),
        arb_ct_root(),
        arb_integrity_digest(),
        any::<bool>(),
    )
        .prop_flat_map(
            move |(alias_key, asset_root, tarball_integrity, is_signed)| {
                let statement_preimage = AttestationStatementPreimage::from_alias_and_integrity(
                    AttestationStatementFromPartsParams {
                        alias_key: alias_key.clone(),
                        covered_integrity: tarball_integrity,
                    },
                );
                if !is_signed {
                    return Just(ValidatedReleaseAttestationView {
                        alias_key,
                        asset_root,
                        tarball_integrity,
                        statement_preimage,
                        attestation: UpstreamReleaseAttestation::RecordedAbsence,
                        verifying_key_commitment: None,
                    })
                    .boxed();
                }
                (arb_scheme_for_policy(scheme_policy), arb_non_zero_bytes64())
                    .prop_flat_map(move |(scheme_id, source_key_id)| {
                        let alias = alias_key.clone();
                        let preimage = statement_preimage.clone();
                        arb_ecdsa_signed_statement(alias.clone(), tarball_integrity, source_key_id)
                            .prop_map(move |signed_statement| {
                                let commitment = build_handshake_key_commitment(
                                    HandshakeKeyCommitmentConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                                        ),
                                        view: Some(build_handshake_key_commitment_view(
                                            HandshakeKeyCommitmentViewOverrides {
                                                scheme_id: Some(scheme_id),
                                                commitment: Some(source_key_id),
                                            },
                                        )),
                                    },
                                );
                                ValidatedReleaseAttestationView {
                                    alias_key: alias.clone(),
                                    asset_root,
                                    tarball_integrity,
                                    statement_preimage: preimage.clone(),
                                    attestation: UpstreamReleaseAttestation::VerifiedSignature {
                                        scheme_id,
                                        signed_statement,
                                    },
                                    verifying_key_commitment: Some(commitment),
                                }
                            })
                    })
                    .boxed()
            },
        )
        .boxed()
}
