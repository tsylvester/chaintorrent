//! Deterministic `proptest` valid-form product strategies for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::{BoxedStrategy, Strategy, any, prop_oneof};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdFormDescriptor, DeploymentIdViewOverrides, build_deployment_id,
    build_deployment_id_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    build_ct_merkle_512_root,
};

use super::interface::{
    AliasEvidenceKind, AliasLookupQueryView, AliasResolutionRecordView, AliasStatementRecord,
    AssembledPackumentView, CanonicalRegistryHost, CanonicalRegistryHostConstructorParams,
    CanonicalTarballUrl, CanonicalTarballUrlFromAliasParams, ClientEvidenceAliasFormDescriptor,
    ClientEvidenceAliasProduct, ClientEvidenceAliasProductConstructorParams,
    ClientEvidenceAliasView, ClientHeldAliasEvidence, DistTagName, DistTagNameConstructorParams,
    DistTagsTrustClass, IntegrityAlgorithmIdentifier, LedgerAliasCandidate, LoopbackHttpMethod,
    LoopbackInboundRequestView, LoopbackOutboundResponseView, LoopbackRegistryFormDescriptor,
    LoopbackRegistryProduct, LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute,
    LoopbackRegistryView, MetadataStorePolicy, PackageAliasKey, PackageIntegrityDigest,
    PackageIntegrityDigestConstructorParams, PackageName, PackageNameConstructorParams,
    PackageVersion, PackageVersionConstructorParams, PackumentSynthesisInputView,
    PackumentVersionInput, PackumentVersionRecord, PortablePackumentFormDescriptor,
    PortablePackumentProduct, PortablePackumentProductConstructorParams, PortablePackumentView,
    SignedAliasStatement, SignedAliasStatementConstructorParams, UpstreamRegistryAvailability,
    ValidatedPackageAliasKeyParams,
};

fn arb_non_zero_bytes64() -> BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]> {
    (1_u8..=u8::MAX, any::<u8>())
        .prop_map(|(lead, fill)| {
            let mut out = [fill; BYTES64_IDENTIFIER_BYTES];
            out[0] = lead;
            out
        })
        .boxed()
}

fn arb_ct_root() -> BoxedStrategy<CtMerkle512Root> {
    arb_non_zero_bytes64()
        .prop_map(|bytes| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
                bytes: Some(bytes),
            })
        })
        .boxed()
}

fn arb_deployment_id() -> BoxedStrategy<DeploymentId> {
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

fn arb_integrity_digest() -> BoxedStrategy<PackageIntegrityDigest> {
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
            "@chaintorrent/pkg-core".to_owned(),
            "@scope-1/sub.pkg_2".to_owned(),
        ]),
        (0_u8..=20_u8, 0_u8..=20_u8).prop_map(|(a, b)| { format!("@scope{a}/pkg-{b}") }),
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

fn arb_dist_tag() -> BoxedStrategy<DistTagName> {
    proptest::sample::select(vec![
        "latest".to_owned(),
        "next".to_owned(),
        "canary-1".to_owned(),
        "lts_2026".to_owned(),
    ])
    .prop_map(|tag| {
        DistTagName::try_new(DistTagNameConstructorParams { tag })
            .expect("generated dist-tag satisfies DistTagName invariants")
    })
    .boxed()
}

fn arb_canonical_host() -> BoxedStrategy<CanonicalRegistryHost> {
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

fn arb_statement_record(
    alias_key: PackageAliasKey,
    integrity: PackageIntegrityDigest,
) -> BoxedStrategy<AliasStatementRecord> {
    prop_oneof![
        proptest::strategy::Just(AliasStatementRecord::RecordedAbsence),
        (arb_non_zero_bytes64(), 1_usize..=32_usize, 1_u8..=u8::MAX).prop_map(
            move |(source_key_id, sig_len, sig_byte)| {
                AliasStatementRecord::SignedStatement(
                    SignedAliasStatement::try_new(SignedAliasStatementConstructorParams {
                        source_key_id,
                        covered_alias: alias_key.clone(),
                        covered_integrity: integrity,
                        signature_bytes: vec![sig_byte; sig_len],
                    })
                    .expect("generated signed alias statement satisfies invariants"),
                )
            },
        ),
    ]
    .boxed()
}

/// Returns a `proptest` strategy emitting valid `V1`-encoded [`PortablePackumentProduct`] instances for `form_descriptor`.
pub fn arb_portable_packument_product(
    form_descriptor: PortablePackumentFormDescriptor,
) -> BoxedStrategy<PortablePackumentProduct> {
    (
        arb_package_name(),
        arb_canonical_host(),
        arb_package_version(),
        arb_ct_root(),
        arb_deployment_id(),
        arb_integrity_digest(),
        arb_dist_tag(),
        any::<bool>(),
    )
        .prop_flat_map(
            move |(pkg, host, ver, root, dep_id, integrity, tag, include_tag)| {
                let alias_key = PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
                    namespace: pkg.namespace(),
                    package_name: pkg.clone(),
                    version: ver.clone(),
                });
                arb_statement_record(alias_key.clone(), integrity).prop_map(move |statement| {
                    let pkg_json = format!(
                        r#"{{"name":"{}","version":"{}"}}"#,
                        pkg.as_str(),
                        ver.as_str()
                    )
                    .into_bytes();
                    let mut tags = BTreeMap::new();
                    if include_tag {
                        tags.insert(tag.clone(), ver.clone());
                    }
                    let view = match form_descriptor {
                        PortablePackumentFormDescriptor::SynthesisInput { .. } => {
                            let mut versions = BTreeMap::new();
                            versions.insert(
                                ver.clone(),
                                PackumentVersionInput {
                                    asset_root: root,
                                    deployment_id: dep_id.clone(),
                                    integrity,
                                    package_json_bytes: pkg_json,
                                    statement,
                                },
                            );
                            PortablePackumentView::SynthesisInput(PackumentSynthesisInputView {
                                package_name: pkg.clone(),
                                canonical_registry_host: host.clone(),
                                decryptable_versions: versions,
                                source_dist_tags: tags,
                            })
                        }
                        PortablePackumentFormDescriptor::AssembledPackument { .. } => {
                            let canonical_tarball_url = CanonicalTarballUrl::from_host_and_alias(
                                CanonicalTarballUrlFromAliasParams {
                                    canonical_host: &host,
                                    alias_key: &alias_key,
                                },
                            );
                            let mut versions = BTreeMap::new();
                            versions.insert(
                                ver.clone(),
                                PackumentVersionRecord {
                                    asset_root: root,
                                    deployment_id: dep_id.clone(),
                                    integrity,
                                    canonical_tarball_url,
                                    package_json_bytes: pkg_json,
                                    statement,
                                },
                            );
                            PortablePackumentView::AssembledPackument(AssembledPackumentView {
                                package_name: pkg.clone(),
                                canonical_registry_host: host.clone(),
                                versions,
                                dist_tags: tags,
                            })
                        }
                    };
                    PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
                        form_descriptor,
                        view,
                    })
                    .expect("generated PortablePackumentProduct satisfies form invariants")
                })
            },
        )
        .boxed()
}

/// Returns a `proptest` strategy emitting valid `V1`-encoded [`LoopbackRegistryProduct`] instances for `form_descriptor`.
pub fn arb_loopback_registry_product(
    form_descriptor: LoopbackRegistryFormDescriptor,
) -> BoxedStrategy<LoopbackRegistryProduct> {
    match form_descriptor {
        LoopbackRegistryFormDescriptor::InboundRequest {
            pre_parse_ceiling, ..
        } => {
            let max_len = pre_parse_ceiling.max_bytes();
            let route_strategy = prop_oneof![
                proptest::strategy::Just(LoopbackRegistryRoute::ReadinessPing),
                arb_package_name()
                    .prop_map(|package_name| LoopbackRegistryRoute::Packument { package_name }),
                (arb_package_name(), arb_package_version()).prop_map(|(package_name, version)| {
                    LoopbackRegistryRoute::Tarball {
                        alias_key: PackageAliasKey::from_validated(
                            ValidatedPackageAliasKeyParams {
                                namespace: package_name.namespace(),
                                package_name,
                                version,
                            },
                        ),
                    }
                }),
            ];
            (
                proptest::sample::select(LoopbackHttpMethod::ALL.to_vec()),
                route_strategy,
                1_u32..=max_len,
            )
                .prop_map(move |(method, route, raw_byte_length)| {
                    LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
                        form_descriptor,
                        view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
                            method,
                            route,
                            raw_byte_length,
                        }),
                    })
                    .expect("generated InboundRequest product satisfies invariants")
                })
                .boxed()
        }
        LoopbackRegistryFormDescriptor::OutboundResponse {
            namespace,
            authority_scope,
        } => {
            let packument_form = PortablePackumentFormDescriptor::AssembledPackument {
                namespace,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: UpstreamRegistryAvailability::Available,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            };
            prop_oneof![
                proptest::strategy::Just(LoopbackOutboundResponseView::ReadinessAck {
                    namespace,
                    authority_scope,
                }),
                arb_portable_packument_product(packument_form).prop_map(move |packument| {
                    let decoded = packument
                        .decode_receipt(super::interface::DecodePortablePackumentParams {
                            accepted_form: packument_form,
                        })
                        .expect("valid generated packument decodes");
                    let package_name = match decoded {
                        PortablePackumentView::AssembledPackument(view) => view.package_name,
                        PortablePackumentView::SynthesisInput(view) => view.package_name,
                    };
                    LoopbackOutboundResponseView::PackumentServed {
                        package_name,
                        packument,
                    }
                }),
                (
                    arb_package_name(),
                    arb_package_version(),
                    arb_ct_root(),
                    arb_deployment_id(),
                    arb_integrity_digest(),
                    1_usize..=128_usize,
                    1_u8..=u8::MAX,
                )
                    .prop_map(
                        move |(
                            package_name,
                            version,
                            asset_root,
                            deployment_id,
                            integrity,
                            tb_len,
                            tb_byte,
                        )| {
                            LoopbackOutboundResponseView::TarballServed {
                                alias_key: PackageAliasKey::from_validated(
                                    ValidatedPackageAliasKeyParams {
                                        namespace,
                                        package_name,
                                        version,
                                    },
                                ),
                                asset_root,
                                deployment_id,
                                integrity,
                                tarball_bytes: vec![tb_byte; tb_len],
                            }
                        },
                    ),
            ]
            .prop_map(move |outbound| {
                LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
                    form_descriptor,
                    view: LoopbackRegistryView::OutboundResponse(outbound),
                })
                .expect("generated OutboundResponse product satisfies invariants")
            })
            .boxed()
        }
    }
}

/// Returns a `proptest` strategy emitting valid `V1`-encoded [`ClientEvidenceAliasProduct`] instances for `form_descriptor`.
pub fn arb_client_evidence_alias_product(
    form_descriptor: ClientEvidenceAliasFormDescriptor,
) -> BoxedStrategy<ClientEvidenceAliasProduct> {
    match form_descriptor {
        ClientEvidenceAliasFormDescriptor::LookupQuery { namespace, .. } => (
            arb_package_name(),
            arb_package_version(),
            arb_ct_root(),
            arb_deployment_id(),
            arb_integrity_digest(),
            arb_non_zero_bytes64(),
            any::<bool>(),
        )
            .prop_flat_map(
                move |(pkg, ver, root, dep_id, integrity, source_key, has_candidate)| {
                    let alias_key =
                        PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
                            namespace,
                            package_name: pkg,
                            version: ver,
                        });
                    arb_statement_record(alias_key.clone(), integrity).prop_map(move |statement| {
                        let ledger_candidates = if has_candidate {
                            vec![LedgerAliasCandidate {
                                asset_root: root,
                                deployment_id: dep_id.clone(),
                                statement,
                            }]
                        } else {
                            Vec::new()
                        };
                        let mut verified_source_key_ids = BTreeSet::new();
                        verified_source_key_ids.insert(source_key);
                        let mut decrypted_root_integrities = BTreeMap::new();
                        decrypted_root_integrities.insert(root, integrity);
                        let view = ClientEvidenceAliasView::LookupQuery(AliasLookupQueryView {
                            alias_key: alias_key.clone(),
                            ledger_candidates,
                            client_evidence: ClientHeldAliasEvidence {
                                lockfile_integrity: Some(integrity),
                                verified_source_key_ids,
                                decrypted_root_integrities,
                            },
                        });
                        ClientEvidenceAliasProduct::try_new(
                            ClientEvidenceAliasProductConstructorParams {
                                form_descriptor,
                                view,
                            },
                        )
                        .expect("generated LookupQuery product satisfies invariants")
                    })
                },
            )
            .boxed(),
        ClientEvidenceAliasFormDescriptor::ResolutionRecord {
            namespace,
            evidence_policy,
            ..
        } => {
            let allowed_kinds: Vec<AliasEvidenceKind> = AliasEvidenceKind::ALL
                .into_iter()
                .filter(|kind| kind.satisfies_policy(evidence_policy))
                .collect();
            (
                arb_package_name(),
                arb_package_version(),
                arb_ct_root(),
                arb_deployment_id(),
                proptest::sample::select(allowed_kinds),
                any::<bool>(),
            )
                .prop_map(
                    move |(pkg, ver, asset_root, deployment_id, evidence_kind, selected)| {
                        let alias_key =
                            PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
                                namespace,
                                package_name: pkg,
                                version: ver,
                            });
                        let record = if selected {
                            AliasResolutionRecordView::SelectedByClientEvidence {
                                alias_key,
                                asset_root,
                                deployment_id,
                                evidence_kind,
                            }
                        } else {
                            AliasResolutionRecordView::AbsentFromLedger { alias_key }
                        };
                        ClientEvidenceAliasProduct::try_new(
                            ClientEvidenceAliasProductConstructorParams {
                                form_descriptor,
                                view: ClientEvidenceAliasView::ResolutionRecord(record),
                            },
                        )
                        .expect("generated ResolutionRecord product satisfies invariants")
                    },
                )
                .boxed()
        }
    }
}
