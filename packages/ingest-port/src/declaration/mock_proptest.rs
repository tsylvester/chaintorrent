//! Deterministic `proptest` valid-form product strategies for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use package_host_port::declaration::{CanonicalTarballUrl, CanonicalTarballUrlFromAliasParams};
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    AttestationVerificationQueryView, CandidateUpstreamAttestation, EscrowProvenanceFormDescriptor,
    EscrowProvenanceInputView, EscrowProvenanceProduct, EscrowProvenanceProductConstructorParams,
    EscrowProvenanceRecordView, EscrowProvenanceView, ReleaseAttestationFormDescriptor,
    ReleaseAttestationProduct, ReleaseAttestationProductConstructorParams, ReleaseAttestationView,
    TarballFetchRequestView, UpstreamTarballFormDescriptor, UpstreamTarballProduct,
    UpstreamTarballProductConstructorParams, UpstreamTarballView, VerifiedUpstreamTarballView,
};
use super::mock_proptest_primitives::{
    arb_alias_key, arb_canonical_host, arb_ct_root, arb_deployment_id, arb_ecdsa_signed_statement,
    arb_integrity_digest, arb_parameter_set_digest, arb_published_source_key,
    arb_scheme_for_policy, arb_validated_attestation_view, arb_webpki_tls_profile,
};

/// Returns a deterministic `proptest` strategy generating valid [`UpstreamTarballProduct`] instances for `form_descriptor`.
pub fn arb_upstream_tarball_product(
    form_descriptor: UpstreamTarballFormDescriptor,
) -> BoxedStrategy<UpstreamTarballProduct> {
    let namespace = form_descriptor.namespace();
    match form_descriptor {
        UpstreamTarballFormDescriptor::FetchRequest { .. } => (
            arb_alias_key(namespace),
            arb_canonical_host(),
            proptest::option::of(arb_integrity_digest()),
            arb_webpki_tls_profile(),
        )
            .prop_map(
                move |(alias_key, host, expected_lockfile_integrity, tls_profile)| {
                    let canonical_tarball_url = CanonicalTarballUrl::from_host_and_alias(
                        CanonicalTarballUrlFromAliasParams {
                            canonical_host: &host,
                            alias_key: &alias_key,
                        },
                    );
                    UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
                        form_descriptor,
                        view: UpstreamTarballView::FetchRequest(TarballFetchRequestView {
                            alias_key,
                            canonical_tarball_url,
                            expected_lockfile_integrity,
                            tls_profile,
                        }),
                    })
                    .expect("generated FetchRequest satisfies UpstreamTarballProduct invariants")
                },
            )
            .boxed(),
        UpstreamTarballFormDescriptor::VerifiedTarball {
            tarball_ceiling, ..
        } => {
            let max_sample_len = usize::try_from(tarball_ceiling.max_bytes())
                .unwrap_or(1_024)
                .min(256);
            (
                arb_alias_key(namespace),
                arb_canonical_host(),
                arb_ct_root(),
                arb_integrity_digest(),
                proptest::collection::vec(any::<u8>(), 1..=max_sample_len),
            )
                .prop_map(
                    move |(alias_key, host, asset_root, integrity, tarball_bytes)| {
                        let canonical_tarball_url = CanonicalTarballUrl::from_host_and_alias(
                            CanonicalTarballUrlFromAliasParams {
                                canonical_host: &host,
                                alias_key: &alias_key,
                            },
                        );
                        UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
                            form_descriptor,
                            view: UpstreamTarballView::VerifiedTarball(
                                VerifiedUpstreamTarballView {
                                    alias_key,
                                    canonical_tarball_url,
                                    asset_root,
                                    integrity,
                                    tarball_bytes,
                                },
                            ),
                        })
                        .expect(
                            "generated VerifiedTarball satisfies UpstreamTarballProduct invariants",
                        )
                    },
                )
                .boxed()
        }
    }
}

/// Returns a deterministic `proptest` strategy generating valid [`ReleaseAttestationProduct`] instances for `form_descriptor`.
pub fn arb_release_attestation_product(
    form_descriptor: ReleaseAttestationFormDescriptor,
) -> BoxedStrategy<ReleaseAttestationProduct> {
    match form_descriptor {
        ReleaseAttestationFormDescriptor::VerificationQuery {
            source_id,
            namespace,
            scheme_policy,
            ..
        } => (
            arb_alias_key(namespace),
            arb_ct_root(),
            arb_integrity_digest(),
            1_000_u64..=1_750_000_000_000_u64,
            proptest::collection::vec(arb_published_source_key(source_id, scheme_policy), 0..=3),
            any::<bool>(),
            any::<bool>(),
        )
            .prop_flat_map(
                move |(
                    alias_key,
                    asset_root,
                    tarball_integrity,
                    observed_at_unix_millis,
                    keys,
                    is_signed,
                    verified_flag,
                )| {
                    let mut published_source_keys = BTreeMap::new();
                    for key in keys {
                        published_source_keys.insert(*key.key_id(), key);
                    }
                    if !is_signed {
                        let product = ReleaseAttestationProduct::try_new(
                            ReleaseAttestationProductConstructorParams {
                                form_descriptor,
                                view: ReleaseAttestationView::VerificationQuery(
                                    AttestationVerificationQueryView {
                                        alias_key,
                                        asset_root,
                                        tarball_integrity,
                                        observed_at_unix_millis,
                                        published_source_keys,
                                        candidate_attestation: CandidateUpstreamAttestation::Absent,
                                    },
                                ),
                            },
                        )
                        .expect("generated Absent VerificationQuery satisfies invariants");
                        return Just(product).boxed();
                    }
                    let key_id_choice = published_source_keys
                        .keys()
                        .next()
                        .copied()
                        .unwrap_or([0x55_u8; BYTES64_IDENTIFIER_BYTES]);
                    arb_scheme_for_policy(scheme_policy)
                        .prop_flat_map(move |scheme_id| {
                            let alias = alias_key.clone();
                            let map = published_source_keys.clone();
                            arb_ecdsa_signed_statement(
                                alias.clone(),
                                tarball_integrity,
                                key_id_choice,
                            )
                            .prop_map(move |signed_statement| {
                                ReleaseAttestationProduct::try_new(
                                    ReleaseAttestationProductConstructorParams {
                                        form_descriptor,
                                        view: ReleaseAttestationView::VerificationQuery(
                                            AttestationVerificationQueryView {
                                                alias_key: alias.clone(),
                                                asset_root,
                                                tarball_integrity,
                                                observed_at_unix_millis,
                                                published_source_keys: map.clone(),
                                                candidate_attestation:
                                                    CandidateUpstreamAttestation::Signed {
                                                        scheme_id,
                                                        signed_statement,
                                                        signature_verified_by_cryptography:
                                                            verified_flag,
                                                    },
                                            },
                                        ),
                                    },
                                )
                                .expect("generated Signed VerificationQuery satisfies invariants")
                            })
                        })
                        .boxed()
                },
            )
            .boxed(),
        ReleaseAttestationFormDescriptor::ValidatedAttestation {
            namespace,
            scheme_policy,
            ..
        } => arb_validated_attestation_view(namespace, scheme_policy)
            .prop_map(move |view| {
                ReleaseAttestationProduct::try_new(ReleaseAttestationProductConstructorParams {
                    form_descriptor,
                    view: ReleaseAttestationView::ValidatedAttestation(view),
                })
                .expect("generated ValidatedAttestation satisfies invariants")
            })
            .boxed(),
    }
}

/// Returns a deterministic `proptest` strategy generating valid [`EscrowProvenanceProduct`] instances for `form_descriptor`.
pub fn arb_escrow_provenance_product(
    form_descriptor: EscrowProvenanceFormDescriptor,
) -> BoxedStrategy<EscrowProvenanceProduct> {
    match form_descriptor {
        EscrowProvenanceFormDescriptor::BindingInput {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
            ..
        } => (
            arb_deployment_id(),
            arb_parameter_set_digest(),
            arb_canonical_host(),
            arb_validated_attestation_view(namespace, scheme_policy),
            proptest::collection::btree_set(arb_ct_root(), 0..=3),
        )
            .prop_map(
                move |(
                    deployment_id,
                    escrow_parameter_set,
                    host,
                    validated_view,
                    mut superseded_dead_roots,
                )| {
                    superseded_dead_roots.remove(&validated_view.asset_root);
                    let canonical_tarball_url = CanonicalTarballUrl::from_host_and_alias(
                        CanonicalTarballUrlFromAliasParams {
                            canonical_host: &host,
                            alias_key: &validated_view.alias_key,
                        },
                    );
                    let validated_attestation = ReleaseAttestationProduct::try_new(
                        ReleaseAttestationProductConstructorParams {
                            form_descriptor:
                                ReleaseAttestationFormDescriptor::ValidatedAttestation {
                                    source_id,
                                    namespace,
                                    scheme_policy,
                                    commitment_scheme,
                                },
                            view: ReleaseAttestationView::ValidatedAttestation(validated_view),
                        },
                    )
                    .expect("nested ValidatedAttestation satisfies invariants");
                    EscrowProvenanceProduct::try_new(EscrowProvenanceProductConstructorParams {
                        form_descriptor,
                        view: EscrowProvenanceView::BindingInput(EscrowProvenanceInputView {
                            deployment_id,
                            escrow_parameter_set,
                            canonical_tarball_url,
                            validated_attestation,
                            superseded_dead_roots,
                        }),
                    })
                    .expect("generated BindingInput satisfies EscrowProvenanceProduct invariants")
                },
            )
            .boxed(),
        EscrowProvenanceFormDescriptor::EscrowRecord {
            namespace,
            scheme_policy,
            ..
        } => (
            arb_deployment_id(),
            arb_parameter_set_digest(),
            arb_canonical_host(),
            arb_validated_attestation_view(namespace, scheme_policy),
            proptest::collection::btree_set(arb_ct_root(), 0..=3),
        )
            .prop_map(
                move |(
                    deployment_id,
                    escrow_parameter_set,
                    host,
                    validated_view,
                    mut superseded_dead_roots,
                )| {
                    superseded_dead_roots.remove(&validated_view.asset_root);
                    let canonical_tarball_url = CanonicalTarballUrl::from_host_and_alias(
                        CanonicalTarballUrlFromAliasParams {
                            canonical_host: &host,
                            alias_key: &validated_view.alias_key,
                        },
                    );
                    EscrowProvenanceProduct::try_new(EscrowProvenanceProductConstructorParams {
                        form_descriptor,
                        view: EscrowProvenanceView::EscrowRecord(EscrowProvenanceRecordView {
                            deployment_id,
                            asset_root: validated_view.asset_root,
                            alias_key: validated_view.alias_key,
                            canonical_tarball_url,
                            tarball_integrity: validated_view.tarball_integrity,
                            attestation: validated_view.attestation,
                            escrow_parameter_set,
                            superseded_dead_roots,
                        }),
                    })
                    .expect("generated EscrowRecord satisfies EscrowProvenanceProduct invariants")
                },
            )
            .boxed(),
    }
}
