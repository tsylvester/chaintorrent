//! Private `#[cfg(test)]` fault-output builders used by [`super::test_harness::TestIngestPort`].

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdView, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    AttestationStatementConstructorParams, AttestationStatementPreimage,
    EscrowProvenanceProductConstructorParamsOverrides, EscrowProvenanceRecordViewOverrides,
    EscrowProvenanceView, IngestAttestationSchemePolicy, IngestIdentifier,
    ReleaseAttestationFormDescriptor, ReleaseAttestationProductConstructorParamsOverrides,
    ReleaseAttestationView, TarballMutabilityPosture, UpstreamTarballFormDescriptor,
    UpstreamTarballProductConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, UpstreamTarballView,
    ValidatedReleaseAttestationViewOverrides, VerifiedUpstreamTarballViewOverrides,
    arb_malformed_escrow_provenance_product, arb_malformed_release_attestation_product,
    arb_malformed_upstream_tarball_product, build_escrow_provenance_product,
    build_escrow_provenance_record_view, build_release_attestation_product,
    build_upstream_tarball_product, build_upstream_tarball_size_ceiling,
    build_validated_release_attestation_view, build_verified_upstream_tarball_view,
};
use crate::port::{IngestOutput, IngestOutputFormDescriptor, IngestPortParams};

const TEST_CORRUPT_SEED: [u8; 32] = [0x3C_u8; 32];

pub(super) fn build_aligned_placeholder_output(params: IngestPortParams) -> IngestOutput {
    match params.expected_output_form() {
        IngestOutputFormDescriptor::VerifiedTarball(form) => IngestOutput::VerifiedUpstreamTarball(
            build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            }),
        ),
        IngestOutputFormDescriptor::ValidatedAttestation(form) => {
            IngestOutput::ValidatedReleaseAttestation(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            ))
        }
        IngestOutputFormDescriptor::EscrowRecord(form) => IngestOutput::EscrowProvenanceRecord(
            build_escrow_provenance_product(EscrowProvenanceProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            }),
        ),
    }
}

pub(super) fn build_corrupt_output(params: IngestPortParams) -> IngestOutput {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &TEST_CORRUPT_SEED);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    match params.expected_output_form() {
        IngestOutputFormDescriptor::VerifiedTarball(form) => {
            let strat = arb_malformed_upstream_tarball_product(form);
            let product = match strat.new_tree(&mut runner) {
                Ok(tree) => tree.current(),
                Err(_) => build_upstream_tarball_product(
                    UpstreamTarballProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            };
            IngestOutput::VerifiedUpstreamTarball(product)
        }
        IngestOutputFormDescriptor::ValidatedAttestation(form) => {
            let strat = arb_malformed_release_attestation_product(form);
            let product = match strat.new_tree(&mut runner) {
                Ok(tree) => tree.current(),
                Err(_) => build_release_attestation_product(
                    ReleaseAttestationProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            };
            IngestOutput::ValidatedReleaseAttestation(product)
        }
        IngestOutputFormDescriptor::EscrowRecord(form) => {
            let strat = arb_malformed_escrow_provenance_product(form);
            let product = match strat.new_tree(&mut runner) {
                Ok(tree) => tree.current(),
                Err(_) => build_escrow_provenance_product(
                    EscrowProvenanceProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            };
            IngestOutput::EscrowProvenanceRecord(product)
        }
    }
}

pub(super) fn build_wrong_form_output(params: IngestPortParams) -> IngestOutput {
    match params.expected_output_form() {
        IngestOutputFormDescriptor::VerifiedTarball(_) => {
            IngestOutput::ValidatedReleaseAttestation(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(ReleaseAttestationFormDescriptor::ValidatedAttestation {
                        source_id: IngestIdentifier::Npm,
                        namespace: IngestIdentifier::Npm.namespace(),
                        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    }),
                    view: None,
                },
            ))
        }
        IngestOutputFormDescriptor::ValidatedAttestation(_)
        | IngestOutputFormDescriptor::EscrowRecord(_) => IngestOutput::VerifiedUpstreamTarball(
            build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(UpstreamTarballFormDescriptor::VerifiedTarball {
                    source_id: IngestIdentifier::Npm,
                    namespace: IngestIdentifier::Npm.namespace(),
                    tarball_ceiling: build_upstream_tarball_size_ceiling(
                        UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
                    ),
                    mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                }),
                view: None,
            }),
        ),
    }
}

pub(super) fn build_provenance_mismatch_output(params: IngestPortParams) -> IngestOutput {
    let mismatched_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xEE_u8; 64]),
    });
    let mismatched_deployment = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(DeploymentIdView {
            bytes: [0xEE_u8; 64],
        }),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    match params.expected_output_form() {
        IngestOutputFormDescriptor::VerifiedTarball(form) => {
            let mut b64 = String::with_capacity(88);
            for _ in 0..21 {
                b64.push_str("QUFB");
            }
            b64.push_str("QQ==");
            let alt_integrity =
                AttestationStatementPreimage::try_new(AttestationStatementConstructorParams {
                    statement: format!("lodash@1.0.0:sha512-{b64}"),
                })
                .map(|preimage| preimage.covered_integrity())
                .ok();
            let view = build_verified_upstream_tarball_view(VerifiedUpstreamTarballViewOverrides {
                integrity: alt_integrity,
                ..VerifiedUpstreamTarballViewOverrides::default()
            });
            IngestOutput::VerifiedUpstreamTarball(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(UpstreamTarballView::VerifiedTarball(view)),
                },
            ))
        }
        IngestOutputFormDescriptor::ValidatedAttestation(form) => {
            let view = build_validated_release_attestation_view(
                ValidatedReleaseAttestationViewOverrides {
                    asset_root: Some(mismatched_root),
                    ..ValidatedReleaseAttestationViewOverrides::default()
                },
            );
            IngestOutput::ValidatedReleaseAttestation(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(ReleaseAttestationView::ValidatedAttestation(view)),
                },
            ))
        }
        IngestOutputFormDescriptor::EscrowRecord(form) => {
            let view = build_escrow_provenance_record_view(EscrowProvenanceRecordViewOverrides {
                deployment_id: Some(mismatched_deployment),
                ..Default::default()
            });
            IngestOutput::EscrowProvenanceRecord(build_escrow_provenance_product(
                EscrowProvenanceProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(EscrowProvenanceView::EscrowRecord(view)),
                },
            ))
        }
    }
}
