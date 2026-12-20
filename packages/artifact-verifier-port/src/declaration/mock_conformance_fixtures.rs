//! Deterministic boundary and persisted regression fixtures replayed ahead of seeded `proptest` generation in [`super::run_artifact_verifier_declaration_conformance`].

#![allow(clippy::expect_used)]

use super::interface::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetOs, ArtifactVerifierIdentifier,
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES, MAX_VERIFIED_ARTIFACT_BYTES,
    MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES,
    NativeArtifactRole, SignedArtifactBundleFormDescriptor, SigningKeyLifecycleState,
    VerifiedArtifactAttestationFormDescriptor,
};
use super::interface_error::{
    ArtifactVerifierConformanceCheck, ArtifactVerifierDeclarationRegressionCase,
    ArtifactVerifierProductSample,
};
use super::interface_products::{
    ArtifactProvenanceBundle, SignedArtifactBundle, VerifiedArtifactAttestation,
};
use super::mock_products::{
    ArtifactProvenanceBundleConstructorParamsOverrides, ArtifactProvenanceBundleViewOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleViewOverrides,
    VerifiedArtifactAttestationConstructorParamsOverrides,
    VerifiedArtifactAttestationViewOverrides, build_artifact_provenance_bundle,
    build_artifact_provenance_bundle_view, build_signed_artifact_bundle,
    build_signed_artifact_bundle_view, build_verified_artifact_attestation,
    build_verified_artifact_attestation_view,
};

/// Returns deterministic boundary and persisted regression fixtures covering valid extremes and malformed wire encodings across all three products.
#[must_use]
pub(super) fn in_folder_boundary_cases() -> Vec<ArtifactVerifierDeclarationRegressionCase> {
    let mut cases = Vec::new();

    let min_bundle = build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
        form_descriptor: Some(SignedArtifactBundleFormDescriptor::SigstoreCosignBundle),
        view: Some(build_signed_artifact_bundle_view(
            SignedArtifactBundleViewOverrides {
                target_os: Some(ArtifactTargetOs::Linux),
                artifact_byte_length: Some(MIN_VERIFIED_ARTIFACT_BYTES),
                signature_bundle_bytes: Some(vec![0x11_u8; MIN_SIGNATURE_BUNDLE_BYTES]),
                ..SignedArtifactBundleViewOverrides::default()
            },
        )),
    });
    let max_bundle = build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
        form_descriptor: Some(SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary),
        view: Some(build_signed_artifact_bundle_view(
            SignedArtifactBundleViewOverrides {
                target_os: Some(ArtifactTargetOs::Windows),
                artifact_byte_length: Some(MAX_VERIFIED_ARTIFACT_BYTES),
                signature_bundle_bytes: Some(vec![0x22_u8; MAX_SIGNATURE_BUNDLE_BYTES]),
                ..SignedArtifactBundleViewOverrides::default()
            },
        )),
    });
    let apple_bundle =
        build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
            form_descriptor: Some(SignedArtifactBundleFormDescriptor::AppleNotarizedTicket),
            view: None,
        });

    for bundle in [min_bundle.clone(), max_bundle, apple_bundle] {
        cases.push(ArtifactVerifierDeclarationRegressionCase {
            check: ArtifactVerifierConformanceCheck::ValidRoundTrip,
            sample: ArtifactVerifierProductSample::SignedBundle(bundle.clone()),
        });
        cases.push(ArtifactVerifierDeclarationRegressionCase {
            check: ArtifactVerifierConformanceCheck::DeterministicReencode,
            sample: ArtifactVerifierProductSample::SignedBundle(bundle.clone()),
        });
        cases.push(ArtifactVerifierDeclarationRegressionCase {
            check: ArtifactVerifierConformanceCheck::DomainSeparatedKeyedDigest,
            sample: ArtifactVerifierProductSample::SignedBundle(bundle),
        });
    }

    let min_prov =
        build_artifact_provenance_bundle(ArtifactProvenanceBundleConstructorParamsOverrides {
            form_descriptor: Some(ArtifactProvenanceFormDescriptor::TransparencyLogAttestation),
            view: Some(build_artifact_provenance_bundle_view(
                ArtifactProvenanceBundleViewOverrides {
                    provenance_payload_bytes: Some(vec![0x33_u8; MIN_PROVENANCE_PAYLOAD_BYTES]),
                    ..ArtifactProvenanceBundleViewOverrides::default()
                },
            )),
        });
    let max_prov =
        build_artifact_provenance_bundle(ArtifactProvenanceBundleConstructorParamsOverrides {
            form_descriptor: Some(ArtifactProvenanceFormDescriptor::TimestampedCounterSignature),
            view: Some(build_artifact_provenance_bundle_view(
                ArtifactProvenanceBundleViewOverrides {
                    provenance_payload_bytes: Some(vec![0x44_u8; MAX_PROVENANCE_PAYLOAD_BYTES]),
                    ..ArtifactProvenanceBundleViewOverrides::default()
                },
            )),
        });
    let apple_prov =
        build_artifact_provenance_bundle(ArtifactProvenanceBundleConstructorParamsOverrides {
            form_descriptor: Some(ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt),
            view: None,
        });

    for prov in [min_prov.clone(), max_prov, apple_prov] {
        cases.push(ArtifactVerifierDeclarationRegressionCase {
            check: ArtifactVerifierConformanceCheck::ValidRoundTrip,
            sample: ArtifactVerifierProductSample::ProvenanceBundle(prov.clone()),
        });
        cases.push(ArtifactVerifierDeclarationRegressionCase {
            check: ArtifactVerifierConformanceCheck::DeterministicReencode,
            sample: ArtifactVerifierProductSample::ProvenanceBundle(prov.clone()),
        });
        cases.push(ArtifactVerifierDeclarationRegressionCase {
            check: ArtifactVerifierConformanceCheck::DomainSeparatedKeyedDigest,
            sample: ArtifactVerifierProductSample::ProvenanceBundle(prov),
        });
    }

    let fresh_attestation = build_verified_artifact_attestation(
        VerifiedArtifactAttestationConstructorParamsOverrides {
            form_descriptor: Some(
                VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
            ),
            view: Some(build_verified_artifact_attestation_view(
                VerifiedArtifactAttestationViewOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    target_os: Some(ArtifactTargetOs::Linux),
                    artifact_role: Some(NativeArtifactRole::StandaloneExecutable),
                    signer_lifecycle_state: Some(SigningKeyLifecycleState::Active),
                    ..VerifiedArtifactAttestationViewOverrides::default()
                },
            )),
        },
    );
    let upgrade_attestation = build_verified_artifact_attestation(
        VerifiedArtifactAttestationConstructorParamsOverrides {
            form_descriptor: Some(VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover),
            view: Some(build_verified_artifact_attestation_view(
                VerifiedArtifactAttestationViewOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                    target_os: Some(ArtifactTargetOs::Macos),
                    artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
                    signer_lifecycle_state: Some(SigningKeyLifecycleState::RetiredHistorical),
                    ..VerifiedArtifactAttestationViewOverrides::default()
                },
            )),
        },
    );

    for attestation in [fresh_attestation.clone(), upgrade_attestation] {
        cases.push(ArtifactVerifierDeclarationRegressionCase {
            check: ArtifactVerifierConformanceCheck::ValidRoundTrip,
            sample: ArtifactVerifierProductSample::VerifiedAttestation(attestation.clone()),
        });
        cases.push(ArtifactVerifierDeclarationRegressionCase {
            check: ArtifactVerifierConformanceCheck::DeterministicReencode,
            sample: ArtifactVerifierProductSample::VerifiedAttestation(attestation.clone()),
        });
        cases.push(ArtifactVerifierDeclarationRegressionCase {
            check: ArtifactVerifierConformanceCheck::DomainSeparatedKeyedDigest,
            sample: ArtifactVerifierProductSample::VerifiedAttestation(attestation),
        });
    }

    // Persisted malformed wire-encoding regression fixtures (empty, version-0, revoked attestation)
    cases.push(ArtifactVerifierDeclarationRegressionCase {
        check: ArtifactVerifierConformanceCheck::MalformedRejected,
        sample: ArtifactVerifierProductSample::SignedBundle(SignedArtifactBundle {
            form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            encoding: Vec::new(),
        }),
    });
    let mut bad_ver_bundle = min_bundle.encoding;
    bad_ver_bundle[0] = 0_u8;
    cases.push(ArtifactVerifierDeclarationRegressionCase {
        check: ArtifactVerifierConformanceCheck::MalformedRejected,
        sample: ArtifactVerifierProductSample::SignedBundle(SignedArtifactBundle {
            form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            encoding: bad_ver_bundle,
        }),
    });
    cases.push(ArtifactVerifierDeclarationRegressionCase {
        check: ArtifactVerifierConformanceCheck::MalformedRejected,
        sample: ArtifactVerifierProductSample::ProvenanceBundle(ArtifactProvenanceBundle {
            form_descriptor: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
            encoding: vec![2_u8; 160],
        }),
    });
    let mut revoked_attestation_bytes = fresh_attestation.encoding;
    revoked_attestation_bytes[164] = SigningKeyLifecycleState::Revoked.wire_code();
    cases.push(ArtifactVerifierDeclarationRegressionCase {
        check: ArtifactVerifierConformanceCheck::MalformedRejected,
        sample: ArtifactVerifierProductSample::VerifiedAttestation(VerifiedArtifactAttestation {
            form_descriptor: VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
            encoding: revoked_attestation_bytes,
        }),
    });

    cases
}
