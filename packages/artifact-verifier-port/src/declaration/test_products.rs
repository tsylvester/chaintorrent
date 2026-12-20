//! Unit tests for `SignedArtifactBundle`, `ArtifactProvenanceBundle`, and `VerifiedArtifactAttestation` form encoders (`try_new`) in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::mock_products::{
    ArtifactProvenanceBundleConstructorParamsOverrides, ArtifactProvenanceBundleViewOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleViewOverrides,
    VerifiedArtifactAttestationConstructorParamsOverrides,
    VerifiedArtifactAttestationViewOverrides, build_artifact_provenance_bundle_constructor_params,
    build_artifact_provenance_bundle_view, build_signed_artifact_bundle_constructor_params,
    build_signed_artifact_bundle_view, build_verified_artifact_attestation_constructor_params,
    build_verified_artifact_attestation_view,
};
use super::{
    ARTIFACT_PROVENANCE_HEADER_BYTES, ArtifactProvenanceBundle, ArtifactProvenanceFormDescriptor,
    ArtifactTargetOs, ArtifactVerifierDeclarationError, ArtifactVerifierIdentifier,
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES, MAX_VERIFIED_ARTIFACT_BYTES,
    MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES,
    NativeArtifactRole, SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES, SignedArtifactBundle,
    SignedArtifactBundleFormDescriptor, SigningKeyLifecycleState,
    VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES, VerifiedArtifactAttestation,
    VerifiedArtifactAttestationFormDescriptor,
};

/// Covers: SI-04, IC-02, S30, BRANCH-BUNDLE-ENCODE-UNSUPPORTED-TARGET-OS, BRANCH-BUNDLE-ENCODE-ARTIFACT-LENGTH-OUT-OF-BOUNDS, BRANCH-BUNDLE-ENCODE-ZERO-DIGEST-OR-SIGNER, BRANCH-BUNDLE-ENCODE-SIGNATURE-PAYLOAD-OUT-OF-BOUNDS, BRANCH-BUNDLE-ENCODE-VALID
/// Contract: SignedArtifactBundle::try_new refuses incompatible OS, out-of-bounds artifact/signature lengths, and zero digests/commitments, and encodes valid views to exact V1 framing.
/// Arrange: invalid views for each refusal branch and a valid Authenticode Windows bundle view.
/// Act: invoke SignedArtifactBundle::try_new on each case.
/// Assert: each invalid view returns its exact typed error; valid view encodes to 167 + payload bytes starting with V1 (1_u8).
#[test]
fn signed_artifact_bundle_try_new_enforces_all_domain_and_size_bounds() {
    // Arrange
    let windows_view = build_signed_artifact_bundle_view(SignedArtifactBundleViewOverrides {
        target_os: Some(ArtifactTargetOs::Windows),
        ..SignedArtifactBundleViewOverrides::default()
    });
    let invalid_cases = [
        (
            build_signed_artifact_bundle_constructor_params(
                SignedArtifactBundleConstructorParamsOverrides {
                    form_descriptor: Some(
                        SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                    ),
                    view: Some(build_signed_artifact_bundle_view(
                        SignedArtifactBundleViewOverrides {
                            target_os: Some(ArtifactTargetOs::Linux),
                            ..SignedArtifactBundleViewOverrides::default()
                        },
                    )),
                },
            ),
            ArtifactVerifierDeclarationError::TargetOsUnsupportedByVerifier {
                verifier: ArtifactVerifierIdentifier::Authenticode,
                target_os: ArtifactTargetOs::Linux,
            },
        ),
        (
            build_signed_artifact_bundle_constructor_params(
                SignedArtifactBundleConstructorParamsOverrides {
                    view: Some(build_signed_artifact_bundle_view(
                        SignedArtifactBundleViewOverrides {
                            artifact_byte_length: Some(0),
                            ..SignedArtifactBundleViewOverrides::default()
                        },
                    )),
                    ..SignedArtifactBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ArtifactByteLengthOutOfBounds {
                min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
                max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            build_signed_artifact_bundle_constructor_params(
                SignedArtifactBundleConstructorParamsOverrides {
                    view: Some(build_signed_artifact_bundle_view(
                        SignedArtifactBundleViewOverrides {
                            artifact_byte_length: Some(MAX_VERIFIED_ARTIFACT_BYTES + 1),
                            ..SignedArtifactBundleViewOverrides::default()
                        },
                    )),
                    ..SignedArtifactBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ArtifactByteLengthOutOfBounds {
                min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
                max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
                actual_bytes: MAX_VERIFIED_ARTIFACT_BYTES + 1,
            },
        ),
        (
            build_signed_artifact_bundle_constructor_params(
                SignedArtifactBundleConstructorParamsOverrides {
                    view: Some(build_signed_artifact_bundle_view(
                        SignedArtifactBundleViewOverrides {
                            artifact_sha512_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..SignedArtifactBundleViewOverrides::default()
                        },
                    )),
                    ..SignedArtifactBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroArtifactDigest,
        ),
        (
            build_signed_artifact_bundle_constructor_params(
                SignedArtifactBundleConstructorParamsOverrides {
                    view: Some(build_signed_artifact_bundle_view(
                        SignedArtifactBundleViewOverrides {
                            signer_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..SignedArtifactBundleViewOverrides::default()
                        },
                    )),
                    ..SignedArtifactBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroBundleSignerCommitment,
        ),
        (
            build_signed_artifact_bundle_constructor_params(
                SignedArtifactBundleConstructorParamsOverrides {
                    view: Some(build_signed_artifact_bundle_view(
                        SignedArtifactBundleViewOverrides {
                            signature_bundle_bytes: Some(Vec::new()),
                            ..SignedArtifactBundleViewOverrides::default()
                        },
                    )),
                    ..SignedArtifactBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::SignatureBundleLengthOutOfBounds {
                min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
                max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            build_signed_artifact_bundle_constructor_params(
                SignedArtifactBundleConstructorParamsOverrides {
                    view: Some(build_signed_artifact_bundle_view(
                        SignedArtifactBundleViewOverrides {
                            signature_bundle_bytes: Some(vec![
                                0xAA_u8;
                                MAX_SIGNATURE_BUNDLE_BYTES + 1
                            ]),
                            ..SignedArtifactBundleViewOverrides::default()
                        },
                    )),
                    ..SignedArtifactBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::SignatureBundleLengthOutOfBounds {
                min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
                max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
                actual_bytes: MAX_SIGNATURE_BUNDLE_BYTES + 1,
            },
        ),
    ];

    // Act
    let invalid_results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(params, expected)| (SignedArtifactBundle::try_new(params), expected))
        .collect();
    let bundle = SignedArtifactBundle::try_new(build_signed_artifact_bundle_constructor_params(
        SignedArtifactBundleConstructorParamsOverrides {
            form_descriptor: Some(SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary),
            view: Some(windows_view.clone()),
        },
    ));

    // Assert
    for (actual, expected) in invalid_results {
        assert_eq!(actual, Err(expected));
    }
    let bundle = bundle.expect("valid Authenticode Windows bundle encodes");
    assert_eq!(
        bundle.encoding.len(),
        SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES + windows_view.signature_bundle_bytes.len()
    );
    assert_eq!(bundle.encoding[0], 1_u8);
} // signed_artifact_bundle_try_new_enforces_all_domain_and_size_bounds

/// Covers: SI-04, XA-08, S30, BRANCH-PROVENANCE-ENCODE-ZERO-DIGEST-OR-TEMPORAL-FIELD, BRANCH-PROVENANCE-ENCODE-PAYLOAD-OUT-OF-BOUNDS, BRANCH-PROVENANCE-ENCODE-VALID
/// Contract: ArtifactProvenanceBundle::try_new refuses zero digests, zero timestamp/sequence, and out-of-bounds payloads, and encodes valid views to 149 + payload bytes.
/// Arrange: invalid provenance views for every refusal arm and one valid view.
/// Act: invoke ArtifactProvenanceBundle::try_new on each view.
/// Assert: each invalid view returns its exact typed error; valid view encodes to 149 + payload bytes starting with V1 (1_u8).
#[test]
fn artifact_provenance_bundle_try_new_enforces_all_invariants() {
    // Arrange
    let valid_view =
        build_artifact_provenance_bundle_view(ArtifactProvenanceBundleViewOverrides::default());
    let invalid_cases = [
        (
            build_artifact_provenance_bundle_constructor_params(
                ArtifactProvenanceBundleConstructorParamsOverrides {
                    view: Some(build_artifact_provenance_bundle_view(
                        ArtifactProvenanceBundleViewOverrides {
                            bundle_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..ArtifactProvenanceBundleViewOverrides::default()
                        },
                    )),
                    ..ArtifactProvenanceBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroProvenanceBundleDigest,
        ),
        (
            build_artifact_provenance_bundle_constructor_params(
                ArtifactProvenanceBundleConstructorParamsOverrides {
                    view: Some(build_artifact_provenance_bundle_view(
                        ArtifactProvenanceBundleViewOverrides {
                            compatibility_suite_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..ArtifactProvenanceBundleViewOverrides::default()
                        },
                    )),
                    ..ArtifactProvenanceBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroCompatibilitySuiteDigest,
        ),
        (
            build_artifact_provenance_bundle_constructor_params(
                ArtifactProvenanceBundleConstructorParamsOverrides {
                    view: Some(build_artifact_provenance_bundle_view(
                        ArtifactProvenanceBundleViewOverrides {
                            signed_at_unix_millis: Some(0),
                            ..ArtifactProvenanceBundleViewOverrides::default()
                        },
                    )),
                    ..ArtifactProvenanceBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroSigningTimestamp,
        ),
        (
            build_artifact_provenance_bundle_constructor_params(
                ArtifactProvenanceBundleConstructorParamsOverrides {
                    view: Some(build_artifact_provenance_bundle_view(
                        ArtifactProvenanceBundleViewOverrides {
                            transparency_or_ticket_sequence: Some(0),
                            ..ArtifactProvenanceBundleViewOverrides::default()
                        },
                    )),
                    ..ArtifactProvenanceBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroProvenanceSequence,
        ),
        (
            build_artifact_provenance_bundle_constructor_params(
                ArtifactProvenanceBundleConstructorParamsOverrides {
                    view: Some(build_artifact_provenance_bundle_view(
                        ArtifactProvenanceBundleViewOverrides {
                            provenance_payload_bytes: Some(Vec::new()),
                            ..ArtifactProvenanceBundleViewOverrides::default()
                        },
                    )),
                    ..ArtifactProvenanceBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ProvenancePayloadLengthOutOfBounds {
                min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
                max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            build_artifact_provenance_bundle_constructor_params(
                ArtifactProvenanceBundleConstructorParamsOverrides {
                    view: Some(build_artifact_provenance_bundle_view(
                        ArtifactProvenanceBundleViewOverrides {
                            provenance_payload_bytes: Some(vec![
                                0xBB_u8;
                                MAX_PROVENANCE_PAYLOAD_BYTES + 1
                            ]),
                            ..ArtifactProvenanceBundleViewOverrides::default()
                        },
                    )),
                    ..ArtifactProvenanceBundleConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ProvenancePayloadLengthOutOfBounds {
                min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
                max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
                actual_bytes: MAX_PROVENANCE_PAYLOAD_BYTES + 1,
            },
        ),
    ];

    // Act
    let invalid_results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(params, expected)| (ArtifactProvenanceBundle::try_new(params), expected))
        .collect();
    let encoded =
        ArtifactProvenanceBundle::try_new(build_artifact_provenance_bundle_constructor_params(
            ArtifactProvenanceBundleConstructorParamsOverrides {
                form_descriptor: Some(ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt),
                view: Some(valid_view.clone()),
            },
        ));

    // Assert
    for (actual, expected) in invalid_results {
        assert_eq!(actual, Err(expected));
    }
    let encoded = encoded.expect("valid provenance encodes");
    assert_eq!(
        encoded.encoding.len(),
        ARTIFACT_PROVENANCE_HEADER_BYTES + valid_view.provenance_payload_bytes.len()
    );
    assert_eq!(encoded.encoding[0], 1_u8);
} // artifact_provenance_bundle_try_new_enforces_all_invariants

/// Covers: SI-04, IC-02, XA-08, BRANCH-ATTESTATION-ENCODE-ROLE-OR-OS-MISMATCH, BRANCH-ATTESTATION-ENCODE-REVOKED-SIGNER-REFUSED, BRANCH-ATTESTATION-ENCODE-BOUND-OR-ZERO-VIOLATION, BRANCH-ATTESTATION-ENCODE-VALID
/// Contract: VerifiedArtifactAttestation::try_new refuses OS/role mismatches, Revoked signers, out-of-bounds lengths, and zero digests/timestamps, and encodes valid views to exact 237-byte V1 frames.
/// Arrange: invalid attestation views for every refusal arm and one valid RetiredHistorical upgrade view.
/// Act: invoke VerifiedArtifactAttestation::try_new on each view.
/// Assert: each invalid view returns its exact typed error; valid view encodes to 237 bytes starting with V1 (1_u8).
#[test]
fn verified_artifact_attestation_try_new_enforces_all_invariants() {
    // Arrange
    let valid_upgrade =
        build_verified_artifact_attestation_view(VerifiedArtifactAttestationViewOverrides {
            verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
            target_os: Some(ArtifactTargetOs::Macos),
            artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
            signer_lifecycle_state: Some(SigningKeyLifecycleState::RetiredHistorical),
            ..VerifiedArtifactAttestationViewOverrides::default()
        });
    let invalid_cases = [
        (
            build_verified_artifact_attestation_constructor_params(
                VerifiedArtifactAttestationConstructorParamsOverrides {
                    form_descriptor: Some(
                        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
                    ),
                    view: Some(build_verified_artifact_attestation_view(
                        VerifiedArtifactAttestationViewOverrides {
                            verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                            target_os: Some(ArtifactTargetOs::Windows),
                            ..VerifiedArtifactAttestationViewOverrides::default()
                        },
                    )),
                },
            ),
            ArtifactVerifierDeclarationError::TargetOsUnsupportedByVerifier {
                verifier: ArtifactVerifierIdentifier::AppleNotarization,
                target_os: ArtifactTargetOs::Windows,
            },
        ),
        (
            build_verified_artifact_attestation_constructor_params(
                VerifiedArtifactAttestationConstructorParamsOverrides {
                    form_descriptor: Some(
                        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
                    ),
                    view: Some(build_verified_artifact_attestation_view(
                        VerifiedArtifactAttestationViewOverrides {
                            artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
                            ..VerifiedArtifactAttestationViewOverrides::default()
                        },
                    )),
                },
            ),
            ArtifactVerifierDeclarationError::ArtifactRoleDisallowedForAttestationForm {
                form_descriptor: VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
                artifact_role: NativeArtifactRole::AtomicUpdatePackage,
            },
        ),
        (
            build_verified_artifact_attestation_constructor_params(
                VerifiedArtifactAttestationConstructorParamsOverrides {
                    view: Some(build_verified_artifact_attestation_view(
                        VerifiedArtifactAttestationViewOverrides {
                            signer_lifecycle_state: Some(SigningKeyLifecycleState::Revoked),
                            ..VerifiedArtifactAttestationViewOverrides::default()
                        },
                    )),
                    ..VerifiedArtifactAttestationConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::RevokedSignerInVerifiedAttestation,
        ),
        (
            build_verified_artifact_attestation_constructor_params(
                VerifiedArtifactAttestationConstructorParamsOverrides {
                    view: Some(build_verified_artifact_attestation_view(
                        VerifiedArtifactAttestationViewOverrides {
                            artifact_byte_length: Some(0),
                            ..VerifiedArtifactAttestationViewOverrides::default()
                        },
                    )),
                    ..VerifiedArtifactAttestationConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ArtifactByteLengthOutOfBounds {
                min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
                max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
                actual_bytes: 0,
            },
        ),
        (
            build_verified_artifact_attestation_constructor_params(
                VerifiedArtifactAttestationConstructorParamsOverrides {
                    view: Some(build_verified_artifact_attestation_view(
                        VerifiedArtifactAttestationViewOverrides {
                            artifact_byte_length: Some(MAX_VERIFIED_ARTIFACT_BYTES + 1),
                            ..VerifiedArtifactAttestationViewOverrides::default()
                        },
                    )),
                    ..VerifiedArtifactAttestationConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ArtifactByteLengthOutOfBounds {
                min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
                max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
                actual_bytes: MAX_VERIFIED_ARTIFACT_BYTES + 1,
            },
        ),
        (
            build_verified_artifact_attestation_constructor_params(
                VerifiedArtifactAttestationConstructorParamsOverrides {
                    view: Some(build_verified_artifact_attestation_view(
                        VerifiedArtifactAttestationViewOverrides {
                            artifact_sha512_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..VerifiedArtifactAttestationViewOverrides::default()
                        },
                    )),
                    ..VerifiedArtifactAttestationConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroArtifactDigest,
        ),
        (
            build_verified_artifact_attestation_constructor_params(
                VerifiedArtifactAttestationConstructorParamsOverrides {
                    view: Some(build_verified_artifact_attestation_view(
                        VerifiedArtifactAttestationViewOverrides {
                            verified_signer_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..VerifiedArtifactAttestationViewOverrides::default()
                        },
                    )),
                    ..VerifiedArtifactAttestationConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroBundleSignerCommitment,
        ),
        (
            build_verified_artifact_attestation_constructor_params(
                VerifiedArtifactAttestationConstructorParamsOverrides {
                    view: Some(build_verified_artifact_attestation_view(
                        VerifiedArtifactAttestationViewOverrides {
                            compatibility_suite_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                            ..VerifiedArtifactAttestationViewOverrides::default()
                        },
                    )),
                    ..VerifiedArtifactAttestationConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroCompatibilitySuiteDigest,
        ),
        (
            build_verified_artifact_attestation_constructor_params(
                VerifiedArtifactAttestationConstructorParamsOverrides {
                    view: Some(build_verified_artifact_attestation_view(
                        VerifiedArtifactAttestationViewOverrides {
                            verified_at_unix_millis: Some(0),
                            ..VerifiedArtifactAttestationViewOverrides::default()
                        },
                    )),
                    ..VerifiedArtifactAttestationConstructorParamsOverrides::default()
                },
            ),
            ArtifactVerifierDeclarationError::ZeroVerificationTimestamp,
        ),
    ];

    // Act
    let invalid_results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(params, expected)| (VerifiedArtifactAttestation::try_new(params), expected))
        .collect();
    let attestation = VerifiedArtifactAttestation::try_new(
        build_verified_artifact_attestation_constructor_params(
            VerifiedArtifactAttestationConstructorParamsOverrides {
                form_descriptor: Some(
                    VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
                ),
                view: Some(valid_upgrade),
            },
        ),
    );

    // Assert
    for (actual, expected) in invalid_results {
        assert_eq!(actual, Err(expected));
    }
    let attestation = attestation.expect("valid upgrade attestation encodes");
    assert_eq!(
        attestation.encoding.len(),
        VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES
    );
    assert_eq!(attestation.encoding[0], 1_u8);
} // verified_artifact_attestation_try_new_enforces_all_invariants
