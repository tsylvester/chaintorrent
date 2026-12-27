//! Unit tests covering receipt/ceiling checks, platform matrix/downgrade, cross-slot bindings, signer lifecycle/rotation anchor, cosign/Rekor verification, and verified emission for [`super`].

use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleReceiptParams, ArtifactProvenanceBundleView,
    ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactVerifierExecutionContext, ArtifactVerifierInput, ArtifactVerifierOutput,
    ArtifactVerifierPlanParams, ArtifactVerifierPlanParamsConstructorParams,
    DowngradeComparisonPolicy, RotationAnchorRequirement, SignerKeyTrustRule,
    SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleSpec, SignerTimestampDecision,
    SigningKeyLifecycleState, SingleUseTicketRequirement, VerifiedArtifactAttestationReceiptParams,
};
use artifact_verifier_port::error::ArtifactVerifierError;
use artifact_verifier_port::port::{
    ArtifactVerifierPortParams, ArtifactVerifierPortPayload, IArtifactVerifierPort,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{
    SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclaration, ValidatedSigstoreDeclarationParams,
};
use crate::error::{
    CosignBundleDefect, RekorAttestationDefect, SigstoreVerifierError, SigstoreVerifierErrorKind,
    SigstoreVerifierErrorParams,
};
use crate::settings::{
    HistoricalSignerPolicy, SigstoreVerifierSettingsConstructorParamsOverrides,
    build_sigstore_verifier_settings,
};

use super::interface::{SigstoreArtifactVerifierAdapter, SigstoreArtifactVerifierAdapterParams};
use super::mock::{
    SigstoreArtifactVerifierAdapterParamsOverrides, SigstoreFixtureMutation,
    SigstoreFixtureParamsOverrides, SigstoreFixtureSignerKind,
    build_sigstore_artifact_verifier_adapter, build_sigstore_fixture_params,
    build_sigstore_verification_fixture,
};
use super::test::{make_secret_ticket, run_async};

fn verify_once(
    adapter: &SigstoreArtifactVerifierAdapter,
    plan_params: ArtifactVerifierPlanParams,
    execution_context: ArtifactVerifierExecutionContext,
    input: ArtifactVerifierInput,
) -> Result<Result<ArtifactVerifierOutput, ArtifactVerifierError>, Box<dyn std::error::Error>> {
    run_async(
        false,
        adapter.verify_artifact(
            ArtifactVerifierPortParams { plan_params },
            ArtifactVerifierPortPayload {
                execution_context,
                input,
            },
        ),
    )
}

#[test]
fn verify_refuses_artifact_size_ceiling_exceeded() -> Result<(), Box<dyn std::error::Error>> {
    // Covers: SI-04@v2, XA-04, S30@v2, BRANCH-VERIFY-REFUSE-RECEIPT-DECODE-OR-CEILING
    // Contract: decoded artifact_byte_length exceeding plan_params.max_artifact_bytes fails with ArtifactSizeCeilingExceeded and recovers ticket.
    // Arrange: valid fixture with artifact_byte_length = 8_192 and plan_params.max_artifact_bytes = 4_096.
    // Act: call verify_artifact on the adapter.
    // Assert: whole error equals SigstoreVerifierError(ArtifactSizeCeilingExceeded { actual_bytes: 8_192, max_bytes: 4_096 }).

    // Arrange
    let adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            artifact_byte_length: Some(8_192_u64),
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            single_use_ticket: Some(Some(make_secret_ticket()?)),
            ..Default::default()
        },
    ))?;
    let tighter_plan =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: fixture.plan_params.target_os(),
            target_arch: fixture.plan_params.target_arch(),
            expected_artifact_role: fixture.plan_params.expected_artifact_role(),
            required_update_channel: fixture.plan_params.required_update_channel(),
            installed_version_floor: fixture.plan_params.installed_version_floor(),
            downgrade_policy: fixture.plan_params.downgrade_policy(),
            rotation_anchor_policy: fixture.plan_params.rotation_anchor_policy(),
            single_use_ticket_policy: fixture.plan_params.single_use_ticket_policy(),
            trusted_signers: fixture.plan_params.trusted_signers().clone(),
            max_artifact_bytes: 4_096_u64,
            max_signature_bundle_bytes: fixture.plan_params.max_signature_bundle_bytes(),
            max_provenance_payload_bytes: fixture.plan_params.max_provenance_payload_bytes(),
        })?;

    // Act
    let err = verify_once(
        &adapter,
        tighter_plan,
        fixture.execution_context,
        fixture.input,
    )?
    .err()
    .ok_or("expected artifact size ceiling refusal")?;

    // Assert
    let expected: ArtifactVerifierError =
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::ArtifactSizeCeilingExceeded {
                actual_bytes: 8_192_u64,
                max_bytes: 4_096_u64,
            },
            unconsumed_single_use_ticket: Some(make_secret_ticket()?),
        })
        .into();
    assert_eq!(err, expected);
    Ok(())
}

#[test]
fn verify_refuses_platform_mismatch_and_version_downgrade() -> Result<(), Box<dyn std::error::Error>>
{
    // Covers: IC-02, XA-04, S30@v2, BRANCH-VERIFY-REFUSE-PLATFORM-MATRIX-OR-DOWNGRADE
    // Contract: release version below installed_version_floor or disagreeing architecture fails closed with exact ValueRefusal error.
    // Arrange: valid candidate v1.2.3 against installed floor v2.0.0, plus an Aarch64 plan against an X86_64 bundle.
    // Act: invoke verify_artifact for both cases.
    // Assert: returns exact ReleaseVersionDowngradeRefused and TargetArchitectureMismatch whole errors.

    // Arrange
    let adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let candidate = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
        major: 1,
        minor: 2,
        patch: 3,
        build_sequence: 10,
    })?;
    let floor = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
        major: 2,
        minor: 0,
        patch: 0,
        build_sequence: 1,
    })?;
    let downgrade_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            release_version: Some(candidate),
            installed_version_floor: Some(Some(floor)),
            downgrade_policy: Some(DowngradeComparisonPolicy::AllowSameVersionReinstall),
            ..Default::default()
        },
    ))?;
    let arch_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            target_arch: Some(ArtifactTargetArchitecture::X86_64),
            ..Default::default()
        },
    ))?;
    let aarch64_plan =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: arch_fixture.plan_params.target_os(),
            target_arch: ArtifactTargetArchitecture::Aarch64,
            expected_artifact_role: arch_fixture.plan_params.expected_artifact_role(),
            required_update_channel: arch_fixture.plan_params.required_update_channel(),
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
            single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
            trusted_signers: arch_fixture.plan_params.trusted_signers().clone(),
            max_artifact_bytes: arch_fixture.plan_params.max_artifact_bytes(),
            max_signature_bundle_bytes: arch_fixture.plan_params.max_signature_bundle_bytes(),
            max_provenance_payload_bytes: arch_fixture.plan_params.max_provenance_payload_bytes(),
        })?;

    // Act
    let downgrade_err = verify_once(
        &adapter,
        downgrade_fixture.plan_params,
        downgrade_fixture.execution_context,
        downgrade_fixture.input,
    )?
    .err()
    .ok_or("expected downgrade refusal")?;
    let arch_err = verify_once(
        &adapter,
        aarch64_plan,
        arch_fixture.execution_context,
        arch_fixture.input,
    )?
    .err()
    .ok_or("expected arch mismatch refusal")?;

    // Assert
    let expected_downgrade: ArtifactVerifierError =
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::ReleaseVersionDowngradeRefused {
                installed_floor: floor,
                candidate_version: candidate,
            },
            unconsumed_single_use_ticket: None,
        })
        .into();
    let expected_arch: ArtifactVerifierError =
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::TargetArchitectureMismatch {
                expected_arch: ArtifactTargetArchitecture::Aarch64,
                actual_arch: ArtifactTargetArchitecture::X86_64,
            },
            unconsumed_single_use_ticket: None,
        })
        .into();
    assert_eq!(downgrade_err, expected_downgrade);
    assert_eq!(arch_err, expected_arch);
    Ok(())
}

#[test]
fn verify_refuses_cross_slot_digest_mismatch() -> Result<(), Box<dyn std::error::Error>> {
    // Covers: SI-04@v2, XA-04, S30@v2, BRANCH-VERIFY-REFUSE-CROSS-SLOT-DIGEST-OR-SIGNER-MISMATCH
    // Contract: mismatched provenance bundle_digest fails constant-time cross-slot check with BundleDigestMismatch.
    // Arrange: valid fixture whose provenance_bundle carries a corrupted bundle_digest.
    // Act: call verify_artifact on the adapter.
    // Assert: whole error equals SigstoreVerifierError(BundleDigestMismatch).

    // Arrange
    let adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let mut fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides::default(),
    ))?;
    let mut prov_view =
        fixture
            .input
            .provenance_bundle
            .decode_receipt(ArtifactProvenanceBundleReceiptParams {
                accepted_form: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
            })?;
    prov_view.bundle_digest[0] ^= 0xFF_u8;
    fixture.input.provenance_bundle =
        ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
            form_descriptor: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
            view: ArtifactProvenanceBundleView {
                bundle_digest: prov_view.bundle_digest,
                compatibility_suite_digest: prov_view.compatibility_suite_digest,
                signed_at_unix_millis: prov_view.signed_at_unix_millis,
                transparency_or_ticket_sequence: prov_view.transparency_or_ticket_sequence,
                provenance_payload_bytes: prov_view.provenance_payload_bytes,
            },
        })?;

    // Act
    let err = verify_once(
        &adapter,
        fixture.plan_params,
        fixture.execution_context,
        fixture.input,
    )?
    .err()
    .ok_or("expected bundle digest mismatch")?;

    // Assert
    let expected: ArtifactVerifierError =
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::BundleDigestMismatch,
            unconsumed_single_use_ticket: None,
        })
        .into();
    assert_eq!(err, expected);
    Ok(())
}

#[test]
fn verify_refuses_revoked_signer_active_only_retired_and_bad_rotation_anchor()
-> Result<(), Box<dyn std::error::Error>> {
    // Covers: XA-04, XA-08@v2, S30@v2, BRANCH-VERIFY-REFUSE-SIGNER-LIFECYCLE-OR-ROTATION-ANCHOR
    // Contract: revoked keys, retired keys under ActiveOnly, and tampered ML-DSA-87 rotation anchors fail closed.
    // Arrange: revoked signer fixture, retired signer fixture against ActiveOnly adapter, and tampered rotation-anchor fixture.
    // Act: call verify_artifact on all three fixtures.
    // Assert: each returns its exact expected SignerLifecycleRefused or RotationAnchorPolicyRefused whole error.

    // Arrange
    let default_adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let active_only_adapter =
        SigstoreArtifactVerifierAdapter::from_validated(SigstoreArtifactVerifierAdapterParams {
            declaration: SigstoreVerifierDeclaration::from_validated(
                ValidatedSigstoreDeclarationParams {
                    settings: build_sigstore_verifier_settings(
                        SigstoreVerifierSettingsConstructorParamsOverrides {
                            historical_signer_policy: Some(HistoricalSignerPolicy::ActiveOnly),
                            ..Default::default()
                        },
                    ),
                },
            ),
        });
    let revoked_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
        spec: SignerKeyTrustRuleSpec::Revoked {
            revoked_at_unix_millis: 1_700_000_005_000,
        },
    })?;
    let retired_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
        spec: SignerKeyTrustRuleSpec::RetiredHistorical {
            valid_from_unix_millis: 1_700_000_000_000,
            retired_at_unix_millis: 1_700_000_050_000,
        },
    })?;
    let revoked_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            signer_trust_rule: Some(revoked_rule),
            ..Default::default()
        },
    ))?;
    let retired_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            signer_trust_rule: Some(retired_rule),
            ..Default::default()
        },
    ))?;
    let bad_anchor_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            rotation_anchor_policy: Some(RotationAnchorRequirement::RequireRotationGuardedMlDsa87),
            include_valid_rotation_anchor: Some(true),
            tamper_rotation_anchor_signature: Some(true),
            ..Default::default()
        },
    ))?;

    // Act
    let revoked_err = verify_once(
        &default_adapter,
        revoked_fixture.plan_params,
        revoked_fixture.execution_context,
        revoked_fixture.input,
    )?
    .err()
    .ok_or("expected revoked signer refusal")?;
    let retired_err = verify_once(
        &active_only_adapter,
        retired_fixture.plan_params,
        retired_fixture.execution_context,
        retired_fixture.input,
    )?
    .err()
    .ok_or("expected active-only retired refusal")?;
    let anchor_err = verify_once(
        &default_adapter,
        bad_anchor_fixture.plan_params,
        bad_anchor_fixture.execution_context,
        bad_anchor_fixture.input,
    )?
    .err()
    .ok_or("expected rotation anchor refusal")?;

    // Assert
    assert_eq!(
        revoked_err,
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::SignerLifecycleRefused {
                lifecycle_state: SigningKeyLifecycleState::Revoked,
                timestamp_decision: SignerTimestampDecision::SignerRevoked,
            },
            unconsumed_single_use_ticket: None,
        })
        .into()
    );
    assert_eq!(
        retired_err,
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::SignerLifecycleRefused {
                lifecycle_state: SigningKeyLifecycleState::RetiredHistorical,
                timestamp_decision: SignerTimestampDecision::HistoricalWindowAdmitted,
            },
            unconsumed_single_use_ticket: None,
        })
        .into()
    );
    assert_eq!(
        anchor_err,
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::RotationAnchorPolicyRefused,
            unconsumed_single_use_ticket: None,
        })
        .into()
    );
    Ok(())
}

#[test]
fn verify_refuses_malformed_and_forged_cosign_and_rekor() -> Result<(), Box<dyn std::error::Error>>
{
    // Covers: SI-04@v2, XA-04, XA-08@v2, S30@v2, BRANCH-VERIFY-REFUSE-MALFORMED-OR-FORGED-COSIGN-OR-REKOR
    // Contract: every malformed or forged cosign bundle and Rekor attestation maps to its exact closed SigstoreVerifierErrorKind without vendor leakage.
    // Arrange: matrix of mutated fixtures covering cosign and Rekor defect variants.
    // Act: invoke verify_artifact for each mutated fixture.
    // Assert: each call equals its exact expected ArtifactVerifierError.

    // Arrange
    let adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let cases = [
        (
            SigstoreFixtureMutation::TamperedArtifactDigest,
            SigstoreVerifierErrorKind::ArtifactDigestMismatch,
        ),
        (
            SigstoreFixtureMutation::BadCosignSignature,
            SigstoreVerifierErrorKind::CosignSignatureVerificationFailed,
        ),
        (
            SigstoreFixtureMutation::MalformedCosignJson,
            SigstoreVerifierErrorKind::MalformedCosignBundle {
                detail: CosignBundleDefect::InvalidJsonStructure,
            },
        ),
        (
            SigstoreFixtureMutation::MalformedCosignMissingSignature,
            SigstoreVerifierErrorKind::MalformedCosignBundle {
                detail: CosignBundleDefect::MissingSignatureField,
            },
        ),
        (
            SigstoreFixtureMutation::MalformedCosignUnsupportedMediaType,
            SigstoreVerifierErrorKind::MalformedCosignBundle {
                detail: CosignBundleDefect::UnsupportedMediaType,
            },
        ),
        (
            SigstoreFixtureMutation::MalformedCosignInvalidCertChain,
            SigstoreVerifierErrorKind::MalformedCosignBundle {
                detail: CosignBundleDefect::InvalidCertificateChain,
            },
        ),
        (
            SigstoreFixtureMutation::MalformedRekorCheckpoint,
            SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::MalformedCheckpoint,
            },
        ),
        (
            SigstoreFixtureMutation::MalformedRekorInclusionPath,
            SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::InvalidInclusionPath,
            },
        ),
        (
            SigstoreFixtureMutation::MalformedRekorCheckpointSignature,
            SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::CheckpointSignatureMismatch,
            },
        ),
        (
            SigstoreFixtureMutation::MalformedRekorLogIndex,
            SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::LogIndexMismatch,
            },
        ),
    ];

    // Act & Assert
    for (mutation, expected_kind) in cases {
        let fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
            SigstoreFixtureParamsOverrides {
                mutation: Some(mutation),
                ..Default::default()
            },
        ))?;
        let err = verify_once(
            &adapter,
            fixture.plan_params,
            fixture.execution_context,
            fixture.input,
        )?
        .err()
        .ok_or("expected mutated cosign/rekor refusal")?;
        let expected: ArtifactVerifierError =
            SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
                kind: expected_kind,
                unconsumed_single_use_ticket: None,
            })
            .into();
        assert_eq!(err, expected);
    }
    Ok(())
}

#[test]
fn verify_emits_attestation_for_ecdsa_p256_ml_dsa_87_and_historical_key()
-> Result<(), Box<dyn std::error::Error>> {
    // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-VERIFY-ATTESTATION-VERIFIED-AND-EMITTED
    // Contract: authentic ECDSA-P256 and ML-DSA-87 bundles (including RetiredHistorical within validity window, valid rotation anchor, and VerificationSecret ticket) emit VerifiedArtifactAttestation with deterministic verified_at_unix_millis and committed ticket receipt.
    // Arrange: Sigstore adapter and valid fixtures for ECDSA-P256 + ML-DSA-87 + RetiredHistorical across Linux/Macos/Windows.
    // Act: invoke verify_artifact for each valid fixture and decode the emitted VerifiedArtifactAttestation.
    // Assert: verifier is Sigstore, lifecycle matches rule, verified_at_unix_millis equals execution_idempotency_key().issued_at_unix_millis(), and ticket commits once under OutputEmission.

    // Arrange
    let adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let retired_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
        spec: SignerKeyTrustRuleSpec::RetiredHistorical {
            valid_from_unix_millis: 1_700_000_000_000,
            retired_at_unix_millis: 1_700_000_050_000,
        },
    })?;
    let p256_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            target_os: Some(ArtifactTargetOs::Macos),
            signer_kind: Some(SigstoreFixtureSignerKind::EcdsaP256),
            signer_trust_rule: Some(retired_rule),
            rotation_anchor_policy: Some(RotationAnchorRequirement::RequireRotationGuardedMlDsa87),
            include_valid_rotation_anchor: Some(true),
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            single_use_ticket: Some(Some(make_secret_ticket()?)),
            ..Default::default()
        },
    ))?;
    let expected_verified_at = p256_fixture
        .execution_context
        .execution_idempotency_key()
        .issued_at_unix_millis();
    let expected_form = p256_fixture.plan_params.expected_output_attestation_form();

    let mldsa_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            target_os: Some(ArtifactTargetOs::Windows),
            signer_kind: Some(SigstoreFixtureSignerKind::MlDsa87),
            ..Default::default()
        },
    ))?;
    let mldsa_form = mldsa_fixture.plan_params.expected_output_attestation_form();

    // Act
    let p256_out = verify_once(
        &adapter,
        p256_fixture.plan_params,
        p256_fixture.execution_context,
        p256_fixture.input,
    )??;
    let p256_view =
        p256_out
            .verified_attestation
            .decode_receipt(VerifiedArtifactAttestationReceiptParams {
                accepted_form: expected_form,
            })?;

    let mldsa_out = verify_once(
        &adapter,
        mldsa_fixture.plan_params,
        mldsa_fixture.execution_context,
        mldsa_fixture.input,
    )??;
    let mldsa_view = mldsa_out.verified_attestation.decode_receipt(
        VerifiedArtifactAttestationReceiptParams {
            accepted_form: mldsa_form,
        },
    )?;

    // Assert
    assert_eq!(p256_view.verifier, SIGSTORE_VERIFIER_IDENTIFIER);
    assert_eq!(p256_view.target_os, ArtifactTargetOs::Macos);
    assert_eq!(
        p256_view.signer_lifecycle_state,
        SigningKeyLifecycleState::RetiredHistorical
    );
    assert_eq!(p256_view.verified_at_unix_millis, expected_verified_at);
    assert_eq!(
        p256_out.single_use_commit_receipt.map(|r| r.commit_mode),
        Some(SingleUseCommitMode::OutputEmission)
    );
    assert_eq!(mldsa_view.verifier, SIGSTORE_VERIFIER_IDENTIFIER);
    assert_eq!(mldsa_view.target_os, ArtifactTargetOs::Windows);
    assert_eq!(
        mldsa_view.signer_lifecycle_state,
        SigningKeyLifecycleState::Active
    );
    assert!(mldsa_out.single_use_commit_receipt.is_none());
    Ok(())
}
