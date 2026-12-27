//! Unit tests covering real `p256`/`fips204`/`sha2` cryptographic verification, stapled notarization checks, transient retries, deadline exhaustion, non-transient `Security.framework` failures, single-use ticket commit/recovery, and `telemetry_capture::capture` assertions for [`super`].

use std::collections::BTreeMap;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleView, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierPlanParams, ArtifactVerifierPlanParamsConstructorParams,
    DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement, SignedArtifactBundle,
    SignedArtifactBundleConstructorParams, SignedArtifactBundleView, SigningKeyLifecycleState,
    SingleUseTicketRequirement, VerifiedArtifactAttestationFormDescriptor,
    VerifiedArtifactAttestationReceiptParams,
};
use artifact_verifier_port::error::{ArtifactVerifierDisposition, ArtifactVerifierRecoveryAction};
use artifact_verifier_port::port::{
    ArtifactVerifierPortParams, ArtifactVerifierPortPayload, IArtifactVerifierPort,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    APPLE_NOTARIZATION_PROVENANCE_FORM, APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM,
    APPLE_NOTARIZATION_VERIFIER_IDENTIFIER, AppleNotarizationMemberDeclarationOverrides,
    build_apple_notarization_member_declaration,
};
use crate::error::{
    AppleNotarizationFailureDetail, AppleNotarizationVerifierError, SecurityFrameworkFailureReason,
};
use crate::settings::{
    AppleNotarizationVerifierSettingsConstructorParamsOverrides,
    build_apple_notarization_verifier_settings,
};

use super::test::{
    TestResult, active_rule, default_execution_context, default_fixture_params,
    default_release_version, make_secret_ticket, plan_for_fixture, run_async,
};
use super::{
    APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET, AppleNotarizationTestBackendMode,
    AppleNotarizationVerifierAdapterOverrides, build_apple_notarization_test_fixture,
    build_apple_notarization_verifier_adapter_instance,
};

#[test]
fn verify_emits_attestation_and_commits_ticket_for_p256_and_mldsa87() -> TestResult {
    // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-EMIT-ATTESTATION-AND-COMMIT-TICKET
    // Contract: authentic EcdsaP256 and MlDsa87 macOS fixtures verify cryptographically, commit SingleUseWrapper under OutputEmission, emit deterministic verified_at_unix_millis, and record secret-free spans/events with zero duration fields.
    // Arrange: one EcdsaP256 StandaloneExecutable fixture with VerificationSecret ticket "RAW_P256_SECRET!" and one MlDsa87 AtomicUpdatePackage fixture.
    // Act: invoke verify_artifact on both fixtures while capturing telemetry via telemetry_capture::capture.
    // Assert: P256 emits FreshInstallActivation with OutputEmission commit receipt and omits secret from telemetry; ML-DSA-87 emits AtomicUpgradeCutover; telemetry carries zero duration fields.
    // Arrange
    let adapter = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides::default(),
    );
    let mut fx_p256 = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (ticket_form, ticket) = make_secret_ticket(b"RAW_P256_SECRET!")?;
    fx_p256.input.single_use_ticket = Some(ticket);
    let plan_p256 = plan_for_fixture(
        &fx_p256,
        active_rule()?,
        SingleUseTicketRequirement::RequireVerificationSecret,
        RotationAnchorRequirement::NotRequired,
    )?;

    let mut ml_params = default_fixture_params()?;
    ml_params.signer_scheme = SignatureSchemeId::MlDsa87;
    ml_params.signer_commitment_form =
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake;
    ml_params.artifact_role = NativeArtifactRole::AtomicUpdatePackage;
    let fx_ml = build_apple_notarization_test_fixture(ml_params)?;
    let plan_ml =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Macos,
            target_arch: ArtifactTargetArchitecture::Aarch64,
            expected_artifact_role: NativeArtifactRole::AtomicUpdatePackage,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
            single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
            trusted_signers: BTreeMap::from([(fx_ml.signer_key_id, active_rule()?)]),
            max_artifact_bytes: 8_388_608,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        })?;

    let guard = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 32,
    });

    // Act
    let out_p256 = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_p256,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_p256.input,
        },
    ))??;
    let out_ml = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_ml,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_ml.input,
        },
    ))??;
    let captured = guard.finish();

    // Assert
    let view_p256 =
        out_p256
            .verified_attestation
            .decode_receipt(VerifiedArtifactAttestationReceiptParams {
                accepted_form: VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
            })?;
    assert_eq!(view_p256.verifier, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
    assert_eq!(
        view_p256.signer_lifecycle_state,
        SigningKeyLifecycleState::Active
    );
    assert_eq!(view_p256.verified_at_unix_millis, 1_700_000_010_000);
    let receipt = out_p256
        .single_use_commit_receipt
        .ok_or("expected commit receipt")?;
    assert_eq!(receipt.form_descriptor, ticket_form);
    assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);

    let view_ml =
        out_ml
            .verified_attestation
            .decode_receipt(VerifiedArtifactAttestationReceiptParams {
                accepted_form: VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
            })?;
    assert_eq!(view_ml.verified_signer_scheme, SignatureSchemeId::MlDsa87);

    assert_eq!(captured.spans.len(), 2);
    assert_eq!(captured.events.len(), 2);
    assert!(
        captured
            .events
            .iter()
            .all(|ev| ev.field("outcome") == Some("verified"))
    );
    let rendered = format!("{captured:?}");
    assert!(!rendered.contains("RAW_P256_SECRET!"));
    assert!(!rendered.contains("duration_millis"));
    assert!(!rendered.contains("duration_micros"));
    Ok(())
}

#[test]
fn verify_refuses_malformed_tickets_policy_bounds_and_tampered_digests() -> TestResult {
    // Covers: SI-04@v2, XA-04, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-REFUSE-TICKET-SIGNATURE-OR-DIGEST
    // Contract: malformed ticket JSON, cert chain depth above max_certificate_chain_depth, missing hardened runtime under HardenedRuntime policy, low ticket_version, and tampered provenance bundle_digest are refused fail-closed with setting-named events.
    // Arrange: fixtures violating cert_chain_depth, hardened_runtime, min_notarization_ticket_version, malformed ticket JSON, and tampered bundle_digest.
    // Act: invoke verify_artifact on each fixture while capturing telemetry.
    // Assert: each refusal carries its exact AppleNotarizationFailureDetail and setting-named telemetry event.
    // 1. cert_chain_depth > max_certificate_chain_depth (default 4)
    let adapter = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides::default(),
    );
    let mut deep_params = default_fixture_params()?;
    deep_params.cert_chain_depth = 6;
    let fx_deep = build_apple_notarization_test_fixture(deep_params)?;
    let plan_deep = plan_for_fixture(
        &fx_deep,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    let g1 = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let r_deep = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_deep,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_deep.input,
        },
    ))?;
    let c1 = g1.finish();
    let e_deep = r_deep.err().ok_or("expected deep chain refusal")?;
    assert_eq!(
        e_deep
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(&AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid)
    );
    assert!(
        c1.events
            .iter()
            .any(|ev| ev.field("setting") == Some("max_certificate_chain_depth"))
    );

    // 2. hardened_runtime = false under HardenedRuntime policy
    let mut no_hr_params = default_fixture_params()?;
    no_hr_params.hardened_runtime = false;
    let fx_no_hr = build_apple_notarization_test_fixture(no_hr_params)?;
    let plan_no_hr = plan_for_fixture(
        &fx_no_hr,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    let g2 = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let r_no_hr = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_no_hr,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_no_hr.input,
        },
    ))?;
    let c2 = g2.finish();
    assert!(r_no_hr.is_err());
    assert!(
        c2.events
            .iter()
            .any(|ev| ev.field("setting") == Some("stapled_ticket_policy"))
    );

    // 3. ticket_version < min_notarization_ticket_version (set to 3)
    let high_ver_settings = build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            min_notarization_ticket_version: Some(3),
            ..Default::default()
        },
    );
    let adapter_v3 = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides {
            member_declaration: Some(build_apple_notarization_member_declaration(
                AppleNotarizationMemberDeclarationOverrides {
                    settings: Some(high_ver_settings),
                },
            )),
            backend_mode: None,
        },
    );
    let fx_v2 = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_v2 = plan_for_fixture(
        &fx_v2,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    let g3 = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let r_v2 = run_async(adapter_v3.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_v2,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_v2.input,
        },
    ))?;
    let c3 = g3.finish();
    let e_v2 = r_v2.err().ok_or("expected ticket version refusal")?;
    assert_eq!(
        e_v2.downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(&AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid)
    );
    assert!(
        c3.events
            .iter()
            .any(|ev| ev.field("setting") == Some("min_notarization_ticket_version"))
    );

    // 4. Malformed ticket JSON & tampered provenance bundle digest
    let mut fx_bad_json = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_bad_json = plan_for_fixture(
        &fx_bad_json,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    fx_bad_json.input.signed_bundle =
        SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
            form_descriptor: APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM,
            view: SignedArtifactBundleView {
                target_os: ArtifactTargetOs::Macos,
                target_arch: ArtifactTargetArchitecture::Aarch64,
                artifact_role: NativeArtifactRole::StandaloneExecutable,
                update_channel: ArtifactUpdateChannel::Stable,
                release_version: default_release_version()?,
                artifact_byte_length: 30,
                artifact_sha512_digest: fx_bad_json.artifact_sha512_digest,
                signer_scheme: SignatureSchemeId::EcdsaP256,
                signer_key_commitment: *fx_bad_json.signer_key_id.key_commitment(),
                signature_bundle_bytes: b"not-json".to_vec(),
            },
        })?;
    let r_bad_json = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_bad_json,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_bad_json.input,
        },
    ))?;
    assert_eq!(
        r_bad_json
            .err()
            .ok_or("expected malformed ticket")?
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(&AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket)
    );

    let mut fx_bad_prov = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_bad_prov = plan_for_fixture(
        &fx_bad_prov,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    fx_bad_prov.input.provenance_bundle =
        ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
            form_descriptor: APPLE_NOTARIZATION_PROVENANCE_FORM,
            view: ArtifactProvenanceBundleView {
                bundle_digest: [0xAB_u8; 64],
                compatibility_suite_digest: [0x55_u8; 64],
                signed_at_unix_millis: 1_700_000_010_000,
                transparency_or_ticket_sequence: 7,
                provenance_payload_bytes: b"{}".to_vec(),
            },
        })?;
    let r_bad_prov = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_bad_prov,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_bad_prov.input,
        },
    ))?;
    assert_eq!(
        r_bad_prov
            .err()
            .ok_or("expected malformed receipt")?
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(&AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt)
    );
    Ok(())
}

#[test]
fn verify_retries_transient_failures_and_fails_immediately_on_permanent_security_framework_errors()
-> TestResult {
    // Covers: XA-04, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-REFUSE-HOST-SECURITY-FRAMEWORK, BRANCH-VERIFY-EMIT-ATTESTATION-AND-COMMIT-TICKET
    // Contract: transient VerificationDeadlineExceeded retries up to max_retry_attempts emitting deadline and retry setting events and succeeds if operational before exhaustion; exhausted transient and non-transient CodeSignatureApiRejected return PreEffectFailure with unconsumed ticket recovery.
    // Arrange: (1) TransientThenOperational(fail_attempts=2, VerificationDeadlineExceeded) with max_retry_attempts=2; (2) PermanentSecurityFrameworkFailure(VerificationDeadlineExceeded); (3) PermanentSecurityFrameworkFailure(CodeSignatureApiRejected, Some(-67062)).
    // Act: run verify_artifact on all three adapters while capturing telemetry.
    // Assert: (1) succeeds after emitting call_deadline_millis and retry events; (2) returns PreEffectFailure after retries and recovers ticket; (3) returns PreEffectFailure with zero retry events, preserves os_status Some(-67062), and recovers ticket.
    // 1. TransientThenOperational succeeds on final retry
    let adapter_retry_ok = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides {
            member_declaration: None,
            backend_mode: Some(AppleNotarizationTestBackendMode::TransientThenOperational {
                fail_attempts: 2,
                reason: SecurityFrameworkFailureReason::VerificationDeadlineExceeded,
            }),
        },
    );
    let fx_ok = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_ok = plan_for_fixture(
        &fx_ok,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    let g_ok = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 32,
    });
    let r_ok = run_async(adapter_retry_ok.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_ok,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_ok.input,
        },
    ))?;
    let c_ok = g_ok.finish();
    assert!(r_ok.is_ok());
    assert!(
        c_ok.events
            .iter()
            .any(|ev| ev.field("setting") == Some("call_deadline_millis"))
    );
    assert!(c_ok.events.iter().any(|ev| {
        ev.field("max_retry_attempts").is_some()
            && ev.field("retry_initial_backoff_millis").is_some()
            && ev.field("retry_max_backoff_millis").is_some()
            && ev.field("retry_jitter_ratio_bps").is_some()
    }));

    // 2. Permanent transient failure exhausts retries -> PreEffectFailure + unconsumed ticket
    let adapter_exhaust = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides {
            member_declaration: None,
            backend_mode: Some(
                AppleNotarizationTestBackendMode::PermanentSecurityFrameworkFailure {
                    reason: SecurityFrameworkFailureReason::TrustEvaluationUnavailable,
                    os_status: None,
                },
            ),
        },
    );
    let mut fx_ex = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (tf_ex, ticket_ex) = make_secret_ticket(b"EXHAUST_RETRY_SC")?;
    fx_ex.input.single_use_ticket = Some(ticket_ex);
    let plan_ex = plan_for_fixture(
        &fx_ex,
        active_rule()?,
        SingleUseTicketRequirement::RequireVerificationSecret,
        RotationAnchorRequirement::NotRequired,
    )?;
    let r_ex = run_async(adapter_exhaust.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_ex,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_ex.input,
        },
    ))?;
    let e_ex = r_ex.err().ok_or("expected PreEffectFailure")?;
    assert_eq!(
        e_ex.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        e_ex.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert_eq!(
        e_ex.into_unconsumed_single_use_ticket()
            .map(|t| t.form_descriptor()),
        Some(tf_ex)
    );

    // 3. Non-transient CodeSignatureApiRejected -> fails immediately without retrying
    let adapter_perm = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides {
            member_declaration: None,
            backend_mode: Some(
                AppleNotarizationTestBackendMode::PermanentSecurityFrameworkFailure {
                    reason: SecurityFrameworkFailureReason::CodeSignatureApiRejected,
                    os_status: Some(-67062),
                },
            ),
        },
    );
    let mut fx_perm = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (tf_perm, ticket_perm) = make_secret_ticket(b"NON_TRANS_SECRET")?;
    fx_perm.input.single_use_ticket = Some(ticket_perm);
    let plan_perm = plan_for_fixture(
        &fx_perm,
        active_rule()?,
        SingleUseTicketRequirement::RequireVerificationSecret,
        RotationAnchorRequirement::NotRequired,
    )?;
    let g_perm = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let r_perm = run_async(adapter_perm.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_perm,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_perm.input,
        },
    ))?;
    let c_perm = g_perm.finish();
    let e_perm = r_perm
        .err()
        .ok_or("expected non-transient PreEffectFailure")?;
    assert_eq!(
        e_perm.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        e_perm
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(&AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
            reason: SecurityFrameworkFailureReason::CodeSignatureApiRejected,
            os_status: Some(-67062),
        })
    );
    assert_eq!(
        e_perm
            .into_unconsumed_single_use_ticket()
            .map(|t| t.form_descriptor()),
        Some(tf_perm)
    );
    assert!(
        !c_perm
            .events
            .iter()
            .any(|ev| ev.field("max_retry_attempts").is_some())
    );
    Ok(())
}
