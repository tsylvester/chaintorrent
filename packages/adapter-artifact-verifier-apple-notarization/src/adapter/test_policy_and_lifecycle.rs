//! Unit tests covering pre-parse byte ceilings, platform/downgrade/cross-slot mismatches, and signer-lifecycle/revocation/historical-policy/rotation-anchor enforcement for [`super`].

use std::collections::BTreeMap;

use artifact_verifier_port::declaration::{
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierPlanParams, ArtifactVerifierPlanParamsConstructorParams,
    DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement, SignerKeyTrustRule,
    SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleSpec, SignerTimestampDecision,
    SigningKeyLifecycleState, SingleUseTicketRequirement, TrustedSignerKeyId,
    TrustedSignerKeyIdConstructorParams, VerifiedArtifactAttestationReceiptParams,
};
use artifact_verifier_port::port::{
    ArtifactVerifierPortParams, ArtifactVerifierPortPayload, IArtifactVerifierPort,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
};
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
    PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    RotationGuardedPqKeyCommitmentView, SignatureSchemeId,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    AppleNotarizationMemberDeclarationOverrides, build_apple_notarization_member_declaration,
};
use crate::error::{AppleNotarizationFailureDetail, AppleNotarizationVerifierError};
use crate::settings::{
    AppleNotarizationVerifierSettingsConstructorParamsOverrides, HistoricalSignerPolicy,
    build_apple_notarization_verifier_settings,
};

use super::test::{
    TestResult, active_rule, default_execution_context, default_fixture_params,
    default_release_version, plan_for_fixture, run_async,
};
use super::{
    APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET, AppleNotarizationVerifierAdapterOverrides,
    build_apple_notarization_test_fixture, build_apple_notarization_verifier_adapter_instance,
};

#[test]
fn verify_refuses_pre_parse_byte_ceilings_and_emits_setting_events() -> TestResult {
    // Covers: SI-04@v2, XA-04, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-REFUSE-PRE-PARSE-CEILING
    // Contract: stricter of plan_params and settings pre-parse byte ceilings refuses oversized artifact, signature bundle, and notarization receipt with setting-named telemetry events.
    // Arrange: settings with tight max_artifact_bytes=16, max_signature_bundle_bytes=16, and max_notarization_receipt_bytes=16 against a valid 30-byte fixture.
    // Act: run verify_artifact under each tight setting while capturing telemetry.
    // Assert: each call returns ValueRefusal with the exact ceiling detail and emits a tracing event naming the governing setting.
    // Arrange & Act 1: max_artifact_bytes
    let tight_artifact_settings = build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            max_artifact_bytes: Some(16),
            ..Default::default()
        },
    );
    let adapter1 = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides {
            member_declaration: Some(build_apple_notarization_member_declaration(
                AppleNotarizationMemberDeclarationOverrides {
                    settings: Some(tight_artifact_settings),
                },
            )),
            backend_mode: None,
        },
    );
    let fx1 = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan1 = plan_for_fixture(
        &fx1,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    let g1 = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let r1 = run_async(adapter1.verify_artifact(
        ArtifactVerifierPortParams { plan_params: plan1 },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx1.input,
        },
    ))?;
    let c1 = g1.finish();

    // Arrange & Act 2: max_signature_bundle_bytes
    let tight_sig_settings = build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            max_signature_bundle_bytes: Some(16),
            ..Default::default()
        },
    );
    let adapter2 = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides {
            member_declaration: Some(build_apple_notarization_member_declaration(
                AppleNotarizationMemberDeclarationOverrides {
                    settings: Some(tight_sig_settings),
                },
            )),
            backend_mode: None,
        },
    );
    let fx2 = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan2 = plan_for_fixture(
        &fx2,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    let g2 = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let r2 = run_async(adapter2.verify_artifact(
        ArtifactVerifierPortParams { plan_params: plan2 },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx2.input,
        },
    ))?;
    let c2 = g2.finish();

    // Arrange & Act 3: max_notarization_receipt_bytes
    let tight_rec_settings = build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            max_notarization_receipt_bytes: Some(16),
            ..Default::default()
        },
    );
    let adapter3 = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides {
            member_declaration: Some(build_apple_notarization_member_declaration(
                AppleNotarizationMemberDeclarationOverrides {
                    settings: Some(tight_rec_settings),
                },
            )),
            backend_mode: None,
        },
    );
    let fx3 = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan3 = plan_for_fixture(
        &fx3,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    let g3 = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let r3 = run_async(adapter3.verify_artifact(
        ArtifactVerifierPortParams { plan_params: plan3 },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx3.input,
        },
    ))?;
    let c3 = g3.finish();

    // Assert
    let e1 = r1.err().ok_or("expected artifact ceiling refusal")?;
    assert!(matches!(
        e1.downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(
            AppleNotarizationFailureDetail::ArtifactByteLengthExceedsCeiling { max_bytes: 16, .. }
        )
    ));
    assert!(
        c1.events
            .iter()
            .any(|ev| ev.field("setting") == Some("max_artifact_bytes"))
    );

    let e2 = r2.err().ok_or("expected sig ceiling refusal")?;
    assert!(matches!(
        e2.downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(AppleNotarizationFailureDetail::SignatureBundleExceedsCeiling { max_bytes: 16, .. })
    ));
    assert!(
        c2.events
            .iter()
            .any(|ev| ev.field("setting") == Some("max_signature_bundle_bytes"))
    );

    let e3 = r3.err().ok_or("expected receipt ceiling refusal")?;
    assert!(matches!(
        e3.downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(
            AppleNotarizationFailureDetail::NotarizationTicketExceedsCeiling { max_bytes: 16, .. }
        )
    ));
    assert!(
        c3.events
            .iter()
            .any(|ev| ev.field("setting") == Some("max_notarization_receipt_bytes"))
    );
    Ok(())
}

#[test]
fn verify_refuses_downgrade_and_cross_slot_mismatches() -> TestResult {
    // Covers: SI-04@v2, IC-02, XA-04, RO-04, RO-05@v2, BRANCH-VERIFY-REFUSE-PLATFORM-DOWNGRADE-OR-CROSS-SLOT
    // Contract: release-version downgrade under RequireStrictUpgrade and compatibility-suite digest mismatch are refused fail-closed before cryptographic verification.
    // Arrange: valid fixture at version 2.1.0+10 against floor 2.1.0+10 with RequireStrictUpgrade, plus a second fixture with mismatched CompatibilitySuiteId.
    // Act: invoke verify_artifact on both payloads.
    // Assert: first returns ReleaseVersionDowngradeRefused and second returns CompatibilitySuiteDigestMismatch.
    // Arrange
    let adapter = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides::default(),
    );
    let fx_down = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_down =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Macos,
            target_arch: ArtifactTargetArchitecture::Aarch64,
            expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: Some(default_release_version()?),
            downgrade_policy: DowngradeComparisonPolicy::RequireStrictUpgrade,
            rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
            single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
            trusted_signers: BTreeMap::from([(fx_down.signer_key_id, active_rule()?)]),
            max_artifact_bytes: 8_388_608,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        })?;

    let mut fx_suite = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_suite = plan_for_fixture(
        &fx_suite,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    fx_suite.input.compatibility_suite =
        CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            view: CompatibilitySuiteIdView {
                bytes: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
            },
        })?;

    // Act
    let r_down = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_down,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_down.input,
        },
    ))?;
    let r_suite = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_suite,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_suite.input,
        },
    ))?;

    // Assert
    let e_down = r_down.err().ok_or("expected downgrade refusal")?;
    assert!(matches!(
        e_down
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(
            AppleNotarizationFailureDetail::ReleaseVersionDowngradeRefused {
                policy: DowngradeComparisonPolicy::RequireStrictUpgrade,
                ..
            }
        )
    ));
    let e_suite = r_suite.err().ok_or("expected suite mismatch refusal")?;
    assert_eq!(
        e_suite
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(&AppleNotarizationFailureDetail::CompatibilitySuiteDigestMismatch)
    );
    Ok(())
}

#[test]
fn verify_enforces_signer_lifecycle_revocation_historical_policy_and_rotation_anchor() -> TestResult
{
    // Covers: XA-08@v2, XA-04, RO-04, RO-05@v2, BRANCH-VERIFY-REFUSE-SIGNER-LIFECYCLE-OR-ROTATION, BRANCH-VERIFY-EMIT-ATTESTATION-AND-COMMIT-TICKET
    // Contract: Revoked signers are unconditionally refused, RetiredHistorical signers are admitted under ValidityWindow and refused under ActiveOnly, max_trusted_signer_keys emits a setting-named bound event, and RotationGuardedMlDsa87 self-signatures are verified via fips204.
    // Arrange: valid fixture signed by RetiredHistorical key (under ValidityWindow and ActiveOnly), Revoked key, excess trusted_signers above max_trusted_signer_keys, valid RotationGuardedMlDsa87 anchor, and forged RotationGuardedMlDsa87 anchor.
    // Act: run verify_artifact across all six scenarios.
    // Assert: ValidityWindow emits RetiredHistorical attestation, ActiveOnly refuses with historical_signer_policy event, Revoked returns SignerKeyRevoked, excess trusted_signers emits max_trusted_signer_keys event, valid rotation anchor succeeds, and forged rotation anchor returns RotationAnchorPolicyUnsatisfied.
    // Arrange
    let historical_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
        spec: SignerKeyTrustRuleSpec::RetiredHistorical {
            valid_from_unix_millis: 1_700_000_000_000,
            retired_at_unix_millis: 1_700_000_020_000,
        },
    })?;
    let revoked_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
        spec: SignerKeyTrustRuleSpec::Revoked {
            revoked_at_unix_millis: 1_700_000_005_000,
        },
    })?;
    let dummy_active_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
        scheme_id: SignatureSchemeId::EcdsaP256,
        key_commitment: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
    })?;

    let adapter_window = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides::default(),
    );
    let active_only_settings = build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            historical_signer_policy: Some(HistoricalSignerPolicy::ActiveOnly),
            ..Default::default()
        },
    );
    let adapter_active_only = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides {
            member_declaration: Some(build_apple_notarization_member_declaration(
                AppleNotarizationMemberDeclarationOverrides {
                    settings: Some(active_only_settings),
                },
            )),
            backend_mode: None,
        },
    );

    // 1. Historical under ValidityWindow -> Ok(RetiredHistorical)
    let fx_hist_ok = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_hist_ok = plan_for_fixture(
        &fx_hist_ok,
        historical_rule,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    let out_hist = run_async(adapter_window.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_hist_ok,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_hist_ok.input,
        },
    ))??;
    let att_view =
        out_hist
            .verified_attestation
            .decode_receipt(VerifiedArtifactAttestationReceiptParams {
                accepted_form: out_hist.output_forms().attestation_form,
            })?;
    assert_eq!(
        att_view.signer_lifecycle_state,
        SigningKeyLifecycleState::RetiredHistorical
    );

    // 2. Historical under ActiveOnly -> Err(SignerTimestampRejected) + event
    let fx_hist_ref = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_hist_ref = plan_for_fixture(
        &fx_hist_ref,
        historical_rule,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    let g = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let r_hist_ref = run_async(adapter_active_only.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_hist_ref,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_hist_ref.input,
        },
    ))?;
    let c_hist = g.finish();
    let e_hist_ref = r_hist_ref.err().ok_or("expected ActiveOnly refusal")?;
    assert_eq!(
        e_hist_ref
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(&AppleNotarizationFailureDetail::SignerTimestampRejected {
            decision: SignerTimestampDecision::HistoricalWindowAdmitted,
        })
    );
    assert!(
        c_hist
            .events
            .iter()
            .any(|ev| ev.field("setting") == Some("historical_signer_policy"))
    );

    // 3. Revoked signer -> unconditionally SignerKeyRevoked
    let fx_rev = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_rev =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Macos,
            target_arch: ArtifactTargetArchitecture::Aarch64,
            expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
            single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
            trusted_signers: BTreeMap::from([
                (fx_rev.signer_key_id, revoked_rule),
                (dummy_active_id, active_rule()?),
            ]),
            max_artifact_bytes: 8_388_608,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        })?;
    let r_rev = run_async(adapter_window.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_rev,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_rev.input,
        },
    ))?;
    let e_rev = r_rev.err().ok_or("expected revoked refusal")?;
    assert_eq!(
        e_rev
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(&AppleNotarizationFailureDetail::SignerKeyRevoked)
    );

    // 4. Excess trusted_signers above max_trusted_signer_keys -> UntrustedSignerKey + event
    let tight_signers_settings = build_apple_notarization_verifier_settings(
        AppleNotarizationVerifierSettingsConstructorParamsOverrides {
            max_trusted_signer_keys: Some(1),
            ..Default::default()
        },
    );
    let adapter_one_signer = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides {
            member_declaration: Some(build_apple_notarization_member_declaration(
                AppleNotarizationMemberDeclarationOverrides {
                    settings: Some(tight_signers_settings),
                },
            )),
            backend_mode: None,
        },
    );
    let fx_many = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_many =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Macos,
            target_arch: ArtifactTargetArchitecture::Aarch64,
            expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
            single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
            trusted_signers: BTreeMap::from([
                (fx_many.signer_key_id, active_rule()?),
                (dummy_active_id, active_rule()?),
            ]),
            max_artifact_bytes: 8_388_608,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        })?;
    let g_many = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let r_many = run_async(adapter_one_signer.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_many,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_many.input,
        },
    ))?;
    let c_many = g_many.finish();
    assert_eq!(
        r_many
            .err()
            .ok_or("expected max_trusted_signer_keys refusal")?
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(&AppleNotarizationFailureDetail::UntrustedSignerKey)
    );
    assert!(
        c_many
            .events
            .iter()
            .any(|ev| ev.field("setting") == Some("max_trusted_signer_keys"))
    );

    // 5. Valid RotationGuardedMlDsa87 self-signature -> Ok
    let mut rot_params = default_fixture_params()?;
    rot_params.rotation_anchor_seed = Some([0x91_u8; 32]);
    let fx_rot_ok = build_apple_notarization_test_fixture(rot_params)?;
    let plan_rot_ok = plan_for_fixture(
        &fx_rot_ok,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
    )?;
    let r_rot_ok = run_async(adapter_window.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_rot_ok,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_rot_ok.input,
        },
    ))?;
    assert!(r_rot_ok.is_ok());

    // 6. Forged RotationGuardedMlDsa87 self-signature -> Err(RotationAnchorPolicyUnsatisfied)
    let mut fx_rot_bad = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_rot_bad = plan_for_fixture(
        &fx_rot_bad,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
    )?;
    fx_rot_bad.input.rotation_anchor = Some(PqKeyCommitment::try_new(
        PqKeyCommitmentConstructorParams {
            form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            view: PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                previous_commitment: [0x41_u8; BYTES64_IDENTIFIER_BYTES],
                new_commitment: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                explicit_rotation_nonce: 1,
                authorizing_mldsa87_public_key: vec![0x11_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
                mldsa87_self_signature: vec![0x22_u8; ML_DSA_87_SIGNATURE_BYTES],
            }),
        },
    )?);
    let r_rot_bad = run_async(adapter_window.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: plan_rot_bad,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx_rot_bad.input,
        },
    ))?;
    let e_rot_bad = r_rot_bad.err().ok_or("expected rotation anchor refusal")?;
    assert_eq!(
        e_rot_bad
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(
            &AppleNotarizationFailureDetail::RotationAnchorPolicyUnsatisfied {
                required_policy: RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
            }
        )
    );
    Ok(())
}
