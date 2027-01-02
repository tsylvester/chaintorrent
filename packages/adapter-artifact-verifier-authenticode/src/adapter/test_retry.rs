//! Unit tests covering bounded transient retries and outer-edge `PreEffectFailure` / deadline expiry branches for [`super`].

use std::error::Error;

use artifact_verifier_port::declaration::{
    ArtifactVerifierInput, NativeArtifactRole, SingleUseTicketRequirement,
};
use artifact_verifier_port::error::{ArtifactVerifierDisposition, ArtifactVerifierRecoveryAction};
use artifact_verifier_port::port::{
    ArtifactVerifierPortParams, ArtifactVerifierPortPayload, IArtifactVerifierPort,
};
use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use ct_test_support::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    AuthenticodeVerifierDeclarationOverrides, build_authenticode_verifier_declaration,
};
use crate::error::{AuthenticodeVerifierError, AuthenticodeVerifierFailure};
use crate::settings::{
    AuthenticodeVerifierSettingsOverrides, build_authenticode_verifier_settings,
};

use super::interface::AUTHENTICODE_VERIFIER_TELEMETRY_TARGET;
use super::mock::{
    AuthenticodeArtifactVerifierAdapterParamsOverrides, AuthenticodeFixtureMintOverrides,
    AuthenticodeTestSigner, build_authenticode_fixture_mint_params,
    build_deadline_exceeded_authenticode_adapter, build_non_windows_authenticode_verifier_adapter,
    build_revocation_unavailable_authenticode_adapter,
    build_trust_provider_unavailable_authenticode_adapter, mint_authenticode_fixture,
};
use super::test::{
    block_on_test, make_active_rule, make_execution_context, make_plan_params, make_secret_ticket,
};

/// Covers: IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-TRANSIENT-RETRY-BOUNDED, BRANCH-VERIFY-OUTER-EDGE-PRE-EFFECT-OR-DEADLINE-FAILURE
/// Contract: Transient TrustProviderUnavailable recovers within max_retry_attempts, while HostPlatformNotWindows, permanent RevocationCheckUnavailable, and VerificationDeadlineExceeded return PreEffectFailure preserving SingleUseWrapper and emitting governing-setting telemetry events.
/// Arrange: settings with max_retry_attempts == 2, transient trust-provider adapter (fails once), non-Windows adapter, permanent revocation-unavailable adapter, deadline-exceeded adapter, and armed ct_test_support::capture guard.
/// Act: invoke verify_artifact against all four adapters under paused Tokio time and finish telemetry capture.
/// Assert: transient adapter succeeds after bounded retry; non-Windows, revocation-unavailable, and deadline-exceeded adapters return exact PreEffectFailure variants with ticket preserved; captured telemetry records governing-setting events without raw ticket bytes or duration fields.
#[test]
fn verify_artifact_retries_transient_faults_and_enforces_outer_edge_pre_effect_failures()
-> Result<(), Box<dyn Error>> {
    block_on_test(true, async {
        // Arrange
        let retry_settings =
            build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
                max_retry_attempts: Some(2),
                retry_base_backoff_millis: Some(Some(50)),
                retry_max_backoff_millis: Some(Some(200)),
                call_deadline_millis: Some(500),
                ..AuthenticodeVerifierSettingsOverrides::default()
            });
        let retry_decl =
            build_authenticode_verifier_declaration(AuthenticodeVerifierDeclarationOverrides {
                settings: Some(retry_settings),
            });
        let transient_adapter = build_trust_provider_unavailable_authenticode_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides {
                declaration: Some(retry_decl.clone()),
            },
            0x8009_2004,
            1,
        );
        let non_windows_adapter = build_non_windows_authenticode_verifier_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides {
                declaration: Some(retry_decl.clone()),
            },
        );
        let revocation_adapter = build_revocation_unavailable_authenticode_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides {
                declaration: Some(retry_decl.clone()),
            },
            0x8009_2013,
            u8::MAX,
        );
        let deadline_adapter = build_deadline_exceeded_authenticode_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides {
                declaration: Some(retry_decl),
            },
        );
        let signer = AuthenticodeTestSigner::from_p256_seed([0x2E_u8; 32]).ok_or("p256 signer")?;
        let signer_id = signer.trusted_signer_key_id().ok_or("signer id")?;
        let mint_params =
            build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
                signer: Some(signer),
                ..AuthenticodeFixtureMintOverrides::default()
            })
            .ok_or("mint params")?;
        let fixture = mint_authenticode_fixture(&mint_params).ok_or("mint fixture")?;
        let plan_params = make_plan_params(
            signer_id,
            make_active_rule()?,
            NativeArtifactRole::StandaloneExecutable,
            SingleUseTicketRequirement::RequireVerificationSecret,
        )?;
        let guard = arm(ArmCaptureParams {
            targets: vec![AUTHENTICODE_VERIFIER_TELEMETRY_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let recovered = transient_adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: plan_params.clone(),
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: fixture.signed_bundle.clone(),
                        provenance_bundle: fixture.provenance_bundle.clone(),
                        compatibility_suite: fixture.compatibility_suite.clone(),
                        signer_key_commitment: fixture.signer_key_commitment.clone(),
                        rotation_anchor: None,
                        single_use_ticket: Some(make_secret_ticket(b"RETRY_TICKET_001")?),
                    },
                },
            )
            .await?;

        let non_win_err = non_windows_adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: plan_params.clone(),
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: fixture.signed_bundle.clone(),
                        provenance_bundle: fixture.provenance_bundle.clone(),
                        compatibility_suite: fixture.compatibility_suite.clone(),
                        signer_key_commitment: fixture.signer_key_commitment.clone(),
                        rotation_anchor: None,
                        single_use_ticket: Some(make_secret_ticket(b"NONWIN_TICKET_01")?),
                    },
                },
            )
            .await
            .err()
            .ok_or("expected non-windows error")?;

        let rev_err = revocation_adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: plan_params.clone(),
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: fixture.signed_bundle.clone(),
                        provenance_bundle: fixture.provenance_bundle.clone(),
                        compatibility_suite: fixture.compatibility_suite.clone(),
                        signer_key_commitment: fixture.signer_key_commitment.clone(),
                        rotation_anchor: None,
                        single_use_ticket: Some(make_secret_ticket(b"REVOC_TICKET_001")?),
                    },
                },
            )
            .await
            .err()
            .ok_or("expected revocation unavailable error")?;

        let deadline_err = deadline_adapter
            .verify_artifact(
                ArtifactVerifierPortParams { plan_params },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: fixture.signed_bundle,
                        provenance_bundle: fixture.provenance_bundle,
                        compatibility_suite: fixture.compatibility_suite,
                        signer_key_commitment: fixture.signer_key_commitment,
                        rotation_anchor: None,
                        single_use_ticket: Some(make_secret_ticket(b"DEADLN_TICKET_01")?),
                    },
                },
            )
            .await
            .err()
            .ok_or("expected deadline error")?;
        let captured = guard.finish();

        // Assert
        assert!(recovered.single_use_commit_receipt.is_some());
        assert_eq!(captured.spans.len(), 4);
        let serialized_telemetry = format!("{captured:?}");
        assert!(serialized_telemetry.contains("max_retry_attempts"));
        assert!(serialized_telemetry.contains("revocation_check_mode"));
        assert!(serialized_telemetry.contains("call_deadline_millis"));
        assert!(!serialized_telemetry.contains("RETRY_TICKET_001"));
        assert!(!serialized_telemetry.contains("DEADLN_TICKET_01"));
        assert!(!serialized_telemetry.contains("duration_ms"));
        assert!(!serialized_telemetry.contains("elapsed_ms"));
        for (err, expected_failure) in [
            (
                non_win_err,
                AuthenticodeVerifierFailure::HostPlatformNotWindows,
            ),
            (
                rev_err,
                AuthenticodeVerifierFailure::RevocationCheckUnavailable {
                    os_error_code: 0x8009_2013,
                },
            ),
            (
                deadline_err,
                AuthenticodeVerifierFailure::VerificationDeadlineExceeded {
                    deadline_millis: 500,
                },
            ),
        ] {
            assert_eq!(
                err.disposition(),
                ArtifactVerifierDisposition::PreEffectFailure
            );
            assert_eq!(
                err.recovery_action(),
                ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
            );
            assert_eq!(
                err.downcast_member_source_ref::<AuthenticodeVerifierError>()
                    .map(AuthenticodeVerifierError::failure),
                Some(&expected_failure)
            );
            assert!(err.into_unconsumed_single_use_ticket().is_some());
        }
        Ok(())
    })
}
