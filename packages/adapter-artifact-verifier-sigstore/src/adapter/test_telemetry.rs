//! Telemetry instrumentation tests proving secret-free spans, structured outcome/ceiling/deadline events, and zero measured durations through `ct_test_support::capture` (`RO-04`, `RO-05@v2`).

use std::pin::Pin;
use std::task::{Context, Waker};
use std::time::Duration;

use artifact_verifier_port::declaration::SingleUseTicketRequirement;
use artifact_verifier_port::port::{
    ArtifactVerifierPortParams, ArtifactVerifierPortPayload, IArtifactVerifierPort,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use ct_test_support::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclaration, ValidatedSigstoreDeclarationParams,
};
use crate::settings::{
    SigstoreVerifierSettingsConstructorParamsOverrides, build_sigstore_verifier_settings,
};

use super::interface::{
    SIGSTORE_VERIFIER_TELEMETRY_TARGET, SigstoreArtifactVerifierAdapter,
    SigstoreArtifactVerifierAdapterParams,
};
use super::mock::{
    SigstoreArtifactVerifierAdapterParamsOverrides, SigstoreFixtureParamsOverrides,
    build_sigstore_artifact_verifier_adapter, build_sigstore_fixture_params,
    build_sigstore_verification_fixture,
};

use super::test::run_async;

const SECRET_MARKER: &str = "SECRET_TELEM_99!";

fn make_marked_ticket() -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: SECRET_MARKER.len(),
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: SECRET_MARKER.as_bytes().to_vec(),
    })?;
    Ok(SingleUseWrapper::try_new(
        SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
            material: SingleUseMaterial::Secret(secret),
        },
    )?)
}

#[test]
fn telemetry_captures_verified_span_and_event_without_secrets_or_durations()
-> Result<(), Box<dyn std::error::Error>> {
    // Covers: RO-04, RO-05@v2, BRANCH-VERIFY-ATTESTATION-VERIFIED-AND-EMITTED
    // Contract: verified invocation emits a secret-free sigstore_verify_artifact span and verified event on SIGSTORE_VERIFIER_TELEMETRY_TARGET with zero duration fields.
    // Arrange: armed ct_test_support::capture targeting SIGSTORE_VERIFIER_TELEMETRY_TARGET, Sigstore adapter, and valid fixture with marked VerificationSecret ticket.
    // Act: run verify_artifact to completion and finish the capture guard.
    // Assert: one span and one verified event linked to parent_span_id are recorded, SECRET_MARKER is absent, and no duration/elapsed field is emitted.

    // Arrange
    let adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            single_use_ticket: Some(Some(make_marked_ticket()?)),
            ..Default::default()
        },
    ))?;
    let guard = arm(ArmCaptureParams {
        targets: vec![SIGSTORE_VERIFIER_TELEMETRY_TARGET.to_owned()],
        max_records: 16,
    });

    // Act
    let _output = run_async(
        false,
        adapter.verify_artifact(
            ArtifactVerifierPortParams {
                plan_params: fixture.plan_params,
            },
            ArtifactVerifierPortPayload {
                execution_context: fixture.execution_context,
                input: fixture.input,
            },
        ),
    )??;
    let captured = guard.finish();

    // Assert
    assert_eq!(captured.spans.len(), 1);
    let span = &captured.spans[0];
    assert_eq!(span.target, SIGSTORE_VERIFIER_TELEMETRY_TARGET);
    assert_eq!(span.name, "sigstore_verify_artifact");
    assert_eq!(
        span.field("verifier"),
        Some(SIGSTORE_VERIFIER_IDENTIFIER.name())
    );
    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.target, SIGSTORE_VERIFIER_TELEMETRY_TARGET);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(event.field("outcome"), Some("verified"));
    for (k, v) in span.fields.iter().chain(event.fields.iter()) {
        assert!(!v.contains(SECRET_MARKER));
        assert!(!k.contains("duration"));
        assert!(!k.contains("elapsed"));
    }
    Ok(())
}

#[test]
fn telemetry_captures_deadline_setting_event_without_durations()
-> Result<(), Box<dyn std::error::Error>> {
    // Covers: RO-04, RO-05@v2, BRANCH-VERIFY-REFUSE-DEADLINE-EXCEEDED
    // Contract: deadline expiration emits a structured event naming call_deadline_millis with zero duration fields and zero secret bytes.
    // Arrange: armed ct_test_support::capture, Sigstore adapter with call_deadline_millis = 100, and valid fixture with marked ticket under paused virtual time.
    // Act: poll future once, advance paused clock by 101 ms, await error, and finish capture guard.
    // Assert: captured event links to span, names setting = "call_deadline_millis", omits SECRET_MARKER, and carries zero duration fields.

    // Arrange
    let settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            call_deadline_millis: Some(100_u64),
            retry_initial_backoff_millis: Some(50_u64),
            retry_max_backoff_millis: Some(100_u64),
            ..Default::default()
        });
    let adapter =
        SigstoreArtifactVerifierAdapter::from_validated(SigstoreArtifactVerifierAdapterParams {
            declaration: SigstoreVerifierDeclaration::from_validated(
                ValidatedSigstoreDeclarationParams { settings },
            ),
        });
    let fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            single_use_ticket: Some(Some(make_marked_ticket()?)),
            ..Default::default()
        },
    ))?;
    let guard = arm(ArmCaptureParams {
        targets: vec![SIGSTORE_VERIFIER_TELEMETRY_TARGET.to_owned()],
        max_records: 16,
    });

    // Act
    let _err = run_async(true, async move {
        let mut fut = adapter.verify_artifact(
            ArtifactVerifierPortParams {
                plan_params: fixture.plan_params,
            },
            ArtifactVerifierPortPayload {
                execution_context: fixture.execution_context,
                input: fixture.input,
            },
        );
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::as_mut(&mut fut).poll(&mut cx);
        tokio::time::advance(Duration::from_millis(101)).await;
        fut.await
    })?
    .err()
    .ok_or("expected deadline refusal")?;
    let captured = guard.finish();

    // Assert
    assert_eq!(captured.spans.len(), 1);
    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.parent_span_id, Some(captured.spans[0].id));
    assert_eq!(event.field("setting"), Some("call_deadline_millis"));
    assert_eq!(event.field("disposition"), Some("pre_effect_failure"));
    for (k, v) in captured.spans[0].fields.iter().chain(event.fields.iter()) {
        assert!(!v.contains(SECRET_MARKER));
        assert!(!k.contains("duration"));
        assert!(!k.contains("elapsed"));
    }
    Ok(())
}
