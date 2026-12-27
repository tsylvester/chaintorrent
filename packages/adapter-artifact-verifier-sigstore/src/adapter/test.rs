//! Unit tests covering construction, pre-decode acceptance, settings/plan bounds, and deterministic deadline enforcement for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use artifact_verifier_port::acceptance::ArtifactVerifierCompositionRefusal;
use artifact_verifier_port::declaration::{
    ArtifactTargetOs, ArtifactVerifierExecutionContext,
    ArtifactVerifierExecutionContextConstructorParams,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleFormDescriptor,
    SingleUseTicketRequirement, build_signed_artifact_bundle,
};
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
    ArtifactVerifierRefusalDetail, ArtifactVerifierSlotForm,
};
use artifact_verifier_port::port::{
    ArtifactVerifierPortParams, ArtifactVerifierPortPayload, IArtifactVerifierPort,
};
use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};

use crate::declaration::{
    SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclaration, ValidatedSigstoreDeclarationParams,
};
use crate::error::{SigstoreVerifierError, SigstoreVerifierErrorKind, SigstoreVerifierErrorParams};
use crate::settings::{
    SigstoreVerifierSettingsConstructorParamsOverrides, build_sigstore_verifier_settings,
};

use super::construct_sigstore_artifact_verifier_adapter;
use super::interface::{
    ConstructSigstoreArtifactVerifierAdapterFn, SigstoreAdapterConstructionDeps,
    SigstoreAdapterConstructionParams, SigstoreAdapterConstructionPayload,
    SigstoreArtifactVerifierAdapter, SigstoreArtifactVerifierAdapterParams,
};
use super::mock::{
    SigstoreAdapterConstructionDepsOverrides, SigstoreAdapterConstructionParamsOverrides,
    SigstoreAdapterConstructionPayloadOverrides, SigstoreArtifactVerifierAdapterParamsOverrides,
    SigstoreFixtureParamsOverrides, build_sigstore_adapter_construction_deps,
    build_sigstore_adapter_construction_params, build_sigstore_adapter_construction_payload,
    build_sigstore_artifact_verifier_adapter, build_sigstore_fixture_params,
    build_sigstore_verification_fixture, mock_construct_sigstore_artifact_verifier_adapter,
};

pub(super) fn run_async<F>(
    start_paused: bool,
    fut: F,
) -> Result<F::Output, Box<dyn std::error::Error>>
where
    F: Future,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(start_paused)
        .build()?;
    Ok(runtime.block_on(fut))
}

pub(super) fn make_secret_ticket() -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: b"SIGSTORE_TEST_TK".to_vec(),
    })?;
    let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(secret),
    })?;
    Ok(ticket)
}

#[test]
fn construct_adapter_accessors_debug_and_register() {
    // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-CONSTRUCT-ADAPTER-AND-REGISTER
    // Contract: from_validated and construct_sigstore_artifact_verifier_adapter seal declaration into immutable state, format secret-free Debug, and wire RegisteredArtifactVerifierMember.
    // Arrange: validated SigstoreVerifierDeclaration, four-slot construction inputs, and function pointer bindings.
    // Act: construct via from_validated, construct_sigstore_artifact_verifier_adapter, and mock_construct_sigstore_artifact_verifier_adapter, inspect accessors and Debug, and call into_registered_member.
    // Assert: identifier is Sigstore, Debug carries identifier and trusted_root_id, and RegisteredArtifactVerifierMember binds Sigstore.

    // Arrange
    let ctor_fn: ConstructSigstoreArtifactVerifierAdapterFn =
        construct_sigstore_artifact_verifier_adapter;
    let mock_fn: ConstructSigstoreArtifactVerifierAdapterFn =
        mock_construct_sigstore_artifact_verifier_adapter;
    let deps: SigstoreAdapterConstructionDeps = build_sigstore_adapter_construction_deps(
        SigstoreAdapterConstructionDepsOverrides::default(),
    );
    let params: SigstoreAdapterConstructionParams = build_sigstore_adapter_construction_params(
        SigstoreAdapterConstructionParamsOverrides::default(),
    );
    let payload: SigstoreAdapterConstructionPayload = build_sigstore_adapter_construction_payload(
        SigstoreAdapterConstructionPayloadOverrides::default(),
    );
    let expected_declaration = payload.declaration.clone();

    // Act
    let adapter = ctor_fn(&deps, params, payload);
    let mocked = mock_fn(
        &deps,
        params,
        SigstoreAdapterConstructionPayload {
            declaration: expected_declaration.clone(),
        },
    );
    let rendered = format!("{adapter:?}");
    let sig_decl = adapter.sigstore_declaration().clone();
    let av_decl = adapter.artifact_verifier_declaration().clone();
    let settings = adapter.settings().clone();
    let id = adapter.identifier();
    let registered = adapter.into_registered_member();

    // Assert
    assert_eq!(id, SIGSTORE_VERIFIER_IDENTIFIER);
    assert_eq!(sig_decl, expected_declaration);
    assert_eq!(
        &av_decl,
        expected_declaration.artifact_verifier_declaration()
    );
    assert_eq!(&settings, expected_declaration.settings());
    assert!(rendered.contains(SIGSTORE_VERIFIER_IDENTIFIER.name()));
    assert!(rendered.contains(settings.trusted_root_id()));
    assert_eq!(registered.identifier(), SIGSTORE_VERIFIER_IDENTIFIER);
    assert_eq!(mocked.identifier(), SIGSTORE_VERIFIER_IDENTIFIER);
}

#[test]
fn verify_refuses_unaccepted_slot_form_and_preserves_ticket()
-> Result<(), Box<dyn std::error::Error>> {
    // Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-VERIFY-REFUSE-UNACCEPTED-SLOT-FORM
    // Contract: unaccepted SignedBundle form descriptor fails pre-decode with ReceiptFormRefusal and recovers SingleUseWrapper by move.
    // Arrange: Sigstore adapter, valid fixture mutated to carry AuthenticodeSignedBinary bundle form, and VerificationSecret ticket.
    // Act: call verify_artifact on the adapter.
    // Assert: error disposition is ValueRefusal, detail is ReceiptFormRefusal(SignedBundle), and ticket is recovered intact.

    // Arrange
    let adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let mut fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            single_use_ticket: Some(Some(make_secret_ticket()?)),
            ..Default::default()
        },
    ))?;
    fixture.input.signed_bundle =
        build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
            form_descriptor: Some(SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary),
            view: None,
        });

    // Act
    let err = run_async(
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
    )?
    .err()
    .ok_or("expected unaccepted slot form refusal")?;

    // Assert
    assert_eq!(err.disposition(), ArtifactVerifierDisposition::ValueRefusal);
    assert_eq!(
        err.refusal_detail(),
        Some(&ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
            verifier: Some(SIGSTORE_VERIFIER_IDENTIFIER),
            slot_form: ArtifactVerifierSlotForm::SignedBundle {
                received_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
            },
        })
    );
    let split = err.split_unconsumed_single_use_ticket();
    assert_eq!(
        split.unconsumed_single_use_ticket,
        Some(make_secret_ticket()?)
    );
    Ok(())
}

#[test]
fn verify_refuses_stage_policy_disallowed_scope_and_preserves_ticket()
-> Result<(), Box<dyn std::error::Error>> {
    // Covers: IC-02, XA-08@v2, S30@v2, BRANCH-VERIFY-REFUSE-STAGE-POLICY
    // Contract: pre-decode stage-level refusal (SagaFinalizer scope) preserves ArtifactVerifierCompositionRefusal member source and unconsumed ticket.
    // Arrange: Sigstore adapter and valid fixture carrying IdempotencyScopeKind::SagaFinalizer and a VerificationSecret ticket.
    // Act: call verify_artifact on the adapter.
    // Assert: error disposition is ValueRefusal, downcast recovers ArtifactVerifierCompositionRefusal with failed_slot == None, and ticket is recovered.

    // Arrange
    let adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let bad_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaFinalizer,
        correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_050_000,
    })?;
    let bad_ctx = ArtifactVerifierExecutionContext::try_new(
        ArtifactVerifierExecutionContextConstructorParams {
            idempotency_key: bad_key,
            input_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
                digest: KeyedDigest {
                    bytes: [0x33_u8; 64],
                },
            })?,
        },
    )?;
    let fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            execution_context: Some(bad_ctx),
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            single_use_ticket: Some(Some(make_secret_ticket()?)),
            ..Default::default()
        },
    ))?;

    // Act
    let err = run_async(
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
    )?
    .err()
    .ok_or("expected stage policy refusal")?;

    // Assert
    assert_eq!(err.disposition(), ArtifactVerifierDisposition::ValueRefusal);
    let downcast = err
        .downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>()
        .ok_or("expected ArtifactVerifierCompositionRefusal member source")?;
    assert_eq!(downcast.failed_slot(), None);
    assert_eq!(downcast.verifier(), SIGSTORE_VERIFIER_IDENTIFIER);
    let split = err.split_unconsumed_single_use_ticket();
    assert_eq!(
        split.unconsumed_single_use_ticket,
        Some(make_secret_ticket()?)
    );
    Ok(())
}

#[test]
fn verify_refuses_settings_excluded_target_os() -> Result<(), Box<dyn std::error::Error>> {
    // Covers: IC-02, XA-04, S30@v2, BRANCH-VERIFY-REFUSE-SETTINGS-TARGET-OS
    // Contract: operator settings excluding Windows refuses Windows plan with exact UnsupportedTargetOs whole error and recovers ticket.
    // Arrange: Sigstore adapter admitting only Linux and a valid Windows fixture carrying a VerificationSecret ticket.
    // Act: call verify_artifact on the adapter.
    // Assert: whole error equals SigstoreVerifierError(UnsupportedTargetOs { target_os: Windows }) lifted with unconsumed ticket.

    // Arrange
    let settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            allowed_target_oses: Some(BTreeSet::from([ArtifactTargetOs::Linux])),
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
            target_os: Some(ArtifactTargetOs::Windows),
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            single_use_ticket: Some(Some(make_secret_ticket()?)),
            ..Default::default()
        },
    ))?;

    // Act
    let err = run_async(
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
    )?
    .err()
    .ok_or("expected settings target OS refusal")?;

    // Assert
    let expected: ArtifactVerifierError =
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::UnsupportedTargetOs {
                target_os: ArtifactTargetOs::Windows,
            },
            unconsumed_single_use_ticket: Some(make_secret_ticket()?),
        })
        .into();
    assert_eq!(err, expected);
    assert_eq!(
        err.recovery_action(),
        ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
    );
    Ok(())
}

#[test]
fn verify_refuses_plan_bounds_exceeded() -> Result<(), Box<dyn std::error::Error>> {
    // Covers: SI-04@v2, XA-04, S30@v2, BRANCH-VERIFY-REFUSE-PLAN-BOUNDS-EXCEEDED
    // Contract: stage plan exceeding operator SigstoreVerifierSettings ceilings fails with PreEffectFailure PlanBoundsExceeded and recovers ticket.
    // Arrange: Sigstore adapter with max_artifact_bytes = 1_024 and fixture whose plan_params declares 512 MiB ceiling.
    // Act: call verify_artifact on the adapter.
    // Assert: whole error equals SigstoreVerifierError(PlanBoundsExceeded) lifted as PreEffectFailure with VerifyConfigurationAndRetry.

    // Arrange
    let settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            max_artifact_bytes: Some(1_024_u64),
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
            single_use_ticket: Some(Some(make_secret_ticket()?)),
            ..Default::default()
        },
    ))?;

    // Act
    let err = run_async(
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
    )?
    .err()
    .ok_or("expected plan bounds exceeded failure")?;

    // Assert
    let expected: ArtifactVerifierError =
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::PlanBoundsExceeded,
            unconsumed_single_use_ticket: Some(make_secret_ticket()?),
        })
        .into();
    assert_eq!(err, expected);
    assert_eq!(
        err.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        err.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    Ok(())
}

#[test]
fn verify_refuses_deadline_exceeded_deterministically() -> Result<(), Box<dyn std::error::Error>> {
    // Covers: XA-04, S30@v2, BRANCH-VERIFY-REFUSE-DEADLINE-EXCEEDED
    // Contract: elapsed tokio::time::timeout governed by call_deadline_millis returns PreEffectFailure VerificationDeadlineExceeded and recovers ticket.
    // Arrange: Sigstore adapter with call_deadline_millis = 100 and valid fixture with VerificationSecret ticket under paused virtual time.
    // Act: poll future once, advance paused clock by 101 ms, then await completion.
    // Assert: whole error equals SigstoreVerifierError(VerificationDeadlineExceeded { deadline_millis: 100 }) with unconsumed ticket recovered.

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
            single_use_ticket: Some(Some(make_secret_ticket()?)),
            ..Default::default()
        },
    ))?;

    // Act
    let err = run_async(true, async move {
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
        let first_poll = Pin::as_mut(&mut fut).poll(&mut cx);
        assert!(matches!(first_poll, Poll::Pending));
        tokio::time::advance(Duration::from_millis(101)).await;
        fut.await
    })?
    .err()
    .ok_or("expected verification deadline exceeded")?;

    // Assert
    let expected: ArtifactVerifierError =
        SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
            kind: SigstoreVerifierErrorKind::VerificationDeadlineExceeded {
                deadline_millis: 100_u64,
            },
            unconsumed_single_use_ticket: Some(make_secret_ticket()?),
        })
        .into();
    assert_eq!(err, expected);
    assert_eq!(
        err.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    Ok(())
}
