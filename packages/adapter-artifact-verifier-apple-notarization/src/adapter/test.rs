//! Unit tests covering adapter construction, inspection, secret-free `Debug`, pre-decode acceptance refusals, receipt-decode refusal mapping, and shared async/fixture helpers for [`super`].

use std::collections::BTreeMap;
use std::future::Future;

use artifact_verifier_port::acceptance::ArtifactVerifierCompositionRefusal;
use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleView, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierExecutionContext,
    ArtifactVerifierExecutionContextConstructorParams, ArtifactVerifierPlanParams,
    ArtifactVerifierPlanParamsConstructorParams, DowngradeComparisonPolicy, NativeArtifactRole,
    RotationAnchorRequirement, SignedArtifactBundle, SignedArtifactBundleConstructorParams,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleView, SignerKeyTrustRule,
    SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleSpec, SingleUseTicketRequirement,
};
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCauseRef, ArtifactVerifierRecoveryAction,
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
use ct_test_support::capture::{ArmCaptureParams, arm};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{APPLE_NOTARIZATION_TARGET_OS, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER};
use crate::error::{AppleNotarizationFailureDetail, AppleNotarizationVerifierError};
use crate::settings::{AppleNotarizationVerifierSettings, DEFAULT_TRUSTED_ROOT_ID};

use super::verify_checks::{decode_all_receipts, lift_local_error};
use super::{
    APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET, AppleNotarizationTestFixture,
    AppleNotarizationTestFixtureParams, AppleNotarizationVerifierAdapter,
    AppleNotarizationVerifierAdapterOverrides, AppleNotarizationVerifierAdapterParamsOverrides,
    AppleNotarizationVerifierConstructionDeps, AppleNotarizationVerifierConstructionDepsOverrides,
    AppleNotarizationVerifierConstructionFn, AppleNotarizationVerifierConstructionParams,
    AppleNotarizationVerifierConstructionParamsOverrides,
    AppleNotarizationVerifierConstructionPayloadOverrides, build_apple_notarization_test_fixture,
    build_apple_notarization_verifier_adapter, build_apple_notarization_verifier_adapter_instance,
    build_apple_notarization_verifier_adapter_params,
    build_apple_notarization_verifier_construction_deps,
    build_apple_notarization_verifier_construction_params,
    build_apple_notarization_verifier_construction_payload,
    mock_build_apple_notarization_verifier_adapter,
};

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) fn run_async<F: Future>(future: F) -> Result<F::Output, Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?;
    Ok(rt.block_on(future))
}

pub(super) fn default_release_version() -> Result<ArtifactReleaseVersion, Box<dyn std::error::Error>>
{
    Ok(ArtifactReleaseVersion::try_new(
        ArtifactReleaseVersionConstructorParams {
            major: 2,
            minor: 1,
            patch: 0,
            build_sequence: 10,
        },
    )?)
}

pub(super) fn default_execution_context()
-> Result<ArtifactVerifierExecutionContext, Box<dyn std::error::Error>> {
    let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })?;
    let input_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest {
            bytes: [0x33_u8; 64],
        },
    })?;
    Ok(ArtifactVerifierExecutionContext::try_new(
        ArtifactVerifierExecutionContextConstructorParams {
            idempotency_key,
            input_fingerprint,
        },
    )?)
}

pub(super) fn default_fixture_params()
-> Result<AppleNotarizationTestFixtureParams, Box<dyn std::error::Error>> {
    Ok(AppleNotarizationTestFixtureParams {
        target_os: ArtifactTargetOs::Macos,
        target_arch: ArtifactTargetArchitecture::Aarch64,
        artifact_role: NativeArtifactRole::StandaloneExecutable,
        update_channel: ArtifactUpdateChannel::Stable,
        release_version: default_release_version()?,
        artifact_bytes: b"macos-signed-binary-payload-v2".to_vec(),
        signer_scheme: SignatureSchemeId::EcdsaP256,
        signer_seed: [0x42_u8; 32],
        notary_seed: [0x77_u8; 32],
        trusted_root_id: DEFAULT_TRUSTED_ROOT_ID.to_owned(),
        cert_chain_depth: 2,
        hardened_runtime: true,
        ticket_version: 2,
        compatibility_suite_digest: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
        signed_at_unix_millis: 1_700_000_010_000,
        ticket_sequence: 7,
        signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        rotation_anchor_seed: None,
        single_use_ticket_form: None,
        single_use_ticket_bytes: None,
    })
}

pub(super) fn plan_for_fixture(
    fixture: &AppleNotarizationTestFixture,
    signer_rule: SignerKeyTrustRule,
    ticket_policy: SingleUseTicketRequirement,
    rotation_policy: RotationAnchorRequirement,
) -> Result<ArtifactVerifierPlanParams, Box<dyn std::error::Error>> {
    Ok(ArtifactVerifierPlanParams::try_new(
        ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Macos,
            target_arch: ArtifactTargetArchitecture::Aarch64,
            expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: rotation_policy,
            single_use_ticket_policy: ticket_policy,
            trusted_signers: BTreeMap::from([(fixture.signer_key_id, signer_rule)]),
            max_artifact_bytes: 8_388_608,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        },
    )?)
}

pub(super) fn active_rule() -> Result<SignerKeyTrustRule, Box<dyn std::error::Error>> {
    Ok(SignerKeyTrustRule::try_new(
        SignerKeyTrustRuleConstructorParams {
            spec: SignerKeyTrustRuleSpec::Active {
                valid_from_unix_millis: 1_700_000_000_000,
            },
        },
    )?)
}

pub(super) fn make_secret_ticket(
    raw: &[u8],
) -> Result<(SingleUseFormDescriptor, SingleUseWrapper), Box<dyn std::error::Error>> {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: raw.len(),
    };
    let form = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: raw.to_vec(),
    })?;
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: form,
        material: SingleUseMaterial::Secret(secret),
    })?;
    Ok((form, wrapper))
}

#[test]
fn construct_and_inspect_adapter_and_mocks() {
    // Covers: IC-02, XA-04, S30@v2, BRANCH-ADAPTER-CONSTRUCT-AND-INSPECT
    // Contract: AppleNotarizationVerifierAdapter constructs infallibly from validated AppleNotarizationMemberDeclaration, is Send+Sync+'static, exposes exact metadata, and renders secret-free Debug output alongside mock builders.
    // Arrange: validated AppleNotarizationMemberDeclaration and construction deps/params/payload from mock builders.
    // Act: construct via from_member_declaration, build_apple_notarization_verifier_adapter, and mock_build_apple_notarization_verifier_adapter; query accessors and format Debug.
    // Assert: all accessors match APPLE_NOTARIZATION_VERIFIER_IDENTIFIER, APPLE_NOTARIZATION_TARGET_OS, declaration, and settings; Debug omits backend internals; function pointer matches AppleNotarizationVerifierConstructionFn.
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<AppleNotarizationVerifierAdapter>();

    // Arrange
    let adapter_params = build_apple_notarization_verifier_adapter_params(
        AppleNotarizationVerifierAdapterParamsOverrides::default(),
    );
    let deps = build_apple_notarization_verifier_construction_deps(
        AppleNotarizationVerifierConstructionDepsOverrides::default(),
    );
    let params = build_apple_notarization_verifier_construction_params(
        AppleNotarizationVerifierConstructionParamsOverrides::default(),
    );
    let payload = build_apple_notarization_verifier_construction_payload(
        AppleNotarizationVerifierConstructionPayloadOverrides {
            member_declaration: Some(adapter_params.member_declaration.clone()),
        },
    );
    let prod_fn: AppleNotarizationVerifierConstructionFn =
        build_apple_notarization_verifier_adapter;
    let mock_fn: AppleNotarizationVerifierConstructionFn =
        mock_build_apple_notarization_verifier_adapter;

    // Act
    let direct = AppleNotarizationVerifierAdapter::from_member_declaration(adapter_params.clone());
    let built = prod_fn(&deps, params, payload.clone());
    let mocked = mock_fn(&deps, params, payload);
    let debug_text = format!("{built:?}");

    // Assert
    assert_eq!(deps, AppleNotarizationVerifierConstructionDeps::empty());
    assert_eq!(params, AppleNotarizationVerifierConstructionParams::empty());
    assert_eq!(direct.identifier(), APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
    assert_eq!(direct.target_os(), APPLE_NOTARIZATION_TARGET_OS);
    assert_eq!(
        direct.member_declaration(),
        &adapter_params.member_declaration
    );
    assert_eq!(
        built.declaration(),
        adapter_params.member_declaration.declaration()
    );
    assert_eq!(
        built.settings(),
        &AppleNotarizationVerifierSettings::shipped_defaults()
    );
    assert_eq!(mocked.identifier(), APPLE_NOTARIZATION_VERIFIER_IDENTIFIER);
    assert!(debug_text.contains("AppleNotarizationVerifierAdapter"));
    assert!(debug_text.contains("apple_notarization"));
    assert!(debug_text.contains("macos"));
}

#[test]
fn verify_refuses_unaccepted_slot_form_and_preserves_ticket() -> TestResult {
    // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-REFUSE-UNACCEPTED-SLOT-FORM
    // Contract: unaccepted SignedBundle form descriptor (SigstoreCosignBundle) is refused pre-decode with ReceiptFormRefusal, emits secret-free telemetry, and returns SingleUseWrapper unconsumed.
    // Arrange: operational adapter, macOS plan requiring VerificationSecret, and input carrying SigstoreCosignBundle + secret ticket containing "RAW_SLOT_SECRET!".
    // Act: arm ct_test_support::capture, invoke verify_artifact, finish capture, and inspect returned error and ticket.
    // Assert: returns ValueRefusal ReceiptFormRefusal on SignedBundle, recovers unconsumed ticket, and telemetry omits "RAW_SLOT_SECRET!".
    // Arrange
    let adapter = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides::default(),
    );
    let mut fx = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan = plan_for_fixture(
        &fx,
        active_rule()?,
        SingleUseTicketRequirement::RequireVerificationSecret,
        RotationAnchorRequirement::NotRequired,
    )?;
    let (ticket_form, ticket) = make_secret_ticket(b"RAW_SLOT_SECRET!")?;
    let wrong_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
        form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
        view: SignedArtifactBundleView {
            target_os: ArtifactTargetOs::Linux,
            target_arch: ArtifactTargetArchitecture::Aarch64,
            artifact_role: NativeArtifactRole::StandaloneExecutable,
            update_channel: ArtifactUpdateChannel::Stable,
            release_version: default_release_version()?,
            artifact_byte_length: 30,
            artifact_sha512_digest: fx.artifact_sha512_digest,
            signer_scheme: SignatureSchemeId::EcdsaP256,
            signer_key_commitment: *fx.signer_key_id.key_commitment(),
            signature_bundle_bytes: vec![0xAA_u8; 32],
        },
    })?;
    fx.input.signed_bundle = wrong_bundle;
    fx.input.single_use_ticket = Some(ticket);
    let guard = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });

    // Act
    let res = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams { plan_params: plan },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx.input,
        },
    ))?;
    let captured = guard.finish();

    // Assert
    let err = match res {
        Ok(_) => return Err("expected slot form refusal".into()),
        Err(e) => e,
    };
    assert_eq!(err.disposition(), ArtifactVerifierDisposition::ValueRefusal);
    assert_eq!(
        err.recovery_action(),
        ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
    );
    assert!(matches!(
        err.cause(),
        ArtifactVerifierErrorCauseRef::RefusalDetail(
            ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier: Some(v),
                slot_form: ArtifactVerifierSlotForm::SignedBundle {
                    received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                },
            }
        ) if *v == APPLE_NOTARIZATION_VERIFIER_IDENTIFIER
    ));
    let recovered = err.into_unconsumed_single_use_ticket();
    assert_eq!(recovered.map(|t| t.form_descriptor()), Some(ticket_form));
    assert_eq!(captured.spans.len(), 1);
    let serialized = format!("{captured:?}");
    assert!(!serialized.contains("RAW_SLOT_SECRET!"));
    assert!(captured.events.iter().any(|ev| {
        ev.field("refusal_detail") == Some("receipt_form")
            && ev.field("disposition") == Some("value_refusal")
    }));
    Ok(())
}

#[test]
fn verify_refuses_unaccepted_stage_policy_linux_os() -> TestResult {
    // Covers: IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-REFUSE-UNACCEPTED-STAGE-POLICY
    // Contract: Linux target OS plan is refused pre-decode as stage-level ArtifactVerifierCompositionRefusal member source with unconsumed ticket recovery.
    // Arrange: operational adapter, Linux plan requiring VerificationSecret, and fixture input carrying secret ticket.
    // Act: invoke verify_artifact with Linux target_os.
    // Assert: returns ValueRefusal whose downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>() is Some and preserves unconsumed ticket.
    // Arrange
    let adapter = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides::default(),
    );
    let mut fx = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (ticket_form, ticket) = make_secret_ticket(b"STAGE_POLICY_SEC")?;
    fx.input.single_use_ticket = Some(ticket);
    let linux_plan =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Linux,
            target_arch: ArtifactTargetArchitecture::Aarch64,
            expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
            single_use_ticket_policy: SingleUseTicketRequirement::RequireVerificationSecret,
            trusted_signers: BTreeMap::from([(fx.signer_key_id, active_rule()?)]),
            max_artifact_bytes: 8_388_608,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        })?;

    // Act
    let res = run_async(adapter.verify_artifact(
        ArtifactVerifierPortParams {
            plan_params: linux_plan,
        },
        ArtifactVerifierPortPayload {
            execution_context: default_execution_context()?,
            input: fx.input,
        },
    ))?;

    // Assert
    let err = match res {
        Ok(_) => return Err("expected stage policy refusal".into()),
        Err(e) => e,
    };
    assert_eq!(err.disposition(), ArtifactVerifierDisposition::ValueRefusal);
    assert!(
        err.downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>()
            .is_some()
    );
    assert_eq!(
        err.into_unconsumed_single_use_ticket()
            .map(|t| t.form_descriptor()),
        Some(ticket_form)
    );
    Ok(())
}

#[test]
fn verify_refuses_receipt_decode_and_preserves_ticket() -> TestResult {
    // Covers: SI-04@v2, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-REFUSE-RECEIPT-DECODE
    // Contract: receipt decode failures on SignedArtifactBundle or ArtifactProvenanceBundle map to DeclarationBoundary, emit a secret-free outcome event, and preserve any SingleUseWrapper ticket unconsumed via lift_local_error.
    // Arrange: valid fixture with a VerificationSecret ticket replaced by a TransparencyLogAttestation provenance wrapper and a second fixture replaced by a SigstoreCosignBundle signed bundle.
    // Act: invoke decode_all_receipts and lift_local_error while capturing telemetry via ct_test_support::capture.
    // Assert: both return DeclarationBoundary ValueRefusal with unconsumed ticket preserved and secret-free telemetry.
    // Arrange
    let mut fx_bundle = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_bundle = plan_for_fixture(
        &fx_bundle,
        active_rule()?,
        SingleUseTicketRequirement::RequireVerificationSecret,
        RotationAnchorRequirement::NotRequired,
    )?;
    let (ticket_form, ticket) = make_secret_ticket(b"DECODE_REF_SECR!")?;
    fx_bundle.input.signed_bundle =
        SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
            form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            view: SignedArtifactBundleView {
                target_os: ArtifactTargetOs::Macos,
                target_arch: ArtifactTargetArchitecture::Aarch64,
                artifact_role: NativeArtifactRole::StandaloneExecutable,
                update_channel: ArtifactUpdateChannel::Stable,
                release_version: default_release_version()?,
                artifact_byte_length: 30,
                artifact_sha512_digest: fx_bundle.artifact_sha512_digest,
                signer_scheme: SignatureSchemeId::EcdsaP256,
                signer_key_commitment: *fx_bundle.signer_key_id.key_commitment(),
                signature_bundle_bytes: vec![0xAA_u8; 32],
            },
        })?;
    fx_bundle.input.single_use_ticket = Some(ticket);

    let mut fx_prov = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let plan_prov = plan_for_fixture(
        &fx_prov,
        active_rule()?,
        SingleUseTicketRequirement::NotRequired,
        RotationAnchorRequirement::NotRequired,
    )?;
    fx_prov.input.provenance_bundle =
        ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
            form_descriptor: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
            view: ArtifactProvenanceBundleView {
                bundle_digest: fx_prov.bundle_digest,
                compatibility_suite_digest: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                signed_at_unix_millis: 1_700_000_010_000,
                transparency_or_ticket_sequence: 7,
                provenance_payload_bytes: b"{}".to_vec(),
            },
        })?;

    let guard = arm(ArmCaptureParams {
        targets: vec![APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET.to_owned()],
        max_records: 16,
    });

    // Act
    let detail_bundle = decode_all_receipts(&plan_bundle, &fx_bundle.input)
        .err()
        .ok_or("expected bundle receipt decode failure")?;
    let lifted = lift_local_error(detail_bundle, fx_bundle.input.single_use_ticket);
    let detail_prov = decode_all_receipts(&plan_prov, &fx_prov.input)
        .err()
        .ok_or("expected provenance receipt decode failure")?;
    let captured = guard.finish();

    // Assert
    assert_eq!(
        lifted.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert!(matches!(
        lifted
            .downcast_member_source_ref::<AppleNotarizationVerifierError>()
            .map(AppleNotarizationVerifierError::detail),
        Some(AppleNotarizationFailureDetail::DeclarationBoundary(_))
    ));
    assert!(matches!(
        detail_prov,
        AppleNotarizationFailureDetail::DeclarationBoundary(_)
    ));
    assert_eq!(
        lifted
            .into_unconsumed_single_use_ticket()
            .map(|t| t.form_descriptor()),
        Some(ticket_form)
    );
    let serialized = format!("{captured:?}");
    assert!(!serialized.contains("DECODE_REF_SECR!"));
    assert!(
        captured
            .events
            .iter()
            .any(|ev| ev.field("disposition") == Some("value_refusal"))
    );
    Ok(())
}
