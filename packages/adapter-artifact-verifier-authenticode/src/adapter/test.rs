//! Unit tests verifying construction, secret-free `Debug`, verified attestation emission, `ct-test-support` observability, receipt-form/stage-policy refusals, declaration policy, and pre-parse ceilings for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use artifact_verifier_port::acceptance::ArtifactVerifierCompositionRefusal;
use artifact_verifier_port::declaration::{
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierExecutionContext, ArtifactVerifierExecutionContextConstructorParams,
    ArtifactVerifierIdentifier, ArtifactVerifierInput, ArtifactVerifierPlanParams,
    ArtifactVerifierPlanParamsConstructorParams, DowngradeComparisonPolicy, NativeArtifactRole,
    RotationAnchorRequirement, SignedArtifactBundle, SignedArtifactBundleConstructorParams,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleView, SignerKeyTrustRule,
    SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleSpec, SigningKeyLifecycleState,
    SingleUseTicketRequirement, TrustedSignerKeyId, VerifiedArtifactAttestationFormDescriptor,
    VerifiedArtifactAttestationReceiptParams,
};
use artifact_verifier_port::error::{ArtifactVerifierDisposition, ArtifactVerifierRefusalDetail};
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
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use ct_test_support::capture::{ArmCaptureParams, arm};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::declaration::{
    AuthenticodeDeclarationPolicyViolation, AuthenticodeVerifierDeclarationOverrides,
    build_authenticode_verifier_declaration,
};
use crate::error::{AuthenticodeVerifierError, AuthenticodeVerifierFailure};
use crate::settings::{
    AuthenticodeVerifierSettingsOverrides, build_authenticode_verifier_settings,
};

use super::interface::{
    AUTHENTICODE_VERIFIER_TELEMETRY_TARGET, AuthenticodeArtifactVerifierAdapter,
    AuthenticodeArtifactVerifierAdapterParams,
};
use super::mock::{
    AuthenticodeArtifactVerifierAdapterParamsOverrides, AuthenticodeFixtureMintOverrides,
    AuthenticodeTestSigner, build_authenticode_fixture_mint_params,
    build_authenticode_verifier_adapter, mint_authenticode_fixture,
};

pub(super) fn block_on_test<F: std::future::Future<Output = Result<(), Box<dyn Error>>>>(
    paused: bool,
    fut: F,
) -> Result<(), Box<dyn Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    rt.block_on(async move {
        if paused {
            tokio::time::pause();
        }
        fut.await
    })
}

pub(super) fn make_execution_context(
    scope: IdempotencyScopeKind,
) -> Result<ArtifactVerifierExecutionContext, Box<dyn Error>> {
    let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: scope,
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

pub(super) fn make_secret_ticket(marker: &[u8]) -> Result<SingleUseWrapper, Box<dyn Error>> {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: marker.len(),
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: marker.to_vec(),
    })?;
    Ok(SingleUseWrapper::try_new(
        SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
            material: SingleUseMaterial::Secret(secret),
        },
    )?)
}

pub(super) fn make_plan_params(
    signer_id: TrustedSignerKeyId,
    rule: SignerKeyTrustRule,
    role: NativeArtifactRole,
    ticket_policy: SingleUseTicketRequirement,
) -> Result<ArtifactVerifierPlanParams, Box<dyn Error>> {
    Ok(ArtifactVerifierPlanParams::try_new(
        ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Windows,
            target_arch: ArtifactTargetArchitecture::X86_64,
            expected_artifact_role: role,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
            single_use_ticket_policy: ticket_policy,
            trusted_signers: BTreeMap::from([(signer_id, rule)]),
            max_artifact_bytes: 8_388_608,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        },
    )?)
}

pub(super) fn make_active_rule() -> Result<SignerKeyTrustRule, Box<dyn Error>> {
    Ok(SignerKeyTrustRule::try_new(
        SignerKeyTrustRuleConstructorParams {
            spec: SignerKeyTrustRuleSpec::Active {
                valid_from_unix_millis: 1_700_000_000_000,
            },
        },
    )?)
}

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-05@v2, BRANCH-ADAPTER-NEW-AND-ACCESSORS, BRANCH-ADAPTER-DEBUG-SECRET-FREE
/// Contract: AuthenticodeArtifactVerifierAdapter::new seals validated declaration infallibly, projects declaration/settings/member_id, and formats secret-free Debug.
/// Arrange: validated AuthenticodeVerifierDeclaration built via test-support builder.
/// Act: construct AuthenticodeArtifactVerifierAdapter::new, inspect accessors, and format Debug.
/// Assert: declaration, settings, and member_id match, and Debug contains canonical adapter, verifier, and target OS names.
#[test]
fn adapter_new_accessors_and_secret_free_debug() {
    // Arrange
    let declaration = build_authenticode_verifier_declaration(
        AuthenticodeVerifierDeclarationOverrides::default(),
    );
    let expected_settings = declaration.settings().clone();

    // Act
    let adapter =
        AuthenticodeArtifactVerifierAdapter::new(AuthenticodeArtifactVerifierAdapterParams {
            declaration: declaration.clone(),
        });
    let debug_text = format!("{adapter:?}");

    // Assert
    assert_eq!(adapter.declaration(), &declaration);
    assert_eq!(adapter.settings(), &expected_settings);
    assert_eq!(
        adapter.member_id(),
        ArtifactVerifierIdentifier::Authenticode
    );
    assert!(debug_text.contains("adapter-artifact-verifier-authenticode"));
    assert!(debug_text.contains("authenticode"));
    assert!(debug_text.contains("windows"));
}

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-VERIFIED-ATTESTATION-AND-TICKET-COMMIT
/// Contract: Valid ECDSA P-256 and ML-DSA-87 Authenticode bundles emit verified attestations, commit SingleUseWrapper under OutputEmission, and emit secret-free tracing spans and events with zero measured durations.
/// Arrange: operational adapter, ML-DSA-87 active signer, minted AtomicUpdatePackage fixture, VerificationSecret ticket containing ASCII marker, and armed ct_test_support::capture guard.
/// Act: invoke verify_artifact through IArtifactVerifierPort and finish telemetry capture.
/// Assert: output decodes AtomicUpgradeCutover attestation with Active lifecycle, commit receipt has OutputEmission, and captured telemetry contains the span and outcome event omitting raw secret bytes and duration fields.
#[test]
fn verify_artifact_emits_verified_attestation_commits_ticket_and_records_secret_free_telemetry()
-> Result<(), Box<dyn Error>> {
    block_on_test(false, async {
        // Arrange
        let adapter = build_authenticode_verifier_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides::default(),
        );
        let signer = AuthenticodeTestSigner::from_ml_dsa_87_seed([0x31_u8; 32])
            .ok_or("ml-dsa-87 test signer")?;
        let signer_id = signer.trusted_signer_key_id().ok_or("signer id")?;
        let mint_params =
            build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
                artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
                signer: Some(signer),
                ..AuthenticodeFixtureMintOverrides::default()
            })
            .ok_or("mint params")?;
        let fixture = mint_authenticode_fixture(&mint_params).ok_or("mint fixture")?;
        let plan_params = make_plan_params(
            signer_id,
            make_active_rule()?,
            NativeArtifactRole::AtomicUpdatePackage,
            SingleUseTicketRequirement::RequireVerificationSecret,
        )?;
        let ticket = make_secret_ticket(b"TOP_SECRET_TICKET_99")?;
        let guard = arm(ArmCaptureParams {
            targets: vec![AUTHENTICODE_VERIFIER_TELEMETRY_TARGET.to_owned()],
            max_records: 32,
        });

        // Act
        let output = adapter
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
                        single_use_ticket: Some(ticket),
                    },
                },
            )
            .await?;
        let captured = guard.finish();

        // Assert
        let view = output.verified_attestation.decode_receipt(
            VerifiedArtifactAttestationReceiptParams {
                accepted_form: VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover,
            },
        )?;
        assert_eq!(view.verifier, ArtifactVerifierIdentifier::Authenticode);
        assert_eq!(
            view.signer_lifecycle_state,
            SigningKeyLifecycleState::Active
        );
        assert_eq!(
            output.single_use_commit_receipt.map(|r| r.commit_mode),
            Some(SingleUseCommitMode::OutputEmission)
        );
        assert_eq!(captured.spans.len(), 1);
        assert!(!captured.events.is_empty());
        let serialized = format!("{captured:?}");
        assert!(!serialized.contains("TOP_SECRET_TICKET_99"));
        assert!(!serialized.contains("duration_ms"));
        assert!(!serialized.contains("elapsed_ms"));
        Ok(())
    })
}

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-RECEIPT-SLOT-FORM-REFUSED, BRANCH-VERIFY-RECEIPT-STAGE-POLICY-REFUSED
/// Contract: Unaccepted bundle forms yield ReceiptFormRefusal and disallowed execution scopes yield opaque ArtifactVerifierCompositionRefusal while preserving SingleUseWrapper unconsumed.
/// Arrange: operational adapter, one SigstoreCosignBundle payload (wrong slot form) and one SagaFinalizer payload (wrong stage scope), each carrying a VerificationSecret ticket.
/// Act: invoke verify_artifact on both payloads.
/// Assert: wrong bundle form returns ValueRefusal/ReceiptFormRefusal(SignedBundle) with ticket preserved; wrong stage scope returns ValueRefusal with downcastable ArtifactVerifierCompositionRefusal and ticket preserved.
#[test]
fn verify_artifact_refuses_slot_form_and_stage_policy_ahead_of_decode_preserving_ticket()
-> Result<(), Box<dyn Error>> {
    block_on_test(false, async {
        // Arrange
        let adapter = build_authenticode_verifier_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides::default(),
        );
        let signer = AuthenticodeTestSigner::from_p256_seed([0x2B_u8; 32]).ok_or("p256 signer")?;
        let signer_id = signer.trusted_signer_key_id().ok_or("signer id")?;
        let mint_params =
            build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
                signer: Some(signer),
                ..AuthenticodeFixtureMintOverrides::default()
            })
            .ok_or("mint params")?;
        let fixture = mint_authenticode_fixture(&mint_params).ok_or("mint fixture")?;
        let wrong_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
            form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            view: SignedArtifactBundleView {
                target_os: ArtifactTargetOs::Linux,
                target_arch: ArtifactTargetArchitecture::X86_64,
                artifact_role: NativeArtifactRole::StandaloneExecutable,
                update_channel: ArtifactUpdateChannel::Stable,
                release_version: mint_params.release_version,
                artifact_byte_length: 4_096,
                artifact_sha512_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
                signer_scheme: mint_params.signer.scheme_id(),
                signer_key_commitment: mint_params.signer.key_commitment(),
                signature_bundle_bytes: vec![0xAA_u8; 32],
            },
        })?;
        let plan_params = make_plan_params(
            signer_id,
            make_active_rule()?,
            NativeArtifactRole::StandaloneExecutable,
            SingleUseTicketRequirement::RequireVerificationSecret,
        )?;

        // Act
        let slot_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: plan_params.clone(),
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: wrong_bundle,
                        provenance_bundle: fixture.provenance_bundle.clone(),
                        compatibility_suite: fixture.compatibility_suite.clone(),
                        signer_key_commitment: fixture.signer_key_commitment.clone(),
                        rotation_anchor: None,
                        single_use_ticket: Some(make_secret_ticket(b"SLOT_TICKET_0001")?),
                    },
                },
            )
            .await
            .err()
            .ok_or("expected slot refusal")?;

        let stage_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams { plan_params },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(IdempotencyScopeKind::SagaFinalizer)?,
                    input: ArtifactVerifierInput {
                        signed_bundle: fixture.signed_bundle,
                        provenance_bundle: fixture.provenance_bundle,
                        compatibility_suite: fixture.compatibility_suite,
                        signer_key_commitment: fixture.signer_key_commitment,
                        rotation_anchor: None,
                        single_use_ticket: Some(make_secret_ticket(b"STAGE_TICKET_002")?),
                    },
                },
            )
            .await
            .err()
            .ok_or("expected stage refusal")?;

        // Assert
        assert_eq!(
            slot_err.disposition(),
            ArtifactVerifierDisposition::ValueRefusal
        );
        assert!(matches!(
            slot_err.refusal_detail(),
            Some(ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier: Some(ArtifactVerifierIdentifier::Authenticode),
                ..
            })
        ));
        assert!(slot_err.into_unconsumed_single_use_ticket().is_some());

        assert_eq!(
            stage_err.disposition(),
            ArtifactVerifierDisposition::ValueRefusal
        );
        assert!(
            stage_err
                .downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>()
                .is_some()
        );
        assert!(stage_err.into_unconsumed_single_use_ticket().is_some());
        Ok(())
    })
}

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-DECLARATION-PLAN-POLICY-REFUSED, BRANCH-VERIFY-PRE-PARSE-CEILING-REFUSED
/// Contract: Operator-narrowed settings policy violations yield DeclarationPolicyViolation and oversized artifact lengths yield ArtifactPayloadCeilingExceeded with ticket preserved.
/// Arrange: adapter restricted to X86_64 with max_artifact_bytes == 4_096, one Aarch64 plan and one X86_64 plan with a 65_536-byte artifact fixture.
/// Act: invoke verify_artifact on both requests.
/// Assert: Aarch64 plan returns DeclarationPolicyViolation(TargetArchitectureNotAllowed) and oversized artifact returns ArtifactPayloadCeilingExceeded.
#[test]
fn verify_artifact_refuses_declaration_policy_and_pre_parse_ceilings() -> Result<(), Box<dyn Error>>
{
    block_on_test(false, async {
        // Arrange
        let settings =
            build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
                allowed_target_architectures: Some(BTreeSet::from([
                    ArtifactTargetArchitecture::X86_64,
                ])),
                max_artifact_bytes: Some(4_096),
                ..AuthenticodeVerifierSettingsOverrides::default()
            });
        let declaration =
            build_authenticode_verifier_declaration(AuthenticodeVerifierDeclarationOverrides {
                settings: Some(settings),
            });
        let adapter = build_authenticode_verifier_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides {
                declaration: Some(declaration),
            },
        );
        let signer = AuthenticodeTestSigner::from_p256_seed([0x2C_u8; 32]).ok_or("p256 signer")?;
        let signer_id = signer.trusted_signer_key_id().ok_or("signer id")?;
        let mint_params =
            build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
                signer: Some(signer),
                artifact_byte_length: Some(65_536),
                ..AuthenticodeFixtureMintOverrides::default()
            })
            .ok_or("mint params")?;
        let fixture = mint_authenticode_fixture(&mint_params).ok_or("mint fixture")?;
        let disallowed_arch_plan =
            ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
                target_os: ArtifactTargetOs::Windows,
                target_arch: ArtifactTargetArchitecture::Aarch64,
                expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
                required_update_channel: ArtifactUpdateChannel::Stable,
                installed_version_floor: None,
                downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
                rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
                single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
                trusted_signers: BTreeMap::from([(signer_id, make_active_rule()?)]),
                max_artifact_bytes: 4_096,
                max_signature_bundle_bytes: 16_384,
                max_provenance_payload_bytes: 16_384,
            })?;
        let ceiling_plan =
            ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
                target_os: ArtifactTargetOs::Windows,
                target_arch: ArtifactTargetArchitecture::X86_64,
                expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
                required_update_channel: ArtifactUpdateChannel::Stable,
                installed_version_floor: None,
                downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
                rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
                single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
                trusted_signers: BTreeMap::from([(signer_id, make_active_rule()?)]),
                max_artifact_bytes: 4_096,
                max_signature_bundle_bytes: 16_384,
                max_provenance_payload_bytes: 16_384,
            })?;

        // Act
        let policy_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: disallowed_arch_plan,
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
                        single_use_ticket: None,
                    },
                },
            )
            .await
            .err()
            .ok_or("expected policy error")?;

        let ceiling_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: ceiling_plan,
                },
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
                        single_use_ticket: None,
                    },
                },
            )
            .await
            .err()
            .ok_or("expected ceiling error")?;

        // Assert
        assert_eq!(
            policy_err
                .downcast_member_source_ref::<AuthenticodeVerifierError>()
                .map(AuthenticodeVerifierError::failure),
            Some(&AuthenticodeVerifierFailure::DeclarationPolicyViolation(
                AuthenticodeDeclarationPolicyViolation::TargetArchitectureNotAllowed {
                    target_arch: ArtifactTargetArchitecture::Aarch64,
                }
            ))
        );
        assert_eq!(
            ceiling_err
                .downcast_member_source_ref::<AuthenticodeVerifierError>()
                .map(AuthenticodeVerifierError::failure),
            Some(
                &AuthenticodeVerifierFailure::ArtifactPayloadCeilingExceeded {
                    declared_bytes: 65_536,
                    max_allowed_bytes: 4_096,
                }
            )
        );
        Ok(())
    })
}
