//! Upstream `artifact-verifier-port` producer-contract, consumer-contract, and port-contract verification tests for [`super`] (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`).

use std::collections::BTreeMap;
use std::sync::Arc;

use artifact_verifier_port::call::{
    ArtifactVerifierAcceptedContractCase, ArtifactVerifierCallDeps,
    ArtifactVerifierConsumerContractDeps, ArtifactVerifierConsumerContractParams,
    ArtifactVerifierConsumerContractPayload, ArtifactVerifierProducerContractDeps,
    ArtifactVerifierProducerContractParams, ArtifactVerifierProducerContractPayload,
    ArtifactVerifierUnacceptedFormContractCase, ArtifactVerifierValueRefusalContractCase,
    RegisteredArtifactVerifierMember, RegisteredArtifactVerifierMemberParams,
    SingleArtifactVerifierMemberDepsParams, run_artifact_verifier_consumer_contract,
    run_artifact_verifier_producer_contract,
};
use artifact_verifier_port::declaration::{
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel, ArtifactVerifierInputSlot,
    ArtifactVerifierPlanParams, ArtifactVerifierPlanParamsConstructorParams,
    DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement, SignedArtifactBundle,
    SignedArtifactBundleConstructorParams, SignedArtifactBundleFormDescriptor,
    SignedArtifactBundleView, SignerKeyTrustRule, SignerKeyTrustRuleConstructorParams,
    SignerKeyTrustRuleSpec, SingleUseTicketRequirement, TrustedSignerKeyId,
    TrustedSignerKeyIdConstructorParams,
};
use artifact_verifier_port::port::IArtifactVerifierPort;
use artifact_verifier_port::port_substitute::{
    ArtifactVerifierKeyReplayContractCase, ArtifactVerifierPortContractDeps,
    ArtifactVerifierPortContractParams, ArtifactVerifierPortContractPayload,
    ArtifactVerifierPreEffectFailureContractCase, KeyFingerprintTrackingExpectation,
    run_artifact_verifier_port_contract,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{
    APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
};
use crate::error::SecurityFrameworkFailureReason;

use super::test::{
    TestResult, active_rule, default_execution_context, default_fixture_params,
    default_release_version, make_secret_ticket, plan_for_fixture, run_async,
};
use super::{
    AppleNotarizationTestBackendMode, AppleNotarizationVerifierAdapterOverrides,
    build_apple_notarization_test_fixture, build_apple_notarization_verifier_adapter_instance,
};

fn build_operational_call_deps() -> ArtifactVerifierCallDeps {
    let adapter = build_apple_notarization_verifier_adapter_instance(
        AppleNotarizationVerifierAdapterOverrides::default(),
    );
    let declaration = adapter.declaration().clone();
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(adapter);
    ArtifactVerifierCallDeps::from_single_member(SingleArtifactVerifierMemberDepsParams {
        member: RegisteredArtifactVerifierMember::new(RegisteredArtifactVerifierMemberParams {
            declaration,
            port,
        }),
    })
}

fn build_pre_effect_failure_call_deps() -> ArtifactVerifierCallDeps {
    let adapter = build_apple_notarization_verifier_adapter_instance(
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
    let declaration = adapter.declaration().clone();
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(adapter);
    ArtifactVerifierCallDeps::from_single_member(SingleArtifactVerifierMemberDepsParams {
        member: RegisteredArtifactVerifierMember::new(RegisteredArtifactVerifierMemberParams {
            declaration,
            port,
        }),
    })
}

fn make_accepted_case(
    scheme: SignatureSchemeId,
    with_ticket: bool,
) -> Result<ArtifactVerifierAcceptedContractCase, Box<dyn std::error::Error>> {
    let mut params = default_fixture_params()?;
    params.signer_scheme = scheme;
    params.signer_commitment_form = match scheme {
        SignatureSchemeId::MlDsa87 => {
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
        }
        SignatureSchemeId::EcdsaP256
        | SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP384 => HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
    };
    let mut fx = build_apple_notarization_test_fixture(params)?;
    let ticket_policy = if with_ticket {
        let (_form, ticket) = make_secret_ticket(b"CONTRACT_SECRET!")?;
        fx.input.single_use_ticket = Some(ticket);
        SingleUseTicketRequirement::RequireVerificationSecret
    } else {
        SingleUseTicketRequirement::NotRequired
    };
    let plan_params = plan_for_fixture(
        &fx,
        active_rule()?,
        ticket_policy,
        RotationAnchorRequirement::NotRequired,
    )?;
    Ok(ArtifactVerifierAcceptedContractCase {
        plan_params,
        execution_context: default_execution_context()?,
        input: fx.input,
    })
}

fn make_consumer_payload()
-> Result<ArtifactVerifierConsumerContractPayload, Box<dyn std::error::Error>> {
    let accepted_cases = vec![
        make_accepted_case(SignatureSchemeId::EcdsaP256, true)?,
        make_accepted_case(SignatureSchemeId::MlDsa87, false)?,
    ];

    // Unaccepted form case: SigstoreCosignBundle on AppleNotarization
    let mut fx_unacc = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (_tf_u, t_u) = make_secret_ticket(b"UNACC_TICKET_SEC")?;
    fx_unacc.input.single_use_ticket = Some(t_u);
    let plan_unacc = plan_for_fixture(
        &fx_unacc,
        active_rule()?,
        SingleUseTicketRequirement::RequireVerificationSecret,
        RotationAnchorRequirement::NotRequired,
    )?;
    fx_unacc.input.signed_bundle =
        SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
            form_descriptor: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            view: SignedArtifactBundleView {
                target_os: ArtifactTargetOs::Linux,
                target_arch: ArtifactTargetArchitecture::Aarch64,
                artifact_role: NativeArtifactRole::StandaloneExecutable,
                update_channel: ArtifactUpdateChannel::Stable,
                release_version: default_release_version()?,
                artifact_byte_length: 30,
                artifact_sha512_digest: fx_unacc.artifact_sha512_digest,
                signer_scheme: SignatureSchemeId::EcdsaP256,
                signer_key_commitment: *fx_unacc.signer_key_id.key_commitment(),
                signature_bundle_bytes: vec![0xAA_u8; 32],
            },
        })?;
    let unaccepted_form_cases = vec![ArtifactVerifierUnacceptedFormContractCase {
        plan_params: plan_unacc,
        execution_context: default_execution_context()?,
        input: fx_unacc.input,
        expected_offending_slot: Some(ArtifactVerifierInputSlot::SignedBundle),
    }];

    // Boundary refusal case: artifact_byte_length exceeds plan.max_artifact_bytes
    let mut fx_bound = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (_tf_b, t_b) = make_secret_ticket(b"BOUND_TICKET_SEC")?;
    fx_bound.input.single_use_ticket = Some(t_b);
    let plan_bound =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Macos,
            target_arch: ArtifactTargetArchitecture::Aarch64,
            expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
            single_use_ticket_policy: SingleUseTicketRequirement::RequireVerificationSecret,
            trusted_signers: BTreeMap::from([(fx_bound.signer_key_id, active_rule()?)]),
            max_artifact_bytes: 10,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        })?;
    let boundary_refusal_cases = vec![ArtifactVerifierValueRefusalContractCase {
        plan_params: plan_bound,
        execution_context: default_execution_context()?,
        input: fx_bound.input,
    }];

    // Malformed / invalid value case: corrupted signature_bundle_bytes
    let mut fx_mal = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (_tf_m, t_m) = make_secret_ticket(b"MALF_TICKET_SECR")?;
    fx_mal.input.single_use_ticket = Some(t_m);
    let plan_mal = plan_for_fixture(
        &fx_mal,
        active_rule()?,
        SingleUseTicketRequirement::RequireVerificationSecret,
        RotationAnchorRequirement::NotRequired,
    )?;
    fx_mal.input.signed_bundle =
        SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
            form_descriptor: APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM,
            view: SignedArtifactBundleView {
                target_os: ArtifactTargetOs::Macos,
                target_arch: ArtifactTargetArchitecture::Aarch64,
                artifact_role: NativeArtifactRole::StandaloneExecutable,
                update_channel: ArtifactUpdateChannel::Stable,
                release_version: default_release_version()?,
                artifact_byte_length: 30,
                artifact_sha512_digest: fx_mal.artifact_sha512_digest,
                signer_scheme: SignatureSchemeId::EcdsaP256,
                signer_key_commitment: *fx_mal.signer_key_id.key_commitment(),
                signature_bundle_bytes: b"corrupted-ticket-payload".to_vec(),
            },
        })?;
    let malformed_or_invalid_value_cases = vec![ArtifactVerifierValueRefusalContractCase {
        plan_params: plan_mal,
        execution_context: default_execution_context()?,
        input: fx_mal.input,
    }];

    Ok(ArtifactVerifierConsumerContractPayload {
        accepted_cases,
        unaccepted_form_cases,
        boundary_refusal_cases,
        malformed_or_invalid_value_cases,
    })
}

#[test]
fn passes_upstream_producer_and_consumer_contracts() -> TestResult {
    // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-VERIFY-EMIT-ATTESTATION-AND-COMMIT-TICKET, BRANCH-VERIFY-REFUSE-UNACCEPTED-SLOT-FORM, BRANCH-VERIFY-REFUSE-PRE-PARSE-CEILING, BRANCH-VERIFY-REFUSE-TICKET-SIGNATURE-OR-DIGEST
    // Contract: AppleNotarizationVerifierAdapter satisfies both run_artifact_verifier_producer_contract and run_artifact_verifier_consumer_contract from artifact_verifier_port::call.
    // Arrange: ArtifactVerifierCallDeps wiring AppleNotarizationVerifierAdapter, accepted EcdsaP256 and MlDsa87 cases, unaccepted form case, boundary refusal case, and malformed payload case.
    // Act: execute run_artifact_verifier_producer_contract and run_artifact_verifier_consumer_contract.
    // Assert: producer contract verifies 2 cases with 1 committed ticket, and consumer contract verifies all 4 groups with 3 recovered single-use tickets.
    // Arrange
    let call_deps = build_operational_call_deps();
    let producer_payload = ArtifactVerifierProducerContractPayload {
        cases: vec![
            make_accepted_case(SignatureSchemeId::EcdsaP256, true)?,
            make_accepted_case(SignatureSchemeId::MlDsa87, false)?,
        ],
    };
    let consumer_payload = make_consumer_payload()?;

    // Act
    let producer_summary = run_async(run_artifact_verifier_producer_contract(
        &ArtifactVerifierProducerContractDeps {
            call_deps: call_deps.clone(),
        },
        ArtifactVerifierProducerContractParams {
            verifier: APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
        },
        producer_payload,
    ))??;
    let consumer_summary = run_async(run_artifact_verifier_consumer_contract(
        &ArtifactVerifierConsumerContractDeps { call_deps },
        ArtifactVerifierConsumerContractParams {
            verifier: APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
        },
        consumer_payload,
    ))??;

    // Assert
    assert_eq!(producer_summary.verified_case_count, 2);
    assert_eq!(producer_summary.committed_single_use_ticket_count, 1);
    assert_eq!(consumer_summary.accepted_case_count, 2);
    assert_eq!(consumer_summary.unaccepted_form_case_count, 1);
    assert_eq!(consumer_summary.boundary_refusal_case_count, 1);
    assert_eq!(consumer_summary.malformed_or_invalid_case_count, 1);
    assert_eq!(consumer_summary.recovered_single_use_ticket_count, 3);
    Ok(())
}

#[test]
fn passes_upstream_port_contract_with_stateless_tracking() -> TestResult {
    // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-VERIFY-EMIT-ATTESTATION-AND-COMMIT-TICKET, BRANCH-VERIFY-REFUSE-SIGNER-LIFECYCLE-OR-ROTATION, BRANCH-VERIFY-REFUSE-TICKET-SIGNATURE-OR-DIGEST, BRANCH-VERIFY-REFUSE-HOST-SECURITY-FRAMEWORK
    // Contract: AppleNotarizationVerifierAdapter satisfies run_artifact_verifier_port_contract from artifact_verifier_port::port_substitute under KeyFingerprintTrackingExpectation::StatelessAcrossCalls.
    // Arrange: operational and permanent-failure ArtifactVerifierCallDeps, historical rotated key case, revoked signer case, forged artifact case, stateless key-replay pair, and outer-edge PreEffectFailure case.
    // Act: execute run_artifact_verifier_port_contract.
    // Assert: returns Ok with exact case counts across all 5 port-contract groups and recovers single-use tickets on every refusal/failure.
    // Arrange
    let deps = ArtifactVerifierPortContractDeps {
        call_deps: build_operational_call_deps(),
        pre_effect_failure_call_deps: build_pre_effect_failure_call_deps(),
    };
    let params = ArtifactVerifierPortContractParams {
        verifier: APPLE_NOTARIZATION_VERIFIER_IDENTIFIER,
        fingerprint_tracking: KeyFingerprintTrackingExpectation::StatelessAcrossCalls,
    };

    // Historical rotated key case
    let fx_hist = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let hist_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
        spec: SignerKeyTrustRuleSpec::RetiredHistorical {
            valid_from_unix_millis: 1_700_000_000_000,
            retired_at_unix_millis: 1_700_000_020_000,
        },
    })?;
    let historical_rotated_key_cases = vec![ArtifactVerifierAcceptedContractCase {
        plan_params: plan_for_fixture(
            &fx_hist,
            hist_rule,
            SingleUseTicketRequirement::NotRequired,
            RotationAnchorRequirement::NotRequired,
        )?,
        execution_context: default_execution_context()?,
        input: fx_hist.input,
    }];

    // Revoked signer case
    let mut fx_rev = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (_tf_r, t_r) = make_secret_ticket(b"REVOKED_TICKET_S")?;
    fx_rev.input.single_use_ticket = Some(t_r);
    let rev_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
        spec: SignerKeyTrustRuleSpec::Revoked {
            revoked_at_unix_millis: 1_700_000_005_000,
        },
    })?;
    let dummy_active = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
        scheme_id: SignatureSchemeId::EcdsaP256,
        key_commitment: [0xDD_u8; BYTES64_IDENTIFIER_BYTES],
    })?;
    let plan_rev =
        ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Macos,
            target_arch: ArtifactTargetArchitecture::Aarch64,
            expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
            single_use_ticket_policy: SingleUseTicketRequirement::RequireVerificationSecret,
            trusted_signers: BTreeMap::from([
                (fx_rev.signer_key_id, rev_rule),
                (dummy_active, active_rule()?),
            ]),
            max_artifact_bytes: 8_388_608,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        })?;
    let revoked_or_expired_signer_cases = vec![ArtifactVerifierValueRefusalContractCase {
        plan_params: plan_rev,
        execution_context: default_execution_context()?,
        input: fx_rev.input,
    }];

    // Forged artifact case (tampered SHA-512 digest)
    let mut fx_forged = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (_tf_f, t_f) = make_secret_ticket(b"FORGED_TICKET_SC")?;
    fx_forged.input.single_use_ticket = Some(t_f);
    let plan_forged = plan_for_fixture(
        &fx_forged,
        active_rule()?,
        SingleUseTicketRequirement::RequireVerificationSecret,
        RotationAnchorRequirement::NotRequired,
    )?;
    fx_forged.input.signed_bundle =
        SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
            form_descriptor: APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM,
            view: SignedArtifactBundleView {
                target_os: ArtifactTargetOs::Macos,
                target_arch: ArtifactTargetArchitecture::Aarch64,
                artifact_role: NativeArtifactRole::StandaloneExecutable,
                update_channel: ArtifactUpdateChannel::Stable,
                release_version: default_release_version()?,
                artifact_byte_length: 30,
                artifact_sha512_digest: [0xFE_u8; BYTES64_IDENTIFIER_BYTES],
                signer_scheme: SignatureSchemeId::EcdsaP256,
                signer_key_commitment: *fx_forged.signer_key_id.key_commitment(),
                signature_bundle_bytes: b"{}".to_vec(),
            },
        })?;
    let forged_or_tampered_artifact_cases = vec![ArtifactVerifierValueRefusalContractCase {
        plan_params: plan_forged,
        execution_context: default_execution_context()?,
        input: fx_forged.input,
    }];

    // Stateless idempotent key replay case
    let idempotent_key_replay_cases = vec![ArtifactVerifierKeyReplayContractCase {
        initial_accepted_case: make_accepted_case(SignatureSchemeId::EcdsaP256, false)?,
        matching_replay_case: make_accepted_case(SignatureSchemeId::EcdsaP256, false)?,
        conflicting_fingerprint_case: None,
    }];

    // Outer-edge PreEffectFailure case
    let mut fx_pre = build_apple_notarization_test_fixture(default_fixture_params()?)?;
    let (_tf_p, t_p) = make_secret_ticket(b"PREEFF_TICKET_SC")?;
    fx_pre.input.single_use_ticket = Some(t_p);
    let plan_pre = plan_for_fixture(
        &fx_pre,
        active_rule()?,
        SingleUseTicketRequirement::RequireVerificationSecret,
        RotationAnchorRequirement::NotRequired,
    )?;
    let pre_effect_failure_cases = vec![ArtifactVerifierPreEffectFailureContractCase {
        plan_params: plan_pre,
        execution_context: default_execution_context()?,
        input: fx_pre.input,
    }];

    let payload = ArtifactVerifierPortContractPayload {
        consumer_contract: make_consumer_payload()?,
        historical_rotated_key_cases,
        revoked_or_expired_signer_cases,
        forged_or_tampered_artifact_cases,
        idempotent_key_replay_cases,
        pre_effect_failure_cases,
    };

    // Act
    let summary = run_async(run_artifact_verifier_port_contract(&deps, params, payload))??;

    // Assert
    assert_eq!(summary.historical_rotated_key_case_count, 1);
    assert_eq!(summary.revoked_or_expired_signer_case_count, 1);
    assert_eq!(summary.forged_or_tampered_artifact_case_count, 1);
    assert_eq!(summary.idempotent_key_replay_case_count, 1);
    assert_eq!(summary.pre_effect_failure_case_count, 1);
    assert_eq!(summary.recovered_port_single_use_ticket_count, 3);
    Ok(())
}
