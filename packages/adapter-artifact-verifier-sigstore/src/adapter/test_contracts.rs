//! Reusable `artifact-verifier-port` producer, consumer, and port contract runner tests against [`super::SigstoreArtifactVerifierAdapter`].

use std::collections::BTreeSet;

use artifact_verifier_port::call::{
    ArtifactVerifierAcceptedContractCase, ArtifactVerifierCallDeps,
    ArtifactVerifierConsumerContractDeps, ArtifactVerifierConsumerContractParams,
    ArtifactVerifierConsumerContractPayload, ArtifactVerifierProducerContractDeps,
    ArtifactVerifierProducerContractParams, ArtifactVerifierProducerContractPayload,
    ArtifactVerifierUnacceptedFormContractCase, ArtifactVerifierValueRefusalContractCase,
    SingleArtifactVerifierMemberDepsParams, run_artifact_verifier_consumer_contract,
    run_artifact_verifier_producer_contract,
};
use artifact_verifier_port::declaration::{
    ArtifactTargetOs, ArtifactVerifierInputSlot, SignedArtifactBundleConstructorParamsOverrides,
    SignedArtifactBundleFormDescriptor, SignerKeyTrustRule, SignerKeyTrustRuleConstructorParams,
    SignerKeyTrustRuleSpec, SingleUseTicketRequirement, build_signed_artifact_bundle,
};
use artifact_verifier_port::port_substitute::{
    ArtifactVerifierKeyReplayContractCase, ArtifactVerifierPortContractDeps,
    ArtifactVerifierPortContractParams, ArtifactVerifierPortContractPayload,
    ArtifactVerifierPreEffectFailureContractCase, KeyFingerprintTrackingExpectation,
    run_artifact_verifier_port_contract,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};

use crate::declaration::{
    SIGSTORE_VERIFIER_IDENTIFIER, SigstoreVerifierDeclaration, ValidatedSigstoreDeclarationParams,
};
use crate::settings::{
    SigstoreVerifierSettingsConstructorParamsOverrides, build_sigstore_verifier_settings,
};

use super::interface::{SigstoreArtifactVerifierAdapter, SigstoreArtifactVerifierAdapterParams};
use super::mock::{
    SigstoreArtifactVerifierAdapterParamsOverrides, SigstoreFixtureMutation,
    SigstoreFixtureParamsOverrides, SigstoreFixtureSignerKind,
    build_sigstore_artifact_verifier_adapter, build_sigstore_fixture_params,
    build_sigstore_verification_fixture,
};

use super::test::run_async;

fn make_contract_ticket() -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: b"CONTRACT_TICKET!".to_vec(),
    })?;
    Ok(SingleUseWrapper::try_new(
        SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
            material: SingleUseMaterial::Secret(secret),
        },
    )?)
}

#[test]
fn sigstore_adapter_satisfies_producer_consumer_and_port_contracts()
-> Result<(), Box<dyn std::error::Error>> {
    // Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-CONSTRUCT-ADAPTER-AND-REGISTER, BRANCH-VERIFY-ATTESTATION-VERIFIED-AND-EMITTED, BRANCH-VERIFY-REFUSE-UNACCEPTED-SLOT-FORM, BRANCH-VERIFY-REFUSE-PLAN-BOUNDS-EXCEEDED, BRANCH-VERIFY-REFUSE-SIGNER-LIFECYCLE-OR-ROTATION-ANCHOR, BRANCH-VERIFY-REFUSE-MALFORMED-OR-FORGED-COSIGN-OR-REKOR
    // Contract: SigstoreArtifactVerifierAdapter passes artifact-verifier-port producer, consumer, and port contract runners end-to-end.
    // Arrange: operational Sigstore adapter and pre-effect-failing Sigstore adapter (tight max_artifact_bytes) registered in ArtifactVerifierCallDeps alongside valid, historical, revoked, forged, unaccepted-form, and replay fixtures.
    // Act: execute run_artifact_verifier_producer_contract, run_artifact_verifier_consumer_contract, and run_artifact_verifier_port_contract.
    // Assert: all three runners return Ok with exact case and single-use ticket recovery counts.

    // Arrange
    let operational_adapter = build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    );
    let call_deps =
        ArtifactVerifierCallDeps::from_single_member(SingleArtifactVerifierMemberDepsParams {
            member: operational_adapter.into_registered_member(),
        });

    let pre_effect_settings =
        build_sigstore_verifier_settings(SigstoreVerifierSettingsConstructorParamsOverrides {
            allowed_target_oses: Some(BTreeSet::from([
                ArtifactTargetOs::Linux,
                ArtifactTargetOs::Macos,
                ArtifactTargetOs::Windows,
            ])),
            max_artifact_bytes: Some(1_024_u64),
            ..Default::default()
        });
    let pre_effect_adapter =
        SigstoreArtifactVerifierAdapter::from_validated(SigstoreArtifactVerifierAdapterParams {
            declaration: SigstoreVerifierDeclaration::from_validated(
                ValidatedSigstoreDeclarationParams {
                    settings: pre_effect_settings,
                },
            ),
        });
    let pre_effect_call_deps =
        ArtifactVerifierCallDeps::from_single_member(SingleArtifactVerifierMemberDepsParams {
            member: pre_effect_adapter.into_registered_member(),
        });

    let make_accepted =
        || -> Result<ArtifactVerifierAcceptedContractCase, Box<dyn std::error::Error>> {
            let f = build_sigstore_verification_fixture(build_sigstore_fixture_params(
                SigstoreFixtureParamsOverrides {
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    single_use_ticket: Some(Some(make_contract_ticket()?)),
                    ..Default::default()
                },
            ))?;
            Ok(ArtifactVerifierAcceptedContractCase {
                plan_params: f.plan_params,
                execution_context: f.execution_context,
                input: f.input,
            })
        };

    let make_unaccepted =
        || -> Result<ArtifactVerifierUnacceptedFormContractCase, Box<dyn std::error::Error>> {
            let mut f = build_sigstore_verification_fixture(build_sigstore_fixture_params(
                SigstoreFixtureParamsOverrides {
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    single_use_ticket: Some(Some(make_contract_ticket()?)),
                    ..Default::default()
                },
            ))?;
            f.input.signed_bundle =
                build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
                    form_descriptor: Some(
                        SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                    ),
                    view: None,
                });
            Ok(ArtifactVerifierUnacceptedFormContractCase {
                plan_params: f.plan_params,
                execution_context: f.execution_context,
                input: f.input,
                expected_offending_slot: Some(ArtifactVerifierInputSlot::SignedBundle),
            })
        };

    let make_boundary_refusal =
        || -> Result<ArtifactVerifierValueRefusalContractCase, Box<dyn std::error::Error>> {
            let f = build_sigstore_verification_fixture(build_sigstore_fixture_params(
                SigstoreFixtureParamsOverrides {
                    mutation: Some(SigstoreFixtureMutation::MalformedCosignJson),
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    single_use_ticket: Some(Some(make_contract_ticket()?)),
                    ..Default::default()
                },
            ))?;
            Ok(ArtifactVerifierValueRefusalContractCase {
                plan_params: f.plan_params,
                execution_context: f.execution_context,
                input: f.input,
            })
        };

    let make_forged_refusal =
        || -> Result<ArtifactVerifierValueRefusalContractCase, Box<dyn std::error::Error>> {
            let f = build_sigstore_verification_fixture(build_sigstore_fixture_params(
                SigstoreFixtureParamsOverrides {
                    mutation: Some(SigstoreFixtureMutation::BadCosignSignature),
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    single_use_ticket: Some(Some(make_contract_ticket()?)),
                    ..Default::default()
                },
            ))?;
            Ok(ArtifactVerifierValueRefusalContractCase {
                plan_params: f.plan_params,
                execution_context: f.execution_context,
                input: f.input,
            })
        };

    let retired_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
        spec: SignerKeyTrustRuleSpec::RetiredHistorical {
            valid_from_unix_millis: 1_700_000_000_000,
            retired_at_unix_millis: 1_700_000_050_000,
        },
    })?;
    let historical_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            signer_kind: Some(SigstoreFixtureSignerKind::MlDsa87),
            signer_trust_rule: Some(retired_rule),
            ..Default::default()
        },
    ))?;

    let revoked_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
        spec: SignerKeyTrustRuleSpec::Revoked {
            revoked_at_unix_millis: 1_700_000_005_000,
        },
    })?;
    let revoked_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            signer_trust_rule: Some(revoked_rule),
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            single_use_ticket: Some(Some(make_contract_ticket()?)),
            ..Default::default()
        },
    ))?;

    let pre_effect_fixture = build_sigstore_verification_fixture(build_sigstore_fixture_params(
        SigstoreFixtureParamsOverrides {
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            single_use_ticket: Some(Some(make_contract_ticket()?)),
            ..Default::default()
        },
    ))?;

    // Act
    let producer_summary = run_async(
        false,
        run_artifact_verifier_producer_contract(
            &ArtifactVerifierProducerContractDeps {
                call_deps: call_deps.clone(),
            },
            ArtifactVerifierProducerContractParams {
                verifier: SIGSTORE_VERIFIER_IDENTIFIER,
            },
            ArtifactVerifierProducerContractPayload {
                cases: vec![make_accepted()?],
            },
        ),
    )??;

    let consumer_summary = run_async(
        false,
        run_artifact_verifier_consumer_contract(
            &ArtifactVerifierConsumerContractDeps {
                call_deps: call_deps.clone(),
            },
            ArtifactVerifierConsumerContractParams {
                verifier: SIGSTORE_VERIFIER_IDENTIFIER,
            },
            ArtifactVerifierConsumerContractPayload {
                accepted_cases: vec![make_accepted()?],
                unaccepted_form_cases: vec![make_unaccepted()?],
                boundary_refusal_cases: vec![make_boundary_refusal()?],
                malformed_or_invalid_value_cases: vec![make_forged_refusal()?],
            },
        ),
    )??;

    let port_summary = run_async(
        false,
        run_artifact_verifier_port_contract(
            &ArtifactVerifierPortContractDeps {
                call_deps,
                pre_effect_failure_call_deps: pre_effect_call_deps,
            },
            ArtifactVerifierPortContractParams {
                verifier: SIGSTORE_VERIFIER_IDENTIFIER,
                fingerprint_tracking: KeyFingerprintTrackingExpectation::StatelessAcrossCalls,
            },
            ArtifactVerifierPortContractPayload {
                consumer_contract: ArtifactVerifierConsumerContractPayload {
                    accepted_cases: vec![make_accepted()?],
                    unaccepted_form_cases: vec![make_unaccepted()?],
                    boundary_refusal_cases: vec![make_boundary_refusal()?],
                    malformed_or_invalid_value_cases: vec![make_forged_refusal()?],
                },
                historical_rotated_key_cases: vec![ArtifactVerifierAcceptedContractCase {
                    plan_params: historical_fixture.plan_params,
                    execution_context: historical_fixture.execution_context,
                    input: historical_fixture.input,
                }],
                revoked_or_expired_signer_cases: vec![ArtifactVerifierValueRefusalContractCase {
                    plan_params: revoked_fixture.plan_params,
                    execution_context: revoked_fixture.execution_context,
                    input: revoked_fixture.input,
                }],
                forged_or_tampered_artifact_cases: vec![make_forged_refusal()?],
                idempotent_key_replay_cases: vec![ArtifactVerifierKeyReplayContractCase {
                    initial_accepted_case: make_accepted()?,
                    matching_replay_case: make_accepted()?,
                    conflicting_fingerprint_case: None,
                }],
                pre_effect_failure_cases: vec![ArtifactVerifierPreEffectFailureContractCase {
                    plan_params: pre_effect_fixture.plan_params,
                    execution_context: pre_effect_fixture.execution_context,
                    input: pre_effect_fixture.input,
                }],
            },
        ),
    )??;

    // Assert
    assert_eq!(producer_summary.verified_case_count, 1);
    assert_eq!(producer_summary.committed_single_use_ticket_count, 1);
    assert_eq!(consumer_summary.accepted_case_count, 1);
    assert_eq!(consumer_summary.unaccepted_form_case_count, 1);
    assert_eq!(consumer_summary.boundary_refusal_case_count, 1);
    assert_eq!(consumer_summary.malformed_or_invalid_case_count, 1);
    assert_eq!(consumer_summary.recovered_single_use_ticket_count, 3);
    assert_eq!(port_summary.historical_rotated_key_case_count, 1);
    assert_eq!(port_summary.revoked_or_expired_signer_case_count, 1);
    assert_eq!(port_summary.forged_or_tampered_artifact_case_count, 1);
    assert_eq!(port_summary.idempotent_key_replay_case_count, 1);
    assert_eq!(port_summary.pre_effect_failure_case_count, 1);
    assert_eq!(port_summary.recovered_port_single_use_ticket_count, 3);
    Ok(())
}
