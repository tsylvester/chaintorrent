//! Conformance contract-runner tests (`run_artifact_verifier_producer_contract`, `run_artifact_verifier_consumer_contract`, `run_artifact_verifier_port_contract`) and exhaustive diagnostic branch tests for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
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
    ArtifactReleaseVersion, ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture,
    ArtifactTargetOs, ArtifactUpdateChannel, ArtifactVerifierExecutionContext,
    ArtifactVerifierExecutionContextConstructorParams, ArtifactVerifierIdentifier,
    ArtifactVerifierInput, ArtifactVerifierInputSlot, ArtifactVerifierPlanParams,
    ArtifactVerifierPlanParamsConstructorParams, DowngradeComparisonPolicy, NativeArtifactRole,
    RotationAnchorRequirement, SignedArtifactBundle, SignedArtifactBundleConstructorParams,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleView, SignerKeyTrustRule,
    SignerKeyTrustRuleConstructorParams, SignerKeyTrustRuleSpec, SingleUseTicketRequirement,
    TrustedSignerKeyId,
};
use artifact_verifier_port::port::IArtifactVerifierPort;
use artifact_verifier_port::port_substitute::{
    ArtifactVerifierKeyReplayContractCase, ArtifactVerifierPortContractDeps,
    ArtifactVerifierPortContractParams, ArtifactVerifierPortContractPayload,
    ArtifactVerifierPreEffectFailureContractCase, KeyFingerprintTrackingExpectation,
    run_artifact_verifier_port_contract,
};
use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};

use super::mock::{
    AuthenticodeArtifactVerifierAdapterParamsOverrides, AuthenticodeFixtureMintOverrides,
    AuthenticodeTestSigner, build_authenticode_fixture_mint_params,
    build_authenticode_verifier_adapter, build_non_windows_authenticode_verifier_adapter,
    mint_authenticode_fixture,
};
use super::test::{block_on_test, make_secret_ticket};

fn make_ctx(seed: u8) -> Result<ArtifactVerifierExecutionContext, Box<dyn Error>> {
    Ok(ArtifactVerifierExecutionContext::try_new(
        ArtifactVerifierExecutionContextConstructorParams {
            idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
                scope_kind: IdempotencyScopeKind::StageExecution,
                correlation_id: [seed; CORRELATION_ID_BYTE_LENGTH],
                stage_identity_digest: [seed.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                issued_at_unix_millis: 1_700_000_000_000,
            })?,
            input_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
                digest: KeyedDigest {
                    bytes: [seed.wrapping_add(2); 64],
                },
            })?,
        },
    )?)
}

fn make_public_nonce_ticket(seed: u8) -> Result<SingleUseWrapper, Box<dyn Error>> {
    Ok(SingleUseWrapper::try_new(
        SingleUseWrapperConstructorParams {
            form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 16,
            },
            material: SingleUseMaterial::Public(vec![seed; 16]),
        },
    )?)
}

fn make_plan_with_signers(
    trusted_signers: BTreeMap<TrustedSignerKeyId, SignerKeyTrustRule>,
    role: NativeArtifactRole,
    rotation_policy: RotationAnchorRequirement,
    ticket_policy: SingleUseTicketRequirement,
    max_artifact_bytes: u64,
) -> Result<ArtifactVerifierPlanParams, Box<dyn Error>> {
    Ok(ArtifactVerifierPlanParams::try_new(
        ArtifactVerifierPlanParamsConstructorParams {
            target_os: ArtifactTargetOs::Windows,
            target_arch: ArtifactTargetArchitecture::X86_64,
            expected_artifact_role: role,
            required_update_channel: ArtifactUpdateChannel::Stable,
            installed_version_floor: None,
            downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            rotation_anchor_policy: rotation_policy,
            single_use_ticket_policy: ticket_policy,
            trusted_signers,
            max_artifact_bytes,
            max_signature_bundle_bytes: 16_384,
            max_provenance_payload_bytes: 16_384,
        },
    )?)
}

fn make_std_plan(
    signer_id: TrustedSignerKeyId,
    rule: SignerKeyTrustRule,
    ticket_policy: SingleUseTicketRequirement,
    max_artifact_bytes: u64,
) -> Result<ArtifactVerifierPlanParams, Box<dyn Error>> {
    make_plan_with_signers(
        BTreeMap::from([(signer_id, rule)]),
        NativeArtifactRole::StandaloneExecutable,
        RotationAnchorRequirement::NotRequired,
        ticket_policy,
        max_artifact_bytes,
    )
}

fn build_accepted_case(
    signer: &AuthenticodeTestSigner,
    rule: SignerKeyTrustRule,
    signed_at: u64,
    role: NativeArtifactRole,
    with_rotation_anchor: bool,
    ticket: Option<SingleUseWrapper>,
    ctx_seed: u8,
) -> Result<ArtifactVerifierAcceptedContractCase, Box<dyn Error>> {
    let signer_id = signer.trusted_signer_key_id().ok_or("signer id")?;
    let mint_params = build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
        artifact_role: Some(role),
        signed_at_unix_millis: Some(signed_at),
        signer: Some(signer.clone()),
        ..AuthenticodeFixtureMintOverrides::default()
    })
    .ok_or("mint params")?;
    let fixture = mint_authenticode_fixture(&mint_params).ok_or("fixture")?;
    let rotation_anchor = if with_rotation_anchor {
        Some(PqKeyCommitment::try_new(
            PqKeyCommitmentConstructorParams {
                form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                    scheme_id: SignatureSchemeId::MlDsa87,
                    commitment: [0x61_u8; BYTES64_IDENTIFIER_BYTES],
                }),
            },
        )?)
    } else {
        None
    };
    let rotation_policy = if with_rotation_anchor {
        RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87
    } else {
        RotationAnchorRequirement::NotRequired
    };
    let ticket_policy = match ticket.as_ref().map(SingleUseWrapper::form_descriptor) {
        None => SingleUseTicketRequirement::NotRequired,
        Some(SingleUseFormDescriptor::PublicUnscoped { .. }) => {
            SingleUseTicketRequirement::RequirePresenceConfirmationNonce
        }
        Some(
            SingleUseFormDescriptor::Unscoped { .. }
            | SingleUseFormDescriptor::AssetScoped { .. }
            | SingleUseFormDescriptor::EntitlementScoped { .. },
        ) => SingleUseTicketRequirement::RequireVerificationSecret,
    };
    Ok(ArtifactVerifierAcceptedContractCase {
        plan_params: make_plan_with_signers(
            BTreeMap::from([(signer_id, rule)]),
            role,
            rotation_policy,
            ticket_policy,
            8_388_608,
        )?,
        execution_context: make_ctx(ctx_seed)?,
        input: ArtifactVerifierInput {
            signed_bundle: fixture.signed_bundle,
            provenance_bundle: fixture.provenance_bundle,
            compatibility_suite: fixture.compatibility_suite,
            signer_key_commitment: fixture.signer_key_commitment,
            rotation_anchor,
            single_use_ticket: ticket,
        },
    })
}

fn make_input_from_fixture(
    fixture: &super::mock::AuthenticodeMintedFixture,
    ticket: Option<SingleUseWrapper>,
) -> ArtifactVerifierInput {
    ArtifactVerifierInput {
        signed_bundle: fixture.signed_bundle.clone(),
        provenance_bundle: fixture.provenance_bundle.clone(),
        compatibility_suite: fixture.compatibility_suite.clone(),
        signer_key_commitment: fixture.signer_key_commitment.clone(),
        rotation_anchor: None,
        single_use_ticket: ticket,
    }
}

fn make_unaccepted_bundle(
    form_descriptor: SignedArtifactBundleFormDescriptor,
    target_os: ArtifactTargetOs,
    target_arch: ArtifactTargetArchitecture,
    release_version: ArtifactReleaseVersion,
    signer: &AuthenticodeTestSigner,
) -> Result<SignedArtifactBundle, Box<dyn Error>> {
    Ok(SignedArtifactBundle::try_new(
        SignedArtifactBundleConstructorParams {
            form_descriptor,
            view: SignedArtifactBundleView {
                target_os,
                target_arch,
                artifact_role: NativeArtifactRole::StandaloneExecutable,
                update_channel: ArtifactUpdateChannel::Stable,
                release_version,
                artifact_byte_length: 4_096,
                artifact_sha512_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
                signer_scheme: signer.scheme_id(),
                signer_key_commitment: signer.key_commitment(),
                signature_bundle_bytes: vec![0xAA_u8; 32],
            },
        },
    )?)
}

fn wire_call_deps(
    adapter: Arc<dyn IArtifactVerifierPort>,
    decl: artifact_verifier_port::declaration::ArtifactVerifierDeclaration,
) -> ArtifactVerifierCallDeps {
    ArtifactVerifierCallDeps::from_single_member(SingleArtifactVerifierMemberDepsParams {
        member: RegisteredArtifactVerifierMember::new(RegisteredArtifactVerifierMemberParams {
            declaration: decl,
            port: adapter,
        }),
    })
}

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-VERIFY-VERIFIED-ATTESTATION-AND-TICKET-COMMIT, BRANCH-VERIFY-RECEIPT-SLOT-FORM-REFUSED, BRANCH-VERIFY-PRE-PARSE-CEILING-REFUSED, BRANCH-VERIFY-SIGNER-TRUST-OR-REVOCATION-REFUSED, BRANCH-VERIFY-CRYPTO-TIMESTAMP-OR-DIGEST-REFUSED, BRANCH-VERIFY-OUTER-EDGE-PRE-EFFECT-OR-DEADLINE-FAILURE
/// Contract: AuthenticodeArtifactVerifierAdapter passes run_artifact_verifier_producer_contract, run_artifact_verifier_consumer_contract, and run_artifact_verifier_port_contract end-to-end.
/// Arrange: operational adapter and non-Windows PreEffectFailure adapter wired into ArtifactVerifierCallDeps, with Active, RetiredHistorical, unaccepted-form, boundary-refusal, forged, replay, and pre-effect failure fixtures.
/// Act: execute producer, consumer, and port contract runners against the wired Authenticode adapters.
/// Assert: all three contract runners return Ok with exact case counts and recovered single-use ticket counts.
#[test]
fn authenticode_adapter_satisfies_producer_consumer_and_port_contracts()
-> Result<(), Box<dyn Error>> {
    block_on_test(false, async {
        // Arrange
        let operational = Arc::new(build_authenticode_verifier_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides::default(),
        ));
        let port_decl = operational.declaration().port_declaration().clone();
        let operational_deps = wire_call_deps(
            Arc::<super::AuthenticodeArtifactVerifierAdapter>::clone(&operational),
            port_decl.clone(),
        );
        let pre_effect = Arc::new(build_non_windows_authenticode_verifier_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides::default(),
        ));
        let pre_effect_deps = wire_call_deps(pre_effect, port_decl);

        let active_signer =
            AuthenticodeTestSigner::from_p256_seed([0x41_u8; 32]).ok_or("active p256")?;
        let retired_signer = AuthenticodeTestSigner::from_ml_dsa_87_seed([0x42_u8; 32])
            .ok_or("retired ml-dsa-87")?;
        let active_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
            spec: SignerKeyTrustRuleSpec::Active {
                valid_from_unix_millis: 1_700_000_000_000,
            },
        })?;
        let retired_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
            spec: SignerKeyTrustRuleSpec::RetiredHistorical {
                valid_from_unix_millis: 1_700_000_000_000,
                retired_at_unix_millis: 1_700_000_050_000,
            },
        })?;
        let revoked_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
            spec: SignerKeyTrustRuleSpec::Revoked {
                revoked_at_unix_millis: 1_700_000_005_000,
            },
        })?;

        // Act 1: Producer contract
        let producer_summary = run_artifact_verifier_producer_contract(
            &ArtifactVerifierProducerContractDeps {
                call_deps: operational_deps.clone(),
            },
            ArtifactVerifierProducerContractParams {
                verifier: ArtifactVerifierIdentifier::Authenticode,
            },
            ArtifactVerifierProducerContractPayload {
                cases: vec![
                    build_accepted_case(
                        &active_signer,
                        active_rule,
                        1_700_000_010_000,
                        NativeArtifactRole::StandaloneExecutable,
                        true,
                        Some(make_secret_ticket(&[0x71_u8; 16])?),
                        0x10,
                    )?,
                    build_accepted_case(
                        &retired_signer,
                        retired_rule,
                        1_700_000_020_000,
                        NativeArtifactRole::AtomicUpdatePackage,
                        false,
                        Some(make_public_nonce_ticket(0x72)?),
                        0x11,
                    )?,
                ],
            },
        )
        .await?;

        // Build shared consumer & port contract cases
        let signer_id = active_signer.trusted_signer_key_id().ok_or("signer id")?;
        let base_mint = build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
            signer: Some(active_signer.clone()),
            ..AuthenticodeFixtureMintOverrides::default()
        })
        .ok_or("base mint")?;
        let base_fixture = mint_authenticode_fixture(&base_mint).ok_or("base fixture")?;

        let unaccepted_bundle = make_unaccepted_bundle(
            SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
            ArtifactTargetOs::Macos,
            ArtifactTargetArchitecture::Aarch64,
            ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
                major: 1,
                minor: 0,
                patch: 0,
                build_sequence: 1,
            })?,
            &active_signer,
        )?;
        let unaccepted_case = ArtifactVerifierUnacceptedFormContractCase {
            plan_params: make_std_plan(
                signer_id,
                active_rule,
                SingleUseTicketRequirement::RequireVerificationSecret,
                8_388_608,
            )?,
            execution_context: make_ctx(0x20)?,
            input: ArtifactVerifierInput {
                signed_bundle: unaccepted_bundle,
                provenance_bundle: base_fixture.provenance_bundle.clone(),
                compatibility_suite: base_fixture.compatibility_suite.clone(),
                signer_key_commitment: base_fixture.signer_key_commitment.clone(),
                rotation_anchor: None,
                single_use_ticket: Some(make_secret_ticket(&[0x73_u8; 16])?),
            },
            expected_offending_slot: Some(ArtifactVerifierInputSlot::SignedBundle),
        };

        let boundary_refusal_case = ArtifactVerifierValueRefusalContractCase {
            plan_params: make_std_plan(
                signer_id,
                active_rule,
                SingleUseTicketRequirement::RequireVerificationSecret,
                1_024,
            )?,
            execution_context: make_ctx(0x21)?,
            input: make_input_from_fixture(
                &base_fixture,
                Some(make_secret_ticket(&[0x74_u8; 16])?),
            ),
        };

        let forged_fixture = mint_authenticode_fixture(
            &build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
                signer: Some(active_signer.clone()),
                corrupt_signature: Some(true),
                ..AuthenticodeFixtureMintOverrides::default()
            })
            .ok_or("forged mint")?,
        )
        .ok_or("forged fixture")?;
        let malformed_or_invalid_case = ArtifactVerifierValueRefusalContractCase {
            plan_params: make_std_plan(
                signer_id,
                active_rule,
                SingleUseTicketRequirement::NotRequired,
                8_388_608,
            )?,
            execution_context: make_ctx(0x22)?,
            input: make_input_from_fixture(&forged_fixture, None),
        };

        // Act 2: Consumer contract
        let consumer_summary = run_artifact_verifier_consumer_contract(
            &ArtifactVerifierConsumerContractDeps {
                call_deps: operational_deps.clone(),
            },
            ArtifactVerifierConsumerContractParams {
                verifier: ArtifactVerifierIdentifier::Authenticode,
            },
            ArtifactVerifierConsumerContractPayload {
                accepted_cases: vec![build_accepted_case(
                    &active_signer,
                    active_rule,
                    1_700_000_010_000,
                    NativeArtifactRole::SystemInstaller,
                    false,
                    Some(make_secret_ticket(&[0x75_u8; 16])?),
                    0x23,
                )?],
                unaccepted_form_cases: vec![unaccepted_case],
                boundary_refusal_cases: vec![boundary_refusal_case],
                malformed_or_invalid_value_cases: vec![malformed_or_invalid_case],
            },
        )
        .await?;

        // Act 3: Full port contract
        let unaccepted_bundle_2 = make_unaccepted_bundle(
            SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            ArtifactTargetOs::Linux,
            ArtifactTargetArchitecture::X86_64,
            base_mint.release_version,
            &active_signer,
        )?;
        let port_summary = run_artifact_verifier_port_contract(
            &ArtifactVerifierPortContractDeps {
                call_deps: operational_deps,
                pre_effect_failure_call_deps: pre_effect_deps,
            },
            ArtifactVerifierPortContractParams {
                verifier: ArtifactVerifierIdentifier::Authenticode,
                fingerprint_tracking: KeyFingerprintTrackingExpectation::StatelessAcrossCalls,
            },
            ArtifactVerifierPortContractPayload {
                consumer_contract: ArtifactVerifierConsumerContractPayload {
                    accepted_cases: vec![build_accepted_case(
                        &active_signer,
                        active_rule,
                        1_700_000_010_000,
                        NativeArtifactRole::StandaloneExecutable,
                        false,
                        None,
                        0x30,
                    )?],
                    unaccepted_form_cases: vec![ArtifactVerifierUnacceptedFormContractCase {
                        plan_params: make_std_plan(
                            signer_id,
                            active_rule,
                            SingleUseTicketRequirement::NotRequired,
                            8_388_608,
                        )?,
                        execution_context: make_ctx(0x31)?,
                        input: ArtifactVerifierInput {
                            signed_bundle: unaccepted_bundle_2,
                            provenance_bundle: base_fixture.provenance_bundle.clone(),
                            compatibility_suite: base_fixture.compatibility_suite.clone(),
                            signer_key_commitment: base_fixture.signer_key_commitment.clone(),
                            rotation_anchor: None,
                            single_use_ticket: None,
                        },
                        expected_offending_slot: Some(ArtifactVerifierInputSlot::SignedBundle),
                    }],
                    boundary_refusal_cases: vec![ArtifactVerifierValueRefusalContractCase {
                        plan_params: make_std_plan(
                            signer_id,
                            active_rule,
                            SingleUseTicketRequirement::NotRequired,
                            1_024,
                        )?,
                        execution_context: make_ctx(0x32)?,
                        input: make_input_from_fixture(&base_fixture, None),
                    }],
                    malformed_or_invalid_value_cases: vec![
                        ArtifactVerifierValueRefusalContractCase {
                            plan_params: make_std_plan(
                                signer_id,
                                active_rule,
                                SingleUseTicketRequirement::NotRequired,
                                8_388_608,
                            )?,
                            execution_context: make_ctx(0x33)?,
                            input: make_input_from_fixture(&forged_fixture, None),
                        },
                    ],
                },
                historical_rotated_key_cases: vec![build_accepted_case(
                    &retired_signer,
                    retired_rule,
                    1_700_000_020_000,
                    NativeArtifactRole::StandaloneExecutable,
                    false,
                    None,
                    0x34,
                )?],
                revoked_or_expired_signer_cases: vec![ArtifactVerifierValueRefusalContractCase {
                    plan_params: make_plan_with_signers(
                        BTreeMap::from([
                            (signer_id, revoked_rule),
                            (
                                retired_signer
                                    .trusted_signer_key_id()
                                    .ok_or("backup signer id")?,
                                active_rule,
                            ),
                        ]),
                        NativeArtifactRole::StandaloneExecutable,
                        RotationAnchorRequirement::NotRequired,
                        SingleUseTicketRequirement::RequireVerificationSecret,
                        8_388_608,
                    )?,
                    execution_context: make_ctx(0x35)?,
                    input: make_input_from_fixture(
                        &base_fixture,
                        Some(make_secret_ticket(&[0x76_u8; 16])?),
                    ),
                }],
                forged_or_tampered_artifact_cases: vec![ArtifactVerifierValueRefusalContractCase {
                    plan_params: make_std_plan(
                        signer_id,
                        active_rule,
                        SingleUseTicketRequirement::NotRequired,
                        8_388_608,
                    )?,
                    execution_context: make_ctx(0x36)?,
                    input: make_input_from_fixture(&forged_fixture, None),
                }],
                idempotent_key_replay_cases: vec![ArtifactVerifierKeyReplayContractCase {
                    initial_accepted_case: build_accepted_case(
                        &active_signer,
                        active_rule,
                        1_700_000_010_000,
                        NativeArtifactRole::StandaloneExecutable,
                        false,
                        None,
                        0x37,
                    )?,
                    matching_replay_case: build_accepted_case(
                        &active_signer,
                        active_rule,
                        1_700_000_010_000,
                        NativeArtifactRole::StandaloneExecutable,
                        false,
                        None,
                        0x37,
                    )?,
                    conflicting_fingerprint_case: None,
                }],
                pre_effect_failure_cases: vec![ArtifactVerifierPreEffectFailureContractCase {
                    plan_params: make_std_plan(
                        signer_id,
                        active_rule,
                        SingleUseTicketRequirement::RequireVerificationSecret,
                        8_388_608,
                    )?,
                    execution_context: make_ctx(0x38)?,
                    input: make_input_from_fixture(
                        &base_fixture,
                        Some(make_secret_ticket(&[0x77_u8; 16])?),
                    ),
                }],
            },
        )
        .await?;

        // Assert
        assert_eq!(producer_summary.verified_case_count, 2);
        assert_eq!(producer_summary.committed_single_use_ticket_count, 2);
        assert_eq!(consumer_summary.accepted_case_count, 1);
        assert_eq!(consumer_summary.unaccepted_form_case_count, 1);
        assert_eq!(consumer_summary.boundary_refusal_case_count, 1);
        assert_eq!(consumer_summary.malformed_or_invalid_case_count, 1);
        assert_eq!(consumer_summary.recovered_single_use_ticket_count, 2);
        assert_eq!(port_summary.historical_rotated_key_case_count, 1);
        assert_eq!(port_summary.revoked_or_expired_signer_case_count, 1);
        assert_eq!(port_summary.forged_or_tampered_artifact_case_count, 1);
        assert_eq!(port_summary.idempotent_key_replay_case_count, 1);
        assert_eq!(port_summary.pre_effect_failure_case_count, 1);
        assert_eq!(port_summary.recovered_port_single_use_ticket_count, 2);
        Ok(())
    })
}
