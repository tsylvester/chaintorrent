//! Unit tests covering downgrade, cross-slot binding, revoked signer, PKCS#7, `WinVerifyTrust`, and RFC 3161 timestamp refusal branches for [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleView, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation, ArtifactVerifierInput,
    ArtifactVerifierPlanParams, ArtifactVerifierPlanParamsConstructorParams,
    DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement,
    SignedArtifactBundleFormDescriptor, SignerKeyTrustRule, SignerKeyTrustRuleConstructorParams,
    SignerKeyTrustRuleSpec, SignerTimestampDecision, SigningKeyLifecycleState,
    SingleUseTicketRequirement, arb_malformed_signed_artifact_bundle,
};
use artifact_verifier_port::error::ArtifactVerifierDisposition;
use artifact_verifier_port::port::{
    ArtifactVerifierPortParams, ArtifactVerifierPortPayload, IArtifactVerifierPort,
};
use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::error::{
    AuthenticodeCryptoDetail, AuthenticodeTimestampDetail, AuthenticodeTrustDetail,
    AuthenticodeVerifierError, AuthenticodeVerifierFailure,
};

use super::mock::{
    AuthenticodeArtifactVerifierAdapterParamsOverrides, AuthenticodeFixtureMintOverrides,
    AuthenticodeTestSigner, build_authenticode_fixture_mint_params,
    build_authenticode_verifier_adapter, mint_authenticode_fixture,
};
use super::test::{
    block_on_test, make_active_rule, make_execution_context, make_plan_params, make_secret_ticket,
};
use super::wire::{PKCS7_STATUS_REVOKED, RFC3161_TSA_TRUSTED_BIT};

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-PLATFORM-ROLE-CHANNEL-OR-DOWNGRADE-REFUSED, BRANCH-VERIFY-CROSS-SLOT-BINDING-REFUSED, BRANCH-VERIFY-SIGNER-TRUST-OR-REVOCATION-REFUSED, BRANCH-VERIFY-CRYPTO-TIMESTAMP-OR-DIGEST-REFUSED
/// Contract: Downgrades, cross-slot digest mismatches, revoked signers, tampered signatures, missing countersignatures, and WinVerifyTrust revocations all return exact ValueRefusal AuthenticodeVerifierFailure variants.
/// Arrange: operational adapter, P-256 signer, and crafted fixtures for downgrade, cross-slot bundle digest mismatch, revoked signer, invalid signature, missing countersignature, and WinVerifyTrust CertificateRevoked.
/// Act: invoke verify_artifact on each fixture.
/// Assert: each call yields the exact expected AuthenticodeVerifierFailure variant.
#[test]
fn verify_artifact_refuses_downgrade_cross_slot_revoked_and_crypto_or_timestamp_tampering()
-> Result<(), Box<dyn Error>> {
    block_on_test(false, async {
        // Arrange
        let adapter = build_authenticode_verifier_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides::default(),
        );
        let signer = AuthenticodeTestSigner::from_p256_seed([0x2D_u8; 32]).ok_or("p256 signer")?;
        let signer_id = signer.trusted_signer_key_id().ok_or("signer id")?;
        let base_mint = build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
            signer: Some(signer.clone()),
            ..AuthenticodeFixtureMintOverrides::default()
        })
        .ok_or("mint params")?;
        let valid_fixture = mint_authenticode_fixture(&base_mint).ok_or("valid fixture")?;

        let floor = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
            major: 2,
            minor: 0,
            patch: 0,
            build_sequence: 1,
        })?;
        let downgrade_plan =
            ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
                target_os: ArtifactTargetOs::Windows,
                target_arch: ArtifactTargetArchitecture::X86_64,
                expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
                required_update_channel: ArtifactUpdateChannel::Stable,
                installed_version_floor: Some(floor),
                downgrade_policy: DowngradeComparisonPolicy::RequireStrictUpgrade,
                rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
                single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
                trusted_signers: BTreeMap::from([(signer_id, make_active_rule()?)]),
                max_artifact_bytes: 8_388_608,
                max_signature_bundle_bytes: 16_384,
                max_provenance_payload_bytes: 16_384,
            })?;
        let bad_prov =
            ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
                form_descriptor: ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
                view: ArtifactProvenanceBundleView {
                    bundle_digest: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
                    compatibility_suite_digest: base_mint.compatibility_suite_digest,
                    signed_at_unix_millis: base_mint.signed_at_unix_millis,
                    transparency_or_ticket_sequence: 1,
                    provenance_payload_bytes: vec![0xAA_u8; 32],
                },
            })?;
        let backup_signer =
            AuthenticodeTestSigner::from_p256_seed([0x9D_u8; 32]).ok_or("backup p256 signer")?;
        let backup_id = backup_signer.trusted_signer_key_id().ok_or("backup id")?;
        let revoked_rule = SignerKeyTrustRule::try_new(SignerKeyTrustRuleConstructorParams {
            spec: SignerKeyTrustRuleSpec::Revoked {
                revoked_at_unix_millis: 1_700_000_005_000,
            },
        })?;
        let revoked_plan =
            ArtifactVerifierPlanParams::try_new(ArtifactVerifierPlanParamsConstructorParams {
                target_os: ArtifactTargetOs::Windows,
                target_arch: ArtifactTargetArchitecture::X86_64,
                expected_artifact_role: NativeArtifactRole::StandaloneExecutable,
                required_update_channel: ArtifactUpdateChannel::Stable,
                installed_version_floor: None,
                downgrade_policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
                rotation_anchor_policy: RotationAnchorRequirement::NotRequired,
                single_use_ticket_policy: SingleUseTicketRequirement::NotRequired,
                trusted_signers: BTreeMap::from([
                    (signer_id, revoked_rule),
                    (backup_id, make_active_rule()?),
                ]),
                max_artifact_bytes: 8_388_608,
                max_signature_bundle_bytes: 16_384,
                max_provenance_payload_bytes: 16_384,
            })?;
        let normal_plan = make_plan_params(
            signer_id,
            make_active_rule()?,
            NativeArtifactRole::StandaloneExecutable,
            SingleUseTicketRequirement::NotRequired,
        )?;
        let forged_sig_fixture = mint_authenticode_fixture(
            &build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
                signer: Some(signer.clone()),
                corrupt_signature: Some(true),
                ..AuthenticodeFixtureMintOverrides::default()
            })
            .ok_or("forged sig params")?,
        )
        .ok_or("forged sig fixture")?;
        let missing_ts_fixture = mint_authenticode_fixture(
            &build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
                signer: Some(signer.clone()),
                omit_countersignature: Some(true),
                ..AuthenticodeFixtureMintOverrides::default()
            })
            .ok_or("missing ts params")?,
        )
        .ok_or("missing ts fixture")?;
        let wvt_revoked_fixture = mint_authenticode_fixture(
            &build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
                signer: Some(signer),
                revocation_status: Some(PKCS7_STATUS_REVOKED),
                tsa_trust_flags: Some(RFC3161_TSA_TRUSTED_BIT),
                ..AuthenticodeFixtureMintOverrides::default()
            })
            .ok_or("wvt revoked params")?,
        )
        .ok_or("wvt revoked fixture")?;

        // Act
        let downgrade_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: downgrade_plan,
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: valid_fixture.signed_bundle.clone(),
                        provenance_bundle: valid_fixture.provenance_bundle.clone(),
                        compatibility_suite: valid_fixture.compatibility_suite.clone(),
                        signer_key_commitment: valid_fixture.signer_key_commitment.clone(),
                        rotation_anchor: None,
                        single_use_ticket: None,
                    },
                },
            )
            .await
            .err()
            .ok_or("expected downgrade err")?;
        let cross_slot_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: normal_plan.clone(),
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: valid_fixture.signed_bundle.clone(),
                        provenance_bundle: bad_prov,
                        compatibility_suite: valid_fixture.compatibility_suite.clone(),
                        signer_key_commitment: valid_fixture.signer_key_commitment.clone(),
                        rotation_anchor: None,
                        single_use_ticket: None,
                    },
                },
            )
            .await
            .err()
            .ok_or("expected cross-slot err")?;
        let revoked_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: revoked_plan,
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: valid_fixture.signed_bundle,
                        provenance_bundle: valid_fixture.provenance_bundle,
                        compatibility_suite: valid_fixture.compatibility_suite,
                        signer_key_commitment: valid_fixture.signer_key_commitment,
                        rotation_anchor: None,
                        single_use_ticket: None,
                    },
                },
            )
            .await
            .err()
            .ok_or("expected revoked err")?;
        let forged_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: normal_plan.clone(),
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: forged_sig_fixture.signed_bundle,
                        provenance_bundle: forged_sig_fixture.provenance_bundle,
                        compatibility_suite: forged_sig_fixture.compatibility_suite,
                        signer_key_commitment: forged_sig_fixture.signer_key_commitment,
                        rotation_anchor: None,
                        single_use_ticket: None,
                    },
                },
            )
            .await
            .err()
            .ok_or("expected forged err")?;
        let missing_ts_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: normal_plan.clone(),
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: missing_ts_fixture.signed_bundle,
                        provenance_bundle: missing_ts_fixture.provenance_bundle,
                        compatibility_suite: missing_ts_fixture.compatibility_suite,
                        signer_key_commitment: missing_ts_fixture.signer_key_commitment,
                        rotation_anchor: None,
                        single_use_ticket: None,
                    },
                },
            )
            .await
            .err()
            .ok_or("expected missing ts err")?;
        let wvt_err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams {
                    plan_params: normal_plan,
                },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: wvt_revoked_fixture.signed_bundle,
                        provenance_bundle: wvt_revoked_fixture.provenance_bundle,
                        compatibility_suite: wvt_revoked_fixture.compatibility_suite,
                        signer_key_commitment: wvt_revoked_fixture.signer_key_commitment,
                        rotation_anchor: None,
                        single_use_ticket: None,
                    },
                },
            )
            .await
            .err()
            .ok_or("expected wvt err")?;

        // Assert
        assert_eq!(
            downgrade_err
                .downcast_member_source_ref::<AuthenticodeVerifierError>()
                .map(AuthenticodeVerifierError::failure),
            Some(&AuthenticodeVerifierFailure::DowngradeRefused {
                candidate_version: base_mint.release_version,
                floor_version: floor,
                policy: DowngradeComparisonPolicy::RequireStrictUpgrade,
            })
        );
        assert_eq!(
            cross_slot_err
                .downcast_member_source_ref::<AuthenticodeVerifierError>()
                .map(AuthenticodeVerifierError::failure),
            Some(&AuthenticodeVerifierFailure::CrossSlotBindingMismatch {
                relation: ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
            })
        );
        assert_eq!(
            revoked_err
                .downcast_member_source_ref::<AuthenticodeVerifierError>()
                .map(AuthenticodeVerifierError::failure),
            Some(&AuthenticodeVerifierFailure::UntrustedOrRevokedSigner {
                lifecycle_state: Some(SigningKeyLifecycleState::Revoked),
                timestamp_decision: Some(SignerTimestampDecision::SignerRevoked),
            })
        );
        assert_eq!(
            forged_err
                .downcast_member_source_ref::<AuthenticodeVerifierError>()
                .map(AuthenticodeVerifierError::failure),
            Some(&AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
            })
        );
        assert_eq!(
            missing_ts_err
                .downcast_member_source_ref::<AuthenticodeVerifierError>()
                .map(AuthenticodeVerifierError::failure),
            Some(
                &AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                    detail: AuthenticodeTimestampDetail::MissingCountersignature,
                }
            )
        );
        assert!(matches!(
            wvt_err
                .downcast_member_source_ref::<AuthenticodeVerifierError>()
                .map(AuthenticodeVerifierError::failure),
            Some(AuthenticodeVerifierFailure::WinVerifyTrustRefused {
                detail: AuthenticodeTrustDetail::CertificateRevoked,
                ..
            })
        ));
        Ok(())
    })
}

/// Covers: SI-04@v2, XA-04, XA-08@v2, S30@v2, BRANCH-VERIFY-CRYPTO-TIMESTAMP-OR-DIGEST-REFUSED
/// Contract: Missing code-signing EKU, excessive chain depth, unsupported digest algorithm, embedded digest mismatch, corrupted RFC 3161 imprint, untrusted TSA, and excessive clock skew each map to their exact AuthenticodeVerifierFailure variant.
/// Arrange: operational adapter, P-256 signer, and seven individually tampered Authenticode fixtures.
/// Act: invoke verify_artifact on each fixture.
/// Assert: each call returns the exact expected Pkcs7StructureInvalid, ArtifactDigestMismatch, or CountersignatureTimestampInvalid detail.
#[test]
fn verify_artifact_covers_pkcs7_eku_chain_digest_and_rfc3161_imprint_tsa_clock_skew_refusals()
-> Result<(), Box<dyn Error>> {
    block_on_test(false, async {
        // Arrange
        let adapter = build_authenticode_verifier_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides::default(),
        );
        let signer = AuthenticodeTestSigner::from_p256_seed([0x45_u8; 32]).ok_or("p256 signer")?;
        let signer_id = signer.trusted_signer_key_id().ok_or("signer id")?;
        let plan_params = make_plan_params(
            signer_id,
            make_active_rule()?,
            NativeArtifactRole::StandaloneExecutable,
            SingleUseTicketRequirement::NotRequired,
        )?;
        let cases: Vec<(
            AuthenticodeFixtureMintOverrides,
            AuthenticodeVerifierFailure,
        )> = vec![
            (
                AuthenticodeFixtureMintOverrides {
                    signer: Some(signer.clone()),
                    pkcs7_digest_alg: Some(9_u8),
                    ..AuthenticodeFixtureMintOverrides::default()
                },
                AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                    detail: AuthenticodeCryptoDetail::UnsupportedDigestAlgorithm,
                },
            ),
            (
                AuthenticodeFixtureMintOverrides {
                    signer: Some(signer.clone()),
                    eku_flags: Some(0_u8),
                    ..AuthenticodeFixtureMintOverrides::default()
                },
                AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                    detail: AuthenticodeCryptoDetail::CodeSigningEkuAbsent,
                },
            ),
            (
                AuthenticodeFixtureMintOverrides {
                    signer: Some(signer.clone()),
                    chain_depth: Some(9_u8),
                    ..AuthenticodeFixtureMintOverrides::default()
                },
                AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                    detail: AuthenticodeCryptoDetail::CertificateChainUntrusted,
                },
            ),
            (
                AuthenticodeFixtureMintOverrides {
                    signer: Some(signer.clone()),
                    embedded_digest_override: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..AuthenticodeFixtureMintOverrides::default()
                },
                AuthenticodeVerifierFailure::ArtifactDigestMismatch,
            ),
            (
                AuthenticodeFixtureMintOverrides {
                    signer: Some(signer.clone()),
                    corrupt_imprint: Some(true),
                    ..AuthenticodeFixtureMintOverrides::default()
                },
                AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                    detail: AuthenticodeTimestampDetail::ImprintDigestMismatch,
                },
            ),
            (
                AuthenticodeFixtureMintOverrides {
                    signer: Some(signer.clone()),
                    tsa_trust_flags: Some(0_u8),
                    ..AuthenticodeFixtureMintOverrides::default()
                },
                AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                    detail: AuthenticodeTimestampDetail::UntrustedTimestampAuthority,
                },
            ),
            (
                AuthenticodeFixtureMintOverrides {
                    signer: Some(signer),
                    token_signed_at_override: Some(1_700_000_999_000),
                    ..AuthenticodeFixtureMintOverrides::default()
                },
                AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                    detail: AuthenticodeTimestampDetail::MalformedRfc3161Token,
                },
            ),
        ];

        for (overrides, expected) in cases {
            let mint_params =
                build_authenticode_fixture_mint_params(overrides).ok_or("mint params")?;
            let fixture = mint_authenticode_fixture(&mint_params).ok_or("fixture")?;

            // Act
            let err = adapter
                .verify_artifact(
                    ArtifactVerifierPortParams {
                        plan_params: plan_params.clone(),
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
                .ok_or("expected refusal")?;

            // Assert
            assert_eq!(
                err.downcast_member_source_ref::<AuthenticodeVerifierError>()
                    .map(AuthenticodeVerifierError::failure),
                Some(&expected)
            );
        }
        Ok(())
    })
}

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, RO-04, RO-05@v2, BRANCH-VERIFY-SLOT-RECEIPT-DECODE-REFUSED
/// Contract: Corrupted canonical wire frames under an accepted AuthenticodeSignedBinary form fail receipt decoding with DeclarationReceiptInvalid and preserve SingleUseWrapper unconsumed.
/// Arrange: operational adapter, P-256 signer, deterministic malformed SignedArtifactBundle from arb_malformed_signed_artifact_bundle, valid provenance/suite/signer commitment, and a VerificationSecret ticket.
/// Act: invoke verify_artifact with the malformed bundle slot.
/// Assert: returns ValueRefusal with downcastable AuthenticodeVerifierFailure::DeclarationReceiptInvalid and unconsumed SingleUseWrapper ticket.
#[test]
fn verify_artifact_refuses_corrupted_slot_receipt_preserving_ticket() -> Result<(), Box<dyn Error>>
{
    block_on_test(false, async {
        // Arrange
        let adapter = build_authenticode_verifier_adapter(
            AuthenticodeArtifactVerifierAdapterParamsOverrides::default(),
        );
        let signer = AuthenticodeTestSigner::from_p256_seed([0x46_u8; 32]).ok_or("p256 signer")?;
        let signer_id = signer.trusted_signer_key_id().ok_or("signer id")?;
        let mint_params =
            build_authenticode_fixture_mint_params(AuthenticodeFixtureMintOverrides {
                signer: Some(signer),
                ..AuthenticodeFixtureMintOverrides::default()
            })
            .ok_or("mint params")?;
        let fixture = mint_authenticode_fixture(&mint_params).ok_or("mint fixture")?;
        let mut runner = TestRunner::deterministic();
        let malformed_bundle = arb_malformed_signed_artifact_bundle(
            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
        )
        .new_tree(&mut runner)
        .map_err(|reason| format!("failed to generate malformed bundle: {reason}"))?
        .current();
        let plan_params = make_plan_params(
            signer_id,
            make_active_rule()?,
            NativeArtifactRole::StandaloneExecutable,
            SingleUseTicketRequirement::RequireVerificationSecret,
        )?;

        // Act
        let err = adapter
            .verify_artifact(
                ArtifactVerifierPortParams { plan_params },
                ArtifactVerifierPortPayload {
                    execution_context: make_execution_context(
                        IdempotencyScopeKind::StageExecution,
                    )?,
                    input: ArtifactVerifierInput {
                        signed_bundle: malformed_bundle,
                        provenance_bundle: fixture.provenance_bundle,
                        compatibility_suite: fixture.compatibility_suite,
                        signer_key_commitment: fixture.signer_key_commitment,
                        rotation_anchor: None,
                        single_use_ticket: Some(make_secret_ticket(b"DECODE_TICKET_01")?),
                    },
                },
            )
            .await
            .err()
            .ok_or("expected receipt decode refusal")?;

        // Assert
        assert_eq!(err.disposition(), ArtifactVerifierDisposition::ValueRefusal);
        assert!(matches!(
            err.downcast_member_source_ref::<AuthenticodeVerifierError>()
                .map(AuthenticodeVerifierError::failure),
            Some(AuthenticodeVerifierFailure::DeclarationReceiptInvalid(_))
        ));
        assert!(err.into_unconsumed_single_use_ticket().is_some());
        Ok(())
    })
}
