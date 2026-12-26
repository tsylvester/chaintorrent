//! Unit tests for `run_artifact_verifier_port_contract` success across `Authenticode` and `AppleNotarization` production verifiers.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprintConstructorParamsOverrides,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigestOverrides, SecretFormDescriptor, build_keyed_digest,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    SignatureSchemeId, build_handshake_key_commitment, build_handshake_key_commitment_view,
};

use crate::call::{
    ArtifactVerifierAcceptedContractCaseOverrides,
    ArtifactVerifierConsumerContractPayloadOverrides,
    ArtifactVerifierConsumerContractSuccessReturnOverrides,
    ArtifactVerifierUnacceptedFormContractCaseOverrides,
    ArtifactVerifierValueRefusalContractCaseOverrides,
    build_artifact_verifier_accepted_contract_case,
    build_artifact_verifier_consumer_contract_payload,
    build_artifact_verifier_consumer_contract_success_return,
    build_artifact_verifier_unaccepted_form_contract_case,
    build_artifact_verifier_value_refusal_contract_case,
};
use crate::declaration::{
    ArtifactTargetOs, ArtifactVerifierDeclarationConstructorParamsOverrides,
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputOverrides, ArtifactVerifierInputSlot,
    ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleFormDescriptor,
    SignedArtifactBundleReceiptParamsOverrides, SignerKeyTrustRuleConstructorParamsOverrides,
    SignerKeyTrustRuleSpec, SingleUseTicketRequirement,
    TrustedSignerKeyIdConstructorParamsOverrides, arb_malformed_signed_artifact_bundle,
    build_artifact_verifier_declaration, build_artifact_verifier_execution_context,
    build_artifact_verifier_input, build_artifact_verifier_plan_params,
    build_signed_artifact_bundle, build_signed_artifact_bundle_receipt_params,
    build_signer_key_trust_rule, build_trusted_signer_key_id,
};

use super::test::{
    ACTIVE_SIGNER_BYTE, DEFAULT_SUITE_BYTE, HISTORICAL_SIGNER_BYTE, REVOKED_SIGNER_BYTE,
    poll_send_future, sample_from_strategy,
};
use super::{
    ArtifactVerifierKeyReplayContractCaseOverrides, ArtifactVerifierPortContractDepsOverrides,
    ArtifactVerifierPortContractParamsOverrides, ArtifactVerifierPortContractPayloadOverrides,
    ArtifactVerifierPortContractSuccessReturnOverrides,
    ArtifactVerifierPreEffectFailureContractCaseOverrides,
    ArtifactVerifierSubstituteConstructorParamsOverrides, KeyFingerprintTrackingExpectation,
    MintSignedArtifactParamsOverrides, build_artifact_verifier_key_replay_contract_case,
    build_artifact_verifier_port_contract_deps, build_artifact_verifier_port_contract_params,
    build_artifact_verifier_port_contract_payload,
    build_artifact_verifier_port_contract_success_return,
    build_artifact_verifier_pre_effect_failure_contract_case,
    build_in_memory_artifact_verifier_port_substitute, build_mint_signed_artifact_params,
    run_artifact_verifier_port_contract,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PORT-CONTRACT-ALL-OBLIGATIONS-VERIFIED
/// Contract: run_artifact_verifier_port_contract passes for both Authenticode (Windows) and AppleNotarization (macOS) production verifiers with exact verified case counts and recovered single-use ticket counts.
/// Arrange: operational and pre-effect port-contract deps plus minted Authenticode and AppleNotarization payloads carrying active, historical, revoked, forged, replay, conflict, and pre-effect cases.
/// Act: invoke run_artifact_verifier_port_contract for Authenticode and AppleNotarization under TracksSeenExecutionKeys.
/// Assert: both return Ok equal to the exact expected ArtifactVerifierPortContractSuccessReturn.
#[test]
fn port_contract_passes_for_authenticode_and_apple_notarization() {
    // Arrange
    let expected_tracked_summary = build_artifact_verifier_port_contract_success_return(
        ArtifactVerifierPortContractSuccessReturnOverrides {
            consumer_summary: Some(build_artifact_verifier_consumer_contract_success_return(
                ArtifactVerifierConsumerContractSuccessReturnOverrides {
                    recovered_single_use_ticket_count: Some(2),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
    };
    let suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([DEFAULT_SUITE_BYTE; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let active_signer_commitment =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some([ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
            ..Default::default()
        });
    let historical_signer_commitment =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some([HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
            ..Default::default()
        });
    let revoked_signer_commitment =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some([REVOKED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
            ..Default::default()
        });
    let trusted_signers = BTreeMap::from([
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides::default()),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default()),
        ),
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some([HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
                spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                    valid_from_unix_millis: 1_699_000_000_000,
                    retired_at_unix_millis: 1_700_000_005_000,
                }),
            }),
        ),
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some([REVOKED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
                spec: Some(SignerKeyTrustRuleSpec::Revoked {
                    revoked_at_unix_millis: 1_700_000_001_000,
                }),
            }),
        ),
    ]);

    // Act & Assert
    for (verifier, bundle_form, target_os) in [
        (
            ArtifactVerifierIdentifier::Authenticode,
            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
            ArtifactTargetOs::Windows,
        ),
        (
            ArtifactVerifierIdentifier::AppleNotarization,
            SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
            ArtifactTargetOs::Macos,
        ),
    ] {
        let deps = build_artifact_verifier_port_contract_deps(
            ArtifactVerifierPortContractDepsOverrides::default(),
        );
        let substitute = build_in_memory_artifact_verifier_port_substitute(
            ArtifactVerifierSubstituteConstructorParamsOverrides {
                declaration: Some(build_artifact_verifier_declaration(
                    ArtifactVerifierDeclarationConstructorParamsOverrides {
                        identifier: Some(verifier),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let plan_no_ticket = build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                target_os: Some(target_os),
                trusted_signers: Some(trusted_signers.clone()),
                ..Default::default()
            },
        );
        let plan_with_ticket = build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                target_os: Some(target_os),
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                trusted_signers: Some(trusted_signers.clone()),
                ..Default::default()
            },
        );
        let active_mint = substitute
            .mint_signed_artifact(build_mint_signed_artifact_params(
                MintSignedArtifactParamsOverrides {
                    bundle_form: Some(bundle_form),
                    ..Default::default()
                },
            ))
            .expect("active verifier artifact mint succeeds");
        let historical_mint = substitute
            .mint_signed_artifact(build_mint_signed_artifact_params(
                MintSignedArtifactParamsOverrides {
                    bundle_form: Some(bundle_form),
                    signer_key_commitment: Some([HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                    signed_at_unix_millis: Some(1_700_000_002_000),
                    ..Default::default()
                },
            ))
            .expect("historical verifier artifact mint succeeds");
        let revoked_mint = substitute
            .mint_signed_artifact(build_mint_signed_artifact_params(
                MintSignedArtifactParamsOverrides {
                    bundle_form: Some(bundle_form),
                    signer_key_commitment: Some([REVOKED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            ))
            .expect("revoked verifier artifact mint succeeds");
        let mut forged_view = active_mint
            .signed_bundle
            .decode_receipt(build_signed_artifact_bundle_receipt_params(
                SignedArtifactBundleReceiptParamsOverrides {
                    accepted_form: Some(bundle_form),
                },
            ))
            .expect("minted bundle decodes");
        forged_view.signature_bundle_bytes[0] ^= 0xFF;
        let forged_bundle =
            build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
                form_descriptor: Some(bundle_form),
                view: Some(forged_view),
            });

        let replay_key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([0x27; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some([0x27; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                ..Default::default()
            });
        let replay_ctx = build_artifact_verifier_execution_context(
            ArtifactVerifierExecutionContextConstructorParamsOverrides {
                idempotency_key: Some(replay_key),
                input_fingerprint: Some(build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides {
                        digest: Some(build_keyed_digest(KeyedDigestOverrides {
                            bytes: Some([0x28; 64]),
                        })),
                    },
                )),
            },
        );
        let conflict_ctx = build_artifact_verifier_execution_context(
            ArtifactVerifierExecutionContextConstructorParamsOverrides {
                idempotency_key: Some(replay_key),
                input_fingerprint: Some(build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides {
                        digest: Some(build_keyed_digest(KeyedDigestOverrides {
                            bytes: Some([0x29; 64]),
                        })),
                    },
                )),
            },
        );

        let accepted_case = build_artifact_verifier_accepted_contract_case(
            ArtifactVerifierAcceptedContractCaseOverrides {
                plan_params: Some(plan_with_ticket.clone()),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(active_mint.signed_bundle.clone()),
                        provenance_bundle: Some(active_mint.provenance_bundle.clone()),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(active_signer_commitment.clone()),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ticket_form),
                                material: None,
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let unaccepted_case = build_artifact_verifier_unaccepted_form_contract_case(
            ArtifactVerifierUnacceptedFormContractCaseOverrides {
                plan_params: Some(plan_no_ticket.clone()),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(build_signed_artifact_bundle(
                            SignedArtifactBundleConstructorParamsOverrides {
                                form_descriptor: Some(
                                    SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                                ),
                                view: None,
                            },
                        )),
                        provenance_bundle: Some(active_mint.provenance_bundle.clone()),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(active_signer_commitment.clone()),
                        ..Default::default()
                    },
                )),
                expected_offending_slot: Some(Some(ArtifactVerifierInputSlot::SignedBundle)),
                ..Default::default()
            },
        );
        let boundary_case = build_artifact_verifier_value_refusal_contract_case(
            ArtifactVerifierValueRefusalContractCaseOverrides {
                plan_params: Some(build_artifact_verifier_plan_params(
                    ArtifactVerifierPlanParamsConstructorParamsOverrides {
                        target_os: Some(target_os),
                        single_use_ticket_policy: Some(
                            SingleUseTicketRequirement::RequireVerificationSecret,
                        ),
                        trusted_signers: Some(trusted_signers.clone()),
                        max_artifact_bytes: Some(1_024),
                        ..Default::default()
                    },
                )),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(active_mint.signed_bundle.clone()),
                        provenance_bundle: Some(active_mint.provenance_bundle.clone()),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(active_signer_commitment.clone()),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ticket_form),
                                material: None,
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let malformed_case = build_artifact_verifier_value_refusal_contract_case(
            ArtifactVerifierValueRefusalContractCaseOverrides {
                plan_params: Some(plan_with_ticket.clone()),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(sample_from_strategy(
                            arb_malformed_signed_artifact_bundle(bundle_form),
                        )),
                        provenance_bundle: Some(active_mint.provenance_bundle.clone()),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(active_signer_commitment.clone()),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ticket_form),
                                material: None,
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let consumer_contract = build_artifact_verifier_consumer_contract_payload(
            ArtifactVerifierConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![accepted_case]),
                unaccepted_form_cases: Some(vec![unaccepted_case]),
                boundary_refusal_cases: Some(vec![boundary_case]),
                malformed_or_invalid_value_cases: Some(vec![malformed_case]),
            },
        );
        let historical_case = build_artifact_verifier_accepted_contract_case(
            ArtifactVerifierAcceptedContractCaseOverrides {
                plan_params: Some(plan_no_ticket.clone()),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(historical_mint.signed_bundle),
                        provenance_bundle: Some(historical_mint.provenance_bundle),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(historical_signer_commitment.clone()),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let revoked_case = build_artifact_verifier_value_refusal_contract_case(
            ArtifactVerifierValueRefusalContractCaseOverrides {
                plan_params: Some(plan_with_ticket.clone()),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(revoked_mint.signed_bundle),
                        provenance_bundle: Some(revoked_mint.provenance_bundle),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(revoked_signer_commitment.clone()),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ticket_form),
                                material: None,
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let forged_case = build_artifact_verifier_value_refusal_contract_case(
            ArtifactVerifierValueRefusalContractCaseOverrides {
                plan_params: Some(plan_with_ticket.clone()),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(forged_bundle),
                        provenance_bundle: Some(active_mint.provenance_bundle.clone()),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(active_signer_commitment.clone()),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ticket_form),
                                material: None,
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let replay_initial = build_artifact_verifier_accepted_contract_case(
            ArtifactVerifierAcceptedContractCaseOverrides {
                plan_params: Some(plan_no_ticket.clone()),
                execution_context: Some(replay_ctx),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(active_mint.signed_bundle.clone()),
                        provenance_bundle: Some(active_mint.provenance_bundle.clone()),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(active_signer_commitment.clone()),
                        ..Default::default()
                    },
                )),
            },
        );
        let replay_matching = build_artifact_verifier_accepted_contract_case(
            ArtifactVerifierAcceptedContractCaseOverrides {
                plan_params: Some(plan_no_ticket),
                execution_context: Some(replay_ctx),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(active_mint.signed_bundle.clone()),
                        provenance_bundle: Some(active_mint.provenance_bundle.clone()),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(active_signer_commitment.clone()),
                        ..Default::default()
                    },
                )),
            },
        );
        let replay_conflict = build_artifact_verifier_value_refusal_contract_case(
            ArtifactVerifierValueRefusalContractCaseOverrides {
                plan_params: Some(plan_with_ticket.clone()),
                execution_context: Some(conflict_ctx),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(active_mint.signed_bundle.clone()),
                        provenance_bundle: Some(active_mint.provenance_bundle.clone()),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(active_signer_commitment.clone()),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ticket_form),
                                material: None,
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            },
        );
        let replay_case = build_artifact_verifier_key_replay_contract_case(
            ArtifactVerifierKeyReplayContractCaseOverrides {
                initial_accepted_case: Some(replay_initial),
                matching_replay_case: Some(replay_matching),
                conflicting_fingerprint_case: Some(Some(replay_conflict)),
            },
        );
        let pre_effect_case = build_artifact_verifier_pre_effect_failure_contract_case(
            ArtifactVerifierPreEffectFailureContractCaseOverrides {
                plan_params: Some(plan_with_ticket),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(active_mint.signed_bundle),
                        provenance_bundle: Some(active_mint.provenance_bundle),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(active_signer_commitment.clone()),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ticket_form),
                                material: None,
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let payload = build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides {
                consumer_contract: Some(consumer_contract),
                historical_rotated_key_cases: Some(vec![historical_case]),
                revoked_or_expired_signer_cases: Some(vec![revoked_case]),
                forged_or_tampered_artifact_cases: Some(vec![forged_case]),
                idempotent_key_replay_cases: Some(vec![replay_case]),
                pre_effect_failure_cases: Some(vec![pre_effect_case]),
            },
        );
        let summary = poll_send_future(run_artifact_verifier_port_contract(
            &deps,
            build_artifact_verifier_port_contract_params(
                ArtifactVerifierPortContractParamsOverrides {
                    verifier: Some(verifier),
                    fingerprint_tracking: Some(
                        KeyFingerprintTrackingExpectation::TracksSeenExecutionKeys,
                    ),
                },
            ),
            payload,
        ))
        .expect("port contract must pass for every closed production verifier");
        assert_eq!(summary, expected_tracked_summary);
    }
} // port_contract_passes_for_authenticode_and_apple_notarization
