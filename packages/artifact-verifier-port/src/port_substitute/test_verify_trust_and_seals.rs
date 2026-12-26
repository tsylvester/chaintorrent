//! Unit tests for `IArtifactVerifierPort::verify_artifact` signer trust, authority revocation, and transparency sequence floor refusals.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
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

use crate::declaration::{
    ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignerKeyTrustRuleConstructorParamsOverrides, SignerKeyTrustRuleSpec, SignerTimestampDecision,
    SingleUseTicketRequirement, TrustedSignerKeyIdConstructorParamsOverrides,
    build_artifact_verifier_input, build_artifact_verifier_plan_params,
    build_signer_key_trust_rule, build_trusted_signer_key_id,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRecoveryAction,
    build_artifact_verifier_error,
};
use crate::port::{
    ArtifactVerifierPortParamsOverrides, ArtifactVerifierPortPayloadOverrides,
    build_artifact_verifier_port_params, build_artifact_verifier_port_payload,
};

use super::test::{
    ACTIVE_SIGNER_BYTE, DEFAULT_SUITE_BYTE, HISTORICAL_SIGNER_BYTE, REVOKED_SIGNER_BYTE,
    VerifyMemberRefusalCheck, assert_verify_member_refusal,
};
use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    ArtifactVerifierSubstituteTransition, MintSignedArtifactParamsOverrides,
    build_artifact_verifier_substitute_member_error,
    build_in_memory_artifact_verifier_port_substitute, build_mint_signed_artifact_params,
};

/// Covers: SI-04@v3, XA-08@v3, BRANCH-VERIFY-SIGNER-TRUST-OR-REVOCATION-REFUSED@v4
/// Contract: verify_artifact refuses untrusted signer keys, authority-revoked signers, expired/revoked signing timestamps, authority-revoked artifact digests, and below-floor transparency sequences fail-closed with ValueRefusal and unconsumed tickets.
/// Arrange: operational substitute with untrusted signer, authority-revoked signer, post-retirement timestamp, revoked artifact digest, and sequence below floor 10.
/// Act: invoke verify_artifact across all six signer/revocation/sequence failure cases.
/// Assert: each case returns exact whole ValueRefusal error with downcastable member reason and recovers its intact VerificationSecret ticket by value.
#[test]
fn verify_artifact_refuses_untrusted_revoked_expired_and_low_sequence_inputs() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            minimum_transparency_sequence: Some(10),
            ..Default::default()
        },
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let plan =
        build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            trusted_signers: Some(BTreeMap::from([
                (
                    build_trusted_signer_key_id(
                        TrustedSignerKeyIdConstructorParamsOverrides::default(),
                    ),
                    build_signer_key_trust_rule(
                        SignerKeyTrustRuleConstructorParamsOverrides::default(),
                    ),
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
            ])),
            ..Default::default()
        });
    let suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([DEFAULT_SUITE_BYTE; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let revoked_digest = [0xB7_u8; BYTES64_IDENTIFIER_BYTES];
    let _snap = substitute
        .apply_transition(ArtifactVerifierSubstituteTransition::RevokeArtifactDigest {
            artifact_sha512_digest: revoked_digest,
        })
        .expect("RevokeArtifactDigest succeeds");

    // Act & Assert — five pre-signer-revocation cases
    for (case_name, mint_overrides, signer_byte, reason, ticket_bytes) in [
        (
            "untrusted_signer_key",
            MintSignedArtifactParamsOverrides {
                signer_key_commitment: Some([0x98_u8; BYTES64_IDENTIFIER_BYTES]),
                transparency_or_ticket_sequence: Some(12),
                ..Default::default()
            },
            0x98_u8,
            ArtifactVerifierSubstituteMemberReason::UntrustedSignerKey {
                scheme_id: SignatureSchemeId::MlDsa87,
            },
            *b"UNTRUSTED_TK_001",
        ),
        (
            "expired_historical_signer",
            MintSignedArtifactParamsOverrides {
                signer_key_commitment: Some([HISTORICAL_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                signed_at_unix_millis: Some(1_700_000_009_000),
                transparency_or_ticket_sequence: Some(12),
                ..Default::default()
            },
            HISTORICAL_SIGNER_BYTE,
            ArtifactVerifierSubstituteMemberReason::SignerTimestampRefused {
                decision: SignerTimestampDecision::ExceedsKeyRetirement,
                signed_at_unix_millis: 1_700_000_009_000,
            },
            *b"EXPIRED_TK_00002",
        ),
        (
            "plan_revoked_signer",
            MintSignedArtifactParamsOverrides {
                signer_key_commitment: Some([REVOKED_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                transparency_or_ticket_sequence: Some(12),
                ..Default::default()
            },
            REVOKED_SIGNER_BYTE,
            ArtifactVerifierSubstituteMemberReason::SignerTimestampRefused {
                decision: SignerTimestampDecision::SignerRevoked,
                signed_at_unix_millis: 1_700_000_010_000,
            },
            *b"PLAN_REV_TK_0003",
        ),
        (
            "low_transparency_sequence",
            MintSignedArtifactParamsOverrides {
                transparency_or_ticket_sequence: Some(5),
                ..Default::default()
            },
            ACTIVE_SIGNER_BYTE,
            ArtifactVerifierSubstituteMemberReason::ProvenanceSequenceBelowFloor {
                minimum_sequence: 10,
                actual_sequence: 5,
            },
            *b"LOW_SEQ_TK_00004",
        ),
        (
            "authority_revoked_artifact_digest",
            MintSignedArtifactParamsOverrides {
                artifact_sha512_digest: Some(revoked_digest),
                transparency_or_ticket_sequence: Some(12),
                ..Default::default()
            },
            ACTIVE_SIGNER_BYTE,
            ArtifactVerifierSubstituteMemberReason::ArtifactDigestRevokedByAuthority,
            *b"REV_ART_TK_00005",
        ),
    ] {
        let minted = substitute
            .mint_signed_artifact(build_mint_signed_artifact_params(mint_overrides))
            .expect("mint succeeds");
        let expected_member_error = build_artifact_verifier_substitute_member_error(
            ArtifactVerifierSubstituteMemberErrorParamsOverrides {
                reason: Some(reason),
                ..Default::default()
            },
        );
        assert_verify_member_refusal(VerifyMemberRefusalCheck {
            case_name,
            port: &substitute,
            params: build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            payload: build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(minted.signed_bundle),
                        provenance_bundle: Some(minted.provenance_bundle),
                        compatibility_suite: Some(suite.clone()),
                        signer_key_commitment: Some(build_handshake_key_commitment(
                            HandshakeKeyCommitmentConstructorParamsOverrides {
                                view: Some(build_handshake_key_commitment_view(
                                    HandshakeKeyCommitmentViewOverrides {
                                        commitment: Some([signer_byte; BYTES64_IDENTIFIER_BYTES]),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        )),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ticket_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(ticket_bytes.to_vec()),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            expected_error: build_artifact_verifier_error(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                    cause: Some(ArtifactVerifierErrorCause::MemberSource {
                        verifier: ArtifactVerifierIdentifier::Sigstore,
                        source: Box::new(expected_member_error.clone()),
                    }),
                    unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ticket_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(ticket_bytes.to_vec()),
                                },
                            ))),
                        },
                    ))),
                },
            ),
            expected_recovery: ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
            expected_member_error,
            expected_ticket: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ticket_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(ticket_bytes.to_vec()),
                    },
                ))),
            }),
        });
    }

    // Act & Assert — authority-revoked signer key
    let _snap = substitute
        .apply_transition(ArtifactVerifierSubstituteTransition::RevokeSignerKey {
            signer_key_id: build_trusted_signer_key_id(
                TrustedSignerKeyIdConstructorParamsOverrides::default(),
            ),
        })
        .expect("RevokeSignerKey succeeds");
    let auth_rev_mint = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                transparency_or_ticket_sequence: Some(12),
                ..Default::default()
            },
        ))
        .expect("mint succeeds");
    let auth_rev_member_error = build_artifact_verifier_substitute_member_error(
        ArtifactVerifierSubstituteMemberErrorParamsOverrides {
            reason: Some(
                ArtifactVerifierSubstituteMemberReason::SignerRevokedByAuthority {
                    scheme_id: SignatureSchemeId::MlDsa87,
                },
            ),
            ..Default::default()
        },
    );
    assert_verify_member_refusal(VerifyMemberRefusalCheck {
        case_name: "authority_revoked_signer",
        port: &substitute,
        params: build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
            plan_params: Some(plan),
        }),
        payload: build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(auth_rev_mint.signed_bundle),
                    provenance_bundle: Some(auth_rev_mint.provenance_bundle),
                    compatibility_suite: Some(suite),
                    signer_key_commitment: Some(build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides {
                            view: Some(build_handshake_key_commitment_view(
                                HandshakeKeyCommitmentViewOverrides {
                                    commitment: Some(
                                        [ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES],
                                    ),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ticket_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(b"AUTH_REV_TK_0006".to_vec()),
                                },
                            ))),
                        },
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        expected_error: build_artifact_verifier_error(
            ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::MemberSource {
                    verifier: ArtifactVerifierIdentifier::Sigstore,
                    source: Box::new(auth_rev_member_error.clone()),
                }),
                unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ticket_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(b"AUTH_REV_TK_0006".to_vec()),
                            },
                        ))),
                    },
                ))),
            },
        ),
        expected_recovery: ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
        expected_member_error: auth_rev_member_error,
        expected_ticket: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"AUTH_REV_TK_0006".to_vec()),
                },
            ))),
        }),
    });
} // verify_artifact_refuses_untrusted_revoked_expired_and_low_sequence_inputs
