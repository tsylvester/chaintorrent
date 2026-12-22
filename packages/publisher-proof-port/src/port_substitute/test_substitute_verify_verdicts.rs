//! Unit tests for healthy Provenance and MaintainerOauth verdict synthesis, overrides, cancel-safe drop, and invocation-history capping in [`super`].

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::declaration::{
    MaintainerOauthEvidenceViewOverrides, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceView, PublisherProofIdentifier, PublisherProofPurpose,
    PublisherProofVerdictReceiptParams, PublisherProofVerdictView,
    SigstoreProvenanceEvidenceViewOverrides, build_maintainer_oauth_evidence_view,
    build_publisher_proof_evidence_product, build_sigstore_provenance_evidence_view,
};
use crate::error::{
    PublisherProofDisposition, PublisherProofError, PublisherProofMemberSourceErrorParams,
};
use crate::port::{
    IPublisherProofPort, PublisherProofPortParams, PublisherProofPortPayloadOverrides,
    build_publisher_proof_port_payload,
};

use super::interface::{
    InMemoryPublisherProofPortSubstitute, MAX_RECORDED_INVOCATIONS,
    MAX_SUBSTITUTE_TIMESTAMP_SECONDS, PublisherProofClaimSetOverrideParams,
    PublisherProofPackageKey, PublisherProofPrincipalAuthorityKey,
    PublisherProofSubstituteMemberError,
};
use super::mock::{
    PublisherProofSubstituteConstructorParamsOverrides,
    PublisherProofSubstituteInitialStateOverrides, build_in_memory_publisher_proof_port_substitute,
    build_publisher_proof_substitute_initial_state,
};
use super::test_harness::{
    declaration_for, evidence_form_for, malformed_evidence, plan_for, poll_ready,
    verification_token,
};

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERIFY-PROVENANCE-VERDICT-EMITTED
/// Contract: Provenance verify_proof emits receipt-decodable verdicts honoring claim-set overrides, ExplicitPublishing count == 1, EscrowClaim multi-version counts, bounded timestamps/windows, cancel-safe drop, and MAX_RECORDED_INVOCATIONS capping.
/// Arrange: Provenance substitute configured with claim-set override (escrow count 7), fixed timestamp, and validity window override alongside ExplicitPublishing and EscrowClaim evidence.
/// Act: drop an unpolled future, verify ExplicitPublishing and EscrowClaim evidence, and verify bounded recorded_invocations across MAX_RECORDED_INVOCATIONS + 2 calls.
/// Assert: dropped future mutates zero state, ExplicitPublishing emits covered_version_count == 1, EscrowClaim emits 7 with override claim_set_root and exact sigstore_bundle_digest, and recorded_invocations caps at MAX_RECORDED_INVOCATIONS while total_invocations saturates upward.
#[test]
fn verify_proof_emits_provenance_verdicts_honors_overrides_and_caps_history() {
    // Arrange
    let custom_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xAB_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let explicit_view =
        build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
            purpose: Some(PublisherProofPurpose::ExplicitPublishing),
            presented_at_unix_seconds: Some(u64::MAX),
            ..Default::default()
        });
    let escrow_view =
        build_sigstore_provenance_evidence_view(SigstoreProvenanceEvidenceViewOverrides {
            purpose: Some(PublisherProofPurpose::EscrowClaim),
            ..Default::default()
        });
    let pkg = PublisherProofPackageKey {
        package_namespace: explicit_view.package_namespace.clone(),
        package_name: explicit_view.package_name.clone(),
    };
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides {
            initial_state: Some(build_publisher_proof_substitute_initial_state(
                PublisherProofSubstituteInitialStateOverrides {
                    verdict_validity_window_seconds: Some(Some(1_800)),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    assert_eq!(
        substitute.set_package_claim_set_override(PublisherProofClaimSetOverrideParams {
            package: pkg,
            claim_set_root: custom_root,
            escrow_covered_version_count: 7,
        }),
        Ok(())
    );
    let explicit_plan = plan_for(
        PublisherProofIdentifier::Provenance,
        PublisherProofPurpose::ExplicitPublishing,
        explicit_view.claimant_principal.form_descriptor(),
    );
    let escrow_plan = plan_for(
        PublisherProofIdentifier::Provenance,
        PublisherProofPurpose::EscrowClaim,
        escrow_view.claimant_principal.form_descriptor(),
    );
    let explicit_ev =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                explicit_view.clone(),
            )),
        });
    let escrow_ev =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PublisherProofEvidenceView::SigstoreProvenance(escrow_view)),
        });

    // Act
    let unpolled = substitute.verify_proof(
        PublisherProofPortParams {
            plan_params: explicit_plan,
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(explicit_ev.clone()),
            ..Default::default()
        }),
    );
    drop(unpolled);
    let after_drop = substitute.snapshot();

    let explicit_res = poll_ready(substitute.verify_proof(
        PublisherProofPortParams {
            plan_params: explicit_plan,
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(explicit_ev),
            ..Default::default()
        }),
    ));
    let set_ts_res = substitute.set_fixed_verified_at_unix_seconds(Some(1_700_005_000));
    let escrow_res = poll_ready(substitute.verify_proof(
        PublisherProofPortParams {
            plan_params: escrow_plan,
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(escrow_ev),
            ..Default::default()
        }),
    ));

    let cap_sub = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides::default(),
    );
    let oauth_malformed = malformed_evidence(evidence_form_for(
        PublisherProofIdentifier::MaintainerOauth,
        PublisherProofPurpose::ExplicitPublishing,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    ));
    let total_calls = MAX_RECORDED_INVOCATIONS.saturating_add(2);
    for _ in 0..total_calls {
        let _ = poll_ready(cap_sub.verify_proof(
            PublisherProofPortParams {
                plan_params: explicit_plan,
            },
            build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
                evidence: Some(oauth_malformed.clone()),
                ..Default::default()
            }),
        ));
    }
    let cap_snap_res = cap_sub.snapshot();

    // Assert
    assert_eq!(set_ts_res, Ok(()));
    let Ok(drop_snap) = after_drop else {
        assert!(after_drop.is_ok());
        return;
    };
    assert_eq!(drop_snap.total_invocations, 0);
    assert!(drop_snap.recorded_invocations.is_empty());

    let Ok(Ok(explicit_verdict)) = explicit_res else {
        assert!(matches!(explicit_res, Ok(Ok(_))));
        return;
    };
    let explicit_decoded = explicit_verdict.decode_receipt(PublisherProofVerdictReceiptParams {
        accepted_form: explicit_verdict.form_descriptor(),
    });
    let Ok(PublisherProofVerdictView::Provenance(exp_view)) = explicit_decoded else {
        assert!(matches!(
            explicit_decoded,
            Ok(PublisherProofVerdictView::Provenance(_))
        ));
        return;
    };
    assert_eq!(exp_view.covered_version_count, 1);
    assert_eq!(exp_view.claim_set_root, custom_root);
    assert_eq!(
        exp_view.verified_at_unix_seconds,
        MAX_SUBSTITUTE_TIMESTAMP_SECONDS
    );
    assert_eq!(
        exp_view.expires_at_unix_seconds,
        MAX_SUBSTITUTE_TIMESTAMP_SECONDS.saturating_add(1_800)
    );
    assert_eq!(
        Ok(exp_view.sigstore_bundle_digest),
        InMemoryPublisherProofPortSubstitute::sigstore_bundle_digest(
            &explicit_view.sigstore_bundle_bytes
        )
    );

    let Ok(Ok(escrow_verdict)) = escrow_res else {
        assert!(matches!(escrow_res, Ok(Ok(_))));
        return;
    };
    let escrow_decoded = escrow_verdict.decode_receipt(PublisherProofVerdictReceiptParams {
        accepted_form: escrow_verdict.form_descriptor(),
    });
    let Ok(PublisherProofVerdictView::Provenance(esc_view)) = escrow_decoded else {
        assert!(matches!(
            escrow_decoded,
            Ok(PublisherProofVerdictView::Provenance(_))
        ));
        return;
    };
    assert_eq!(esc_view.covered_version_count, 7);
    assert_eq!(
        esc_view.authority_posture,
        DeploymentAuthorityPosture::FirstFinderEscrow
    );
    assert_eq!(esc_view.verified_at_unix_seconds, 1_700_005_000);
    assert_eq!(esc_view.expires_at_unix_seconds, 1_700_006_800);

    let Ok(cap_snap) = cap_snap_res else {
        assert!(cap_snap_res.is_ok());
        return;
    };
    assert_eq!(
        cap_snap.recorded_invocations.len(),
        MAX_RECORDED_INVOCATIONS
    );
    assert_eq!(
        cap_snap.total_invocations,
        u64::try_from(total_calls).unwrap_or(0)
    );
} // verify_proof_emits_provenance_verdicts_honors_overrides_and_caps_history

/// Covers: PC-02, PC-03, BRANCH-VERIFY-MAINTAINER-OAUTH-VERDICT-EMITTED
/// Contract: MaintainerOauth verify_proof emits deterministic non-secret verdicts independent of raw OAuth token bytes while preserving explicit upstream_attestation_presence (RecordedAbsence and SignedSourceStatement).
/// Arrange: MaintainerOauth substitute and two EscrowClaim evidence payloads differing solely in their OAuth token bytes plus one SignedSourceStatement ExplicitPublishing payload.
/// Act: invoke verify_proof on all three payloads and decode the emitted verdicts.
/// Assert: the two token-differing EscrowClaim payloads emit identical maintainer_verification_digest without leaking raw tokens, and SignedSourceStatement is preserved alongside ExplicitPublishing covered_version_count == 1.
#[test]
fn verify_proof_emits_maintainer_oauth_verdicts_without_token_or_identity_commitment() {
    // Arrange
    let oauth_decl = declaration_for(PublisherProofIdentifier::MaintainerOauth);
    let substitute = build_in_memory_publisher_proof_port_substitute(
        PublisherProofSubstituteConstructorParamsOverrides {
            declaration: Some(oauth_decl),
            ..Default::default()
        },
    );
    let token_1 = verification_token(b"npm_secret_token_alpha_0001");
    let token_2 = verification_token(b"npm_secret_token_beta__0002");
    let view_1 = build_maintainer_oauth_evidence_view(MaintainerOauthEvidenceViewOverrides {
        purpose: Some(PublisherProofPurpose::EscrowClaim),
        upstream_attestation_presence: Some(UpstreamAttestationPresence::RecordedAbsence),
        maintainer_oauth_token: Some(token_1),
        ..Default::default()
    });
    let view_2 = build_maintainer_oauth_evidence_view(MaintainerOauthEvidenceViewOverrides {
        purpose: Some(PublisherProofPurpose::EscrowClaim),
        upstream_attestation_presence: Some(UpstreamAttestationPresence::RecordedAbsence),
        maintainer_oauth_token: Some(token_2),
        ..Default::default()
    });
    let view_3 = build_maintainer_oauth_evidence_view(MaintainerOauthEvidenceViewOverrides {
        purpose: Some(PublisherProofPurpose::ExplicitPublishing),
        upstream_attestation_presence: Some(UpstreamAttestationPresence::SignedSourceStatement),
        ..Default::default()
    });
    let escrow_plan = plan_for(
        PublisherProofIdentifier::MaintainerOauth,
        PublisherProofPurpose::EscrowClaim,
        view_1.claimant_principal.form_descriptor(),
    );
    let explicit_plan = plan_for(
        PublisherProofIdentifier::MaintainerOauth,
        PublisherProofPurpose::ExplicitPublishing,
        view_3.claimant_principal.form_descriptor(),
    );

    // Act
    let r1 = poll_ready(substitute.verify_proof(
        PublisherProofPortParams {
            plan_params: escrow_plan,
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(build_publisher_proof_evidence_product(
                PublisherProofEvidenceConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(PublisherProofEvidenceView::MaintainerOauth(view_1)),
                },
            )),
            ..Default::default()
        }),
    ));
    let r2 = poll_ready(substitute.verify_proof(
        PublisherProofPortParams {
            plan_params: escrow_plan,
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(build_publisher_proof_evidence_product(
                PublisherProofEvidenceConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(PublisherProofEvidenceView::MaintainerOauth(view_2)),
                },
            )),
            ..Default::default()
        }),
    ));
    let r3 = poll_ready(substitute.verify_proof(
        PublisherProofPortParams {
            plan_params: explicit_plan,
        },
        build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
            evidence: Some(build_publisher_proof_evidence_product(
                PublisherProofEvidenceConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(PublisherProofEvidenceView::MaintainerOauth(view_3)),
                },
            )),
            ..Default::default()
        }),
    ));

    // Assert
    let (Ok(Ok(v1)), Ok(Ok(v2)), Ok(Ok(v3))) = (&r1, &r2, &r3) else {
        assert!(matches!((&r1, &r2, &r3), (Ok(Ok(_)), Ok(Ok(_)), Ok(Ok(_)))));
        return;
    };
    let v1_debug = format!("{v1:?}");
    assert!(!v1_debug.contains("npm_secret_token_alpha_0001"));
    assert_eq!(v1, v2);
    let dec1_res = v1.decode_receipt(PublisherProofVerdictReceiptParams {
        accepted_form: v1.form_descriptor(),
    });
    let Ok(PublisherProofVerdictView::MaintainerOauth(dec1)) = dec1_res else {
        assert!(matches!(
            dec1_res,
            Ok(PublisherProofVerdictView::MaintainerOauth(_))
        ));
        return;
    };
    let dec3_res = v3.decode_receipt(PublisherProofVerdictReceiptParams {
        accepted_form: v3.form_descriptor(),
    });
    let Ok(PublisherProofVerdictView::MaintainerOauth(dec3)) = dec3_res else {
        assert!(matches!(
            dec3_res,
            Ok(PublisherProofVerdictView::MaintainerOauth(_))
        ));
        return;
    };
    assert_eq!(
        dec1.upstream_attestation_presence,
        UpstreamAttestationPresence::RecordedAbsence
    );
    assert_eq!(
        dec3.upstream_attestation_presence,
        UpstreamAttestationPresence::SignedSourceStatement
    );
    assert_eq!(dec3.covered_version_count, 1);
    assert_ne!(
        dec1.maintainer_verification_digest,
        dec3.maintainer_verification_digest
    );
} // verify_proof_emits_maintainer_oauth_verdicts_without_token_or_identity_commitment

/// Covers: PC-01, PC-02, PC-03, BRANCH-VERIFY-REVOKED-TOKEN-REPO-OR-BUNDLE, BRANCH-VERIFY-REVOKED-PRINCIPAL-OR-AUTHORITY
/// Contract: verify_proof refuses revoked OAuth tokens, revoked repository URIs, revoked Sigstore bundles, revoked claimant principals, revoked packages, and revoked principal-authority bindings with exact opaque member errors.
/// Arrange: valid Provenance evidence view tested against fresh substitutes each revoking one dimension.
/// Act: invoke verify_proof across all six revocation triggers.
/// Assert: every call returns ValueRefusal with its exact downcast PublisherProofSubstituteMemberError variant.
#[test]
fn verify_proof_refuses_every_revocation_and_forged_bundle_dimension() {
    // Arrange
    let prov_view = build_sigstore_provenance_evidence_view(Default::default());
    let prov_plan = plan_for(
        PublisherProofIdentifier::Provenance,
        prov_view.purpose,
        prov_view.claimant_principal.form_descriptor(),
    );
    let prov_evidence =
        build_publisher_proof_evidence_product(PublisherProofEvidenceConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PublisherProofEvidenceView::SigstoreProvenance(
                prov_view.clone(),
            )),
        });
    let pkg = PublisherProofPackageKey {
        package_namespace: prov_view.package_namespace.clone(),
        package_name: prov_view.package_name.clone(),
    };
    let auth_key = PublisherProofPrincipalAuthorityKey {
        package: pkg.clone(),
        claimant_principal: prov_view.claimant_principal.clone(),
    };

    // Act
    let run_case = |configure: &dyn Fn(&InMemoryPublisherProofPortSubstitute)| {
        let sub = build_in_memory_publisher_proof_port_substitute(
            PublisherProofSubstituteConstructorParamsOverrides::default(),
        );
        configure(&sub);
        poll_ready(sub.verify_proof(
            PublisherProofPortParams {
                plan_params: prov_plan,
            },
            build_publisher_proof_port_payload(PublisherProofPortPayloadOverrides {
                evidence: Some(prov_evidence.clone()),
                ..Default::default()
            }),
        ))
    };
    let outcomes = [
        (
            run_case(&|sub| {
                let _ = sub.revoke_oauth_token(&prov_view.github_oauth_token);
            }),
            PublisherProofSubstituteMemberError::OAuthTokenRevoked,
        ),
        (
            run_case(&|sub| {
                let _ = sub.revoke_repository_uri(&prov_view.repository_uri);
            }),
            PublisherProofSubstituteMemberError::RepositoryRevoked,
        ),
        (
            run_case(&|sub| {
                let _ = sub.revoke_sigstore_bundle_bytes(&prov_view.sigstore_bundle_bytes);
            }),
            PublisherProofSubstituteMemberError::ForgedOrRevokedSigstoreBundle,
        ),
        (
            run_case(&|sub| {
                let _ = sub.revoke_principal(prov_view.claimant_principal.clone());
            }),
            PublisherProofSubstituteMemberError::ClaimantPrincipalRevoked,
        ),
        (
            run_case(&|sub| {
                let _ = sub.revoke_package(pkg.clone());
            }),
            PublisherProofSubstituteMemberError::PublisherAuthorityRevoked,
        ),
        (
            run_case(&|sub| {
                let _ = sub.revoke_principal_authority(auth_key.clone());
            }),
            PublisherProofSubstituteMemberError::PublisherAuthorityRevoked,
        ),
    ];

    // Assert
    for (res, expected) in outcomes {
        let Ok(Err(err)) = res else {
            assert!(matches!(res, Ok(Err(_))));
            return;
        };
        let expected_outer =
            PublisherProofError::from_member_source(PublisherProofMemberSourceErrorParams {
                disposition: PublisherProofDisposition::ValueRefusal,
                member_identifier: PublisherProofIdentifier::Provenance,
                source: Box::new(expected),
            });
        assert_eq!(err, expected_outer);
        assert_eq!(
            err.downcast_member_source_ref::<PublisherProofSubstituteMemberError>(),
            Some(&expected)
        );
    }
} // verify_proof_refuses_every_revocation_and_forged_bundle_dimension
