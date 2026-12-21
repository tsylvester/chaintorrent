//! Unit tests for `<InMemoryIngestPortSubstitute as IIngestPort>::invoke` release-attestation evaluation and `PC-02` escrow provenance binding branches.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use package_host_port::declaration::{
    INTEGRITY_SHA512_BYTE_LENGTH, PackageIntegrityDigestConstructorParamsOverrides,
    PackageNameConstructorParamsOverrides, SignedAliasStatementConstructorParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_package_alias_key,
    build_package_integrity_digest, build_package_name, build_signed_alias_statement,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    build_deployment_id, build_deployment_id_view,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    AttestationVerificationQueryViewOverrides, CandidateUpstreamAttestation,
    DecodeEscrowProvenanceParams, DecodeReleaseAttestationParams, EscrowProvenanceFormDescriptor,
    EscrowProvenanceInputViewOverrides, EscrowProvenanceProduct,
    EscrowProvenanceProductConstructorParams, EscrowProvenanceView, IngestAttestationSchemePolicy,
    IngestIdentifier, IngestOperationKind, IngestStagePlanParamsOverrides,
    MIN_ECDSA_SIGNATURE_BYTES, PublishedSourceKeyConstructorParamsOverrides,
    ReleaseAttestationFormDescriptor, ReleaseAttestationProductConstructorParamsOverrides,
    ReleaseAttestationView, UpstreamReleaseAttestation, ValidatedReleaseAttestationViewOverrides,
    build_attestation_verification_query_view, build_escrow_provenance_input_view,
    build_ingest_stage_plan_params, build_published_source_key, build_release_attestation_product,
    build_validated_release_attestation_view,
};
use crate::error::{
    IngestError, RecoverableIngestRefusalDetail, RecoverableRefusalIngestErrorParams,
};
use crate::port::{
    IIngestPort, IngestInput, IngestInvocationEnvelope, IngestOutput, IngestPortParams,
    IngestPortPayload,
};

use super::mock::{
    InMemoryIngestPortSubstituteConstructorParamsOverrides, build_in_memory_ingest_port_substitute,
};
use super::test::poll_send_future;
use super::test_invoke::build_attestation_call;

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-INVOKE-ATTESTATION-POLICY-KEY-OR-SIGNATURE-REFUSAL
/// Contract: attestation verification refuses mismatched alias/integrity preimages, revoked/unpublished/scheme-mismatched/inactive `SourceKey`s, `signature_verified_by_cryptography == false`, and `forged_signature_key_ids` with `ValueRefusal` and exact `IngestRefusalDetail`.
/// Arrange: queries covering mismatched alias, mismatched integrity, revoked key in substitute state, unpublished key, scheme-mismatched key, inactive key window, cryptographic false verdict, and forged key in substitute state.
/// Act: invoke `VerifyReleaseAttestation` on each case.
/// Assert: every case returns its exact expected whole `IngestError` (`InvalidReleaseAttestationSignature` or `UntrustedOrInactiveSourceKey`).
#[test]
fn invoke_refuses_attestation_preimage_key_window_and_signature_violations() -> Result<(), String> {
    // Arrange
    let base_query = build_attestation_verification_query_view(
        AttestationVerificationQueryViewOverrides::default(),
    );
    let default_key_id = *base_query
        .published_source_keys
        .keys()
        .next()
        .expect("default query has published source key");
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let other_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
        package_name: Some(build_package_name(PackageNameConstructorParamsOverrides {
            name: Some("mismatched-alias".to_owned()),
        })),
        ..ValidatedPackageAliasKeyParamsOverrides::default()
    });
    let bad_alias_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            candidate_attestation: Some(CandidateUpstreamAttestation::Signed {
                scheme_id: SignatureSchemeId::EcdsaP256,
                signed_statement: build_signed_alias_statement(
                    SignedAliasStatementConstructorParamsOverrides {
                        source_key_id: Some(default_key_id),
                        covered_alias: Some(other_alias),
                        covered_integrity: Some(base_query.tarball_integrity),
                        signature_bytes: Some(vec![0x7A_u8; MIN_ECDSA_SIGNATURE_BYTES]),
                    },
                ),
                signature_verified_by_cryptography: true,
            }),
            ..AttestationVerificationQueryViewOverrides::default()
        });
    let other_digest =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides {
            digest_bytes: Some([0xE3_u8; INTEGRITY_SHA512_BYTE_LENGTH]),
            ..PackageIntegrityDigestConstructorParamsOverrides::default()
        });
    let bad_int_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            candidate_attestation: Some(CandidateUpstreamAttestation::Signed {
                scheme_id: SignatureSchemeId::EcdsaP256,
                signed_statement: build_signed_alias_statement(
                    SignedAliasStatementConstructorParamsOverrides {
                        source_key_id: Some(default_key_id),
                        covered_alias: Some(base_query.alias_key.clone()),
                        covered_integrity: Some(other_digest),
                        signature_bytes: Some(vec![0x7A_u8; MIN_ECDSA_SIGNATURE_BYTES]),
                    },
                ),
                signature_verified_by_cryptography: true,
            }),
            ..AttestationVerificationQueryViewOverrides::default()
        });
    let unpublished_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            published_source_keys: Some(BTreeMap::new()),
            ..AttestationVerificationQueryViewOverrides::default()
        });
    let future_key = build_published_source_key(PublishedSourceKeyConstructorParamsOverrides {
        key_id: Some(default_key_id),
        active_from_unix_millis: Some(base_query.observed_at_unix_millis.saturating_add(10_000)),
        ..PublishedSourceKeyConstructorParamsOverrides::default()
    });
    let inactive_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            published_source_keys: Some(BTreeMap::from([(default_key_id, future_key)])),
            ..AttestationVerificationQueryViewOverrides::default()
        });
    let p384_key = build_published_source_key(PublishedSourceKeyConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::EcdsaP384),
        key_id: Some(default_key_id),
        ..PublishedSourceKeyConstructorParamsOverrides::default()
    });
    let scheme_mismatch_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            published_source_keys: Some(BTreeMap::from([(default_key_id, p384_key)])),
            ..AttestationVerificationQueryViewOverrides::default()
        });
    let bad_sig_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            candidate_attestation: Some(CandidateUpstreamAttestation::Signed {
                scheme_id: SignatureSchemeId::EcdsaP256,
                signed_statement: build_signed_alias_statement(
                    SignedAliasStatementConstructorParamsOverrides {
                        source_key_id: Some(default_key_id),
                        covered_alias: Some(base_query.alias_key.clone()),
                        covered_integrity: Some(base_query.tarball_integrity),
                        signature_bytes: Some(vec![0x7A_u8; MIN_ECDSA_SIGNATURE_BYTES]),
                    },
                ),
                signature_verified_by_cryptography: false,
            }),
            ..AttestationVerificationQueryViewOverrides::default()
        });

    let cases = [
        (
            "mismatched_alias",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
            ),
            build_attestation_call(
                IngestAttestationSchemePolicy::EcdsaP256Only,
                bad_alias_query,
            ),
            RecoverableIngestRefusalDetail::InvalidReleaseAttestationSignature {
                scheme_id: SignatureSchemeId::EcdsaP256,
                source_key_id: default_key_id,
            },
        ),
        (
            "mismatched_integrity",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
            ),
            build_attestation_call(IngestAttestationSchemePolicy::EcdsaP256Only, bad_int_query),
            RecoverableIngestRefusalDetail::InvalidReleaseAttestationSignature {
                scheme_id: SignatureSchemeId::EcdsaP256,
                source_key_id: default_key_id,
            },
        ),
        (
            "revoked_key",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides {
                    revoked_source_key_ids: Some(BTreeSet::from([default_key_id])),
                    ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
                },
            ),
            build_attestation_call(
                IngestAttestationSchemePolicy::EcdsaP256Only,
                build_attestation_verification_query_view(
                    AttestationVerificationQueryViewOverrides::default(),
                ),
            ),
            RecoverableIngestRefusalDetail::UntrustedOrInactiveSourceKey {
                source_key_id: default_key_id,
                observed_at_unix_millis: base_query.observed_at_unix_millis,
            },
        ),
        (
            "unpublished_key",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
            ),
            build_attestation_call(
                IngestAttestationSchemePolicy::EcdsaP256Only,
                unpublished_query,
            ),
            RecoverableIngestRefusalDetail::UntrustedOrInactiveSourceKey {
                source_key_id: default_key_id,
                observed_at_unix_millis: base_query.observed_at_unix_millis,
            },
        ),
        (
            "inactive_key",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
            ),
            build_attestation_call(IngestAttestationSchemePolicy::EcdsaP256Only, inactive_query),
            RecoverableIngestRefusalDetail::UntrustedOrInactiveSourceKey {
                source_key_id: default_key_id,
                observed_at_unix_millis: base_query.observed_at_unix_millis,
            },
        ),
        (
            "scheme_mismatch_key",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
            ),
            build_attestation_call(
                IngestAttestationSchemePolicy::EcdsaP256OrP384,
                scheme_mismatch_query,
            ),
            RecoverableIngestRefusalDetail::UntrustedOrInactiveSourceKey {
                source_key_id: default_key_id,
                observed_at_unix_millis: base_query.observed_at_unix_millis,
            },
        ),
        (
            "crypto_false_verdict",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
            ),
            build_attestation_call(IngestAttestationSchemePolicy::EcdsaP256Only, bad_sig_query),
            RecoverableIngestRefusalDetail::InvalidReleaseAttestationSignature {
                scheme_id: SignatureSchemeId::EcdsaP256,
                source_key_id: default_key_id,
            },
        ),
        (
            "forged_signature_key",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides {
                    forged_signature_key_ids: Some(BTreeSet::from([default_key_id])),
                    ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
                },
            ),
            build_attestation_call(
                IngestAttestationSchemePolicy::EcdsaP256Only,
                build_attestation_verification_query_view(
                    AttestationVerificationQueryViewOverrides::default(),
                ),
            ),
            RecoverableIngestRefusalDetail::InvalidReleaseAttestationSignature {
                scheme_id: SignatureSchemeId::EcdsaP256,
                source_key_id: default_key_id,
            },
        ),
    ];

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for (name, sub, (p, pay), expected_detail) in cases {
        let actual = poll_send_future(sub.invoke(p, pay))?.unwrap_err();
        let expected = IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: IngestIdentifier::Npm,
            operation_kind: IngestOperationKind::VerifyReleaseAttestation,
            stage_idempotency_key: Some(key),
            detail: expected_detail,
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
        outcomes.push((name, actual, expected));
    }

    // Assert
    for (name, actual, expected) in outcomes {
        assert_eq!(actual, expected, "attestation refusal case '{name}'");
    }
    Ok(())
} // invoke_refuses_attestation_preimage_key_window_and_signature_violations

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-INVOKE-ATTESTATION-VERIFIED-OR-RECORDED-ABSENCE-SUCCESS
/// Contract: `invoke` seals verified `ECDSA P-256`, verified `ECDSA P-384`, and `RecordedAbsence` attestations into conformant `ReleaseAttestationProduct` outputs.
/// Arrange: valid `EcdsaP256` query, valid `EcdsaP384` query under `EcdsaP256OrP384`, and `Absent` query.
/// Act: invoke `VerifyReleaseAttestation` for all three queries and decode each output via `decode_receipt`.
/// Assert: `P-256` and `P-384` emit `VerifiedSignature` with `Some(verifying_key_commitment)` and `Absent` emits `RecordedAbsence` with `None`.
#[test]
fn invoke_seals_p256_p384_and_recorded_absence_attestations() -> Result<(), String> {
    // Arrange
    let sub = build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
    );
    let p256_query = build_attestation_verification_query_view(
        AttestationVerificationQueryViewOverrides::default(),
    );
    let p384_key_id = [0x4B_u8; BYTES64_IDENTIFIER_BYTES];
    let p384_key = build_published_source_key(PublishedSourceKeyConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::EcdsaP384),
        key_id: Some(p384_key_id),
        ..PublishedSourceKeyConstructorParamsOverrides::default()
    });
    let p384_stmt = build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
        source_key_id: Some(p384_key_id),
        covered_alias: Some(p256_query.alias_key.clone()),
        covered_integrity: Some(p256_query.tarball_integrity),
        signature_bytes: Some(vec![0x7B_u8; MIN_ECDSA_SIGNATURE_BYTES]),
    });
    let p384_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            published_source_keys: Some(BTreeMap::from([(p384_key_id, p384_key)])),
            candidate_attestation: Some(CandidateUpstreamAttestation::Signed {
                scheme_id: SignatureSchemeId::EcdsaP384,
                signed_statement: p384_stmt,
                signature_verified_by_cryptography: true,
            }),
            ..AttestationVerificationQueryViewOverrides::default()
        });
    let absent_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            candidate_attestation: Some(CandidateUpstreamAttestation::Absent),
            ..AttestationVerificationQueryViewOverrides::default()
        });

    // Act
    let (p1, pay1) =
        build_attestation_call(IngestAttestationSchemePolicy::EcdsaP256Only, p256_query);
    let out1 = poll_send_future(sub.invoke(p1, pay1))?.map_err(|e| e.to_string())?;
    let (p2, pay2) =
        build_attestation_call(IngestAttestationSchemePolicy::EcdsaP256OrP384, p384_query);
    let out2 = poll_send_future(sub.invoke(p2, pay2))?.map_err(|e| e.to_string())?;
    let (p3, pay3) =
        build_attestation_call(IngestAttestationSchemePolicy::EcdsaP256Only, absent_query);
    let out3 = poll_send_future(sub.invoke(p3, pay3))?.map_err(|e| e.to_string())?;

    // Assert
    let decode_validated = |out: IngestOutput, policy: IngestAttestationSchemePolicy| {
        let IngestOutput::ValidatedReleaseAttestation(prod) = out else {
            return Err("expected ValidatedReleaseAttestation".to_owned());
        };
        let ReleaseAttestationView::ValidatedAttestation(view) = prod
            .decode_receipt(DecodeReleaseAttestationParams {
                accepted_form: ReleaseAttestationFormDescriptor::ValidatedAttestation {
                    source_id: IngestIdentifier::Npm,
                    namespace: IngestIdentifier::Npm.namespace(),
                    scheme_policy: policy,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                },
            })
            .map_err(|e| e.to_string())?
        else {
            return Err("expected ValidatedAttestation view".to_owned());
        };
        Ok(view)
    };

    let v1 = decode_validated(out1, IngestAttestationSchemePolicy::EcdsaP256Only)?;
    let v2 = decode_validated(out2, IngestAttestationSchemePolicy::EcdsaP256OrP384)?;
    let v3 = decode_validated(out3, IngestAttestationSchemePolicy::EcdsaP256Only)?;

    assert!(matches!(
        v1.attestation,
        UpstreamReleaseAttestation::VerifiedSignature {
            scheme_id: SignatureSchemeId::EcdsaP256,
            ..
        }
    ));
    assert!(v1.verifying_key_commitment.is_some());
    assert!(matches!(
        v2.attestation,
        UpstreamReleaseAttestation::VerifiedSignature {
            scheme_id: SignatureSchemeId::EcdsaP384,
            ..
        }
    ));
    assert!(v2.verifying_key_commitment.is_some());
    assert_eq!(v3.attestation, UpstreamReleaseAttestation::RecordedAbsence);
    assert!(v3.verifying_key_commitment.is_none());
    Ok(())
} // invoke_seals_p256_p384_and_recorded_absence_attestations

/// Covers: PC-02, BRANCH-INVOKE-ESCROW-DEAD-ROOT-OR-BINDING-REFUSAL, BRANCH-INVOKE-ESCROW-COEXISTENCE-AND-DEAD-ROOT-RECOVERY-SUCCESS
/// Contract: `invoke` binds coexisting First Finder escrow deployments sharing a live `asset_root`, merges `superseded_dead_roots` into `recorded_dead_roots` on corrective recovery, and refuses any subsequent binding targeting a recorded dead root with `EscrowDeadRootConflict`.
/// Arrange: an operational substitute and four escrow binding inputs: two coexisting deployments on the default live root, one recovery deployment on a fresh root superseding `dead_root`, and one conflicting deployment targeting `dead_root`.
/// Act: invoke the three valid escrow bindings in sequence, then invoke the conflicting binding targeting `dead_root`.
/// Assert: the first three succeed and appear in `snapshot().bound_escrow_deployments`, `snapshot().recorded_dead_roots` contains `dead_root`, and the fourth returns `ValueRefusal` with `EscrowDeadRootConflict { offending_root: dead_root }` and `MarkRootDeadAndBootstrapFreshAlias`.
#[test]
fn invoke_handles_escrow_coexistence_dead_root_recovery_and_dead_root_conflict()
-> Result<(), String> {
    // Arrange
    let sub = build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
    );
    let plan = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides {
        operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
        ..IngestStagePlanParamsOverrides::default()
    });
    let input_form = EscrowProvenanceFormDescriptor::BindingInput {
        source_id: plan.source_id,
        namespace: plan.namespace,
        scheme_policy: plan.scheme_policy,
        commitment_scheme: plan.commitment_scheme,
        deployment_id_form: plan.deployment_id_form,
        parameter_set_form: plan.parameter_set_form,
        authority_posture: plan.authority_posture,
    };
    let record_form = EscrowProvenanceFormDescriptor::EscrowRecord {
        source_id: plan.source_id,
        namespace: plan.namespace,
        scheme_policy: plan.scheme_policy,
        commitment_scheme: plan.commitment_scheme,
        deployment_id_form: plan.deployment_id_form,
        parameter_set_form: plan.parameter_set_form,
        authority_posture: plan.authority_posture,
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let live_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let fresh_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x61_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let dead_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xD1_u8; BYTES64_IDENTIFIER_BYTES]),
    });

    let make_escrow_payload = |dep_byte: u8, root, superseded: BTreeSet<_>| {
        let att_view =
            build_validated_release_attestation_view(ValidatedReleaseAttestationViewOverrides {
                asset_root: Some(root),
                ..ValidatedReleaseAttestationViewOverrides::default()
            });
        let att_prod = build_release_attestation_product(
            ReleaseAttestationProductConstructorParamsOverrides {
                form_descriptor: Some(ReleaseAttestationFormDescriptor::ValidatedAttestation {
                    source_id: plan.source_id,
                    namespace: plan.namespace,
                    scheme_policy: plan.scheme_policy,
                    commitment_scheme: plan.commitment_scheme,
                }),
                view: Some(ReleaseAttestationView::ValidatedAttestation(att_view)),
            },
        );
        let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([dep_byte; BYTES64_IDENTIFIER_BYTES]),
            })),
            ..DeploymentIdConstructorParamsOverrides::default()
        });
        let view = build_escrow_provenance_input_view(EscrowProvenanceInputViewOverrides {
            deployment_id: Some(dep_id),
            validated_attestation: Some(att_prod),
            superseded_dead_roots: Some(superseded),
            ..EscrowProvenanceInputViewOverrides::default()
        });
        let product = EscrowProvenanceProduct::try_new(EscrowProvenanceProductConstructorParams {
            form_descriptor: input_form,
            view: EscrowProvenanceView::BindingInput(view),
        })
        .expect("valid escrow input must encode");
        IngestPortPayload {
            stage_idempotency_key: key,
            envelope: IngestInvocationEnvelope::Fresh(IngestInput::EscrowProvenanceBindingInput(
                product,
            )),
        }
    };

    // Act
    let out1 = poll_send_future(sub.invoke(
        IngestPortParams { plan_params: plan },
        make_escrow_payload(0x21, live_root, BTreeSet::new()),
    ))?
    .map_err(|e| e.to_string())?;
    let out2 = poll_send_future(sub.invoke(
        IngestPortParams { plan_params: plan },
        make_escrow_payload(0x22, live_root, BTreeSet::new()),
    ))?
    .map_err(|e| e.to_string())?;
    let out3 = poll_send_future(sub.invoke(
        IngestPortParams { plan_params: plan },
        make_escrow_payload(0x23, fresh_root, BTreeSet::from([dead_root])),
    ))?
    .map_err(|e| e.to_string())?;
    let conflict_err = poll_send_future(sub.invoke(
        IngestPortParams { plan_params: plan },
        make_escrow_payload(0x24, dead_root, BTreeSet::new()),
    ))?
    .unwrap_err();
    let snap = sub.snapshot();

    // Assert
    for out in [out1, out2, out3] {
        let IngestOutput::EscrowProvenanceRecord(prod) = out else {
            return Err("expected EscrowProvenanceRecord".to_owned());
        };
        let _ = prod
            .decode_receipt(DecodeEscrowProvenanceParams {
                accepted_form: record_form,
            })
            .map_err(|e| e.to_string())?;
    }
    assert_eq!(
        snap.bound_escrow_deployments
            .get(&[0x21_u8; BYTES64_IDENTIFIER_BYTES]),
        Some(&live_root)
    );
    assert_eq!(
        snap.bound_escrow_deployments
            .get(&[0x22_u8; BYTES64_IDENTIFIER_BYTES]),
        Some(&live_root)
    );
    assert_eq!(
        snap.bound_escrow_deployments
            .get(&[0x23_u8; BYTES64_IDENTIFIER_BYTES]),
        Some(&fresh_root)
    );
    assert!(snap.recorded_dead_roots.contains(&dead_root));
    assert_eq!(
        conflict_err,
        IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: IngestIdentifier::Npm,
            operation_kind: IngestOperationKind::BindEscrowProvenance,
            stage_idempotency_key: Some(key),
            detail: RecoverableIngestRefusalDetail::EscrowDeadRootConflict {
                offending_root: dead_root,
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    );
    Ok(())
} // invoke_handles_escrow_coexistence_dead_root_recovery_and_dead_root_conflict
