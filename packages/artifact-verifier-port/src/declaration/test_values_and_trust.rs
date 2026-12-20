//! Unit tests for `ArtifactReleaseVersion`, `TrustedSignerKeyId`, `SignerKeyTrustRule`, and `ArtifactVerifierExecutionContext` in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, IdempotencyScopeKind,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_input_fingerprint, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use super::mock::{
    ArtifactReleaseVersionConstructorParamsOverrides,
    ArtifactVerifierExecutionContextConstructorParamsOverrides,
    SignerKeyTrustRuleConstructorParamsOverrides, TrustedSignerKeyIdConstructorParamsOverrides,
    ValidatedArtifactExecutionContextParamsOverrides, build_artifact_release_version,
    build_artifact_release_version_constructor_params,
    build_artifact_verifier_execution_context_constructor_params, build_signer_key_trust_rule,
    build_signer_key_trust_rule_constructor_params, build_trusted_signer_key_id_constructor_params,
    build_validated_artifact_execution_context_params,
};
use super::{
    ArtifactReleaseVersion, ArtifactVerifierDeclarationError, ArtifactVerifierExecutionContext,
    DowngradeComparisonPolicy, SignerKeyTrustRule, SignerKeyTrustRuleSpec, SignerTimestampDecision,
    SigningKeyLifecycleState, TrustedSignerKeyId,
};

/// Covers: IC-02, BRANCH-VERSION-TRY-NEW-ZERO-REFUSED, BRANCH-VERSION-TRY-NEW-VALID
/// Contract: ArtifactReleaseVersion::try_new refuses 0.0.0+0 with ZeroReleaseVersion and admits any version with at least one nonzero component.
/// Arrange: all-zero constructor params, four single-component non-zero params, and one multi-component param.
/// Act: construct each via ArtifactReleaseVersion::try_new and inspect component getters.
/// Assert: all-zero fails with ZeroReleaseVersion; all five valid params succeed and preserve major, minor, patch, and build_sequence.
#[test]
fn artifact_release_version_refuses_zero_and_preserves_valid_components() {
    // Arrange
    let zero_params = build_artifact_release_version_constructor_params(
        ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(0),
            minor: Some(0),
            patch: Some(0),
            build_sequence: Some(0),
        },
    );
    let single_component_cases = [
        (1_u32, 0_u32, 0_u32, 0_u64),
        (0_u32, 1_u32, 0_u32, 0_u64),
        (0_u32, 0_u32, 1_u32, 0_u64),
        (0_u32, 0_u32, 0_u32, 1_u64),
    ];
    let valid_params = build_artifact_release_version_constructor_params(
        ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(2),
            minor: Some(4),
            patch: Some(6),
            build_sequence: Some(800),
        },
    );

    // Act
    let refused = ArtifactReleaseVersion::try_new(zero_params);
    let single_results: Vec<_> = single_component_cases
        .into_iter()
        .map(|(major, minor, patch, build_sequence)| {
            ArtifactReleaseVersion::try_new(build_artifact_release_version_constructor_params(
                ArtifactReleaseVersionConstructorParamsOverrides {
                    major: Some(major),
                    minor: Some(minor),
                    patch: Some(patch),
                    build_sequence: Some(build_sequence),
                },
            ))
        })
        .collect();
    let admitted = ArtifactReleaseVersion::try_new(valid_params);

    // Assert
    assert_eq!(
        refused,
        Err(ArtifactVerifierDeclarationError::ZeroReleaseVersion)
    );
    for ((major, minor, patch, build_sequence), result) in
        single_component_cases.into_iter().zip(single_results)
    {
        let version = result.expect("single non-zero component release version is admitted");
        assert_eq!(version.major(), major);
        assert_eq!(version.minor(), minor);
        assert_eq!(version.patch(), patch);
        assert_eq!(version.build_sequence(), build_sequence);
    }
    let version = admitted.expect("non-zero release version is admitted");
    assert_eq!(version.major(), 2);
    assert_eq!(version.minor(), 4);
    assert_eq!(version.patch(), 6);
    assert_eq!(version.build_sequence(), 800);
} // artifact_release_version_refuses_zero_and_preserves_valid_components

/// Covers: IC-02, BRANCH-VERSION-FLOOR-REINSTALL-POLICY, BRANCH-VERSION-FLOOR-STRICT-UPGRADE-POLICY
/// Contract: satisfies_floor admits equal/newer under AllowSameVersionReinstall, admits strictly newer alone under RequireStrictUpgrade, and refuses downgrades under both.
/// Arrange: older (1.2.2+99), floor (1.2.3+10), and newer (1.2.3+11) versions.
/// Act: evaluate satisfies_floor on older, floor, and newer against floor under both policies.
/// Assert: older fails both; floor passes reinstall and fails strict upgrade; newer passes both.
#[test]
fn artifact_release_version_satisfies_floor_enforces_downgrade_policies() {
    // Arrange
    let older = build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
        major: Some(1),
        minor: Some(2),
        patch: Some(2),
        build_sequence: Some(99),
    });
    let floor = build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
        major: Some(1),
        minor: Some(2),
        patch: Some(3),
        build_sequence: Some(10),
    });
    let newer = build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
        major: Some(1),
        minor: Some(2),
        patch: Some(3),
        build_sequence: Some(11),
    });

    // Act
    let reinstall_results = [
        older.satisfies_floor(floor, DowngradeComparisonPolicy::AllowSameVersionReinstall),
        floor.satisfies_floor(floor, DowngradeComparisonPolicy::AllowSameVersionReinstall),
        newer.satisfies_floor(floor, DowngradeComparisonPolicy::AllowSameVersionReinstall),
    ];
    let strict_results = [
        older.satisfies_floor(floor, DowngradeComparisonPolicy::RequireStrictUpgrade),
        floor.satisfies_floor(floor, DowngradeComparisonPolicy::RequireStrictUpgrade),
        newer.satisfies_floor(floor, DowngradeComparisonPolicy::RequireStrictUpgrade),
    ];

    // Assert
    assert_eq!(reinstall_results, [false, true, true]);
    assert_eq!(strict_results, [false, false, true]);
} // artifact_release_version_satisfies_floor_enforces_downgrade_policies

/// Covers: XA-08, BRANCH-SIGNER-KEY-ID-ZERO-REFUSED, BRANCH-SIGNER-KEY-ID-VALID
/// Contract: TrustedSignerKeyId::try_new refuses all-zero 64-byte commitments and stores scheme_id and non-zero key_commitment.
/// Arrange: zeroed commitment params and non-zero Ed25519 commitment params.
/// Act: construct both via TrustedSignerKeyId::try_new and read accessors.
/// Assert: zeroed fails with ZeroTrustedSignerKeyCommitment; non-zero succeeds with exact scheme_id() and key_commitment().
#[test]
fn trusted_signer_key_id_refuses_zero_commitment_and_exposes_valid_fields() {
    // Arrange
    let zero_params = build_trusted_signer_key_id_constructor_params(
        TrustedSignerKeyIdConstructorParamsOverrides {
            key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..TrustedSignerKeyIdConstructorParamsOverrides::default()
        },
    );
    let valid_bytes = [0x7B_u8; BYTES64_IDENTIFIER_BYTES];
    let valid_params = build_trusted_signer_key_id_constructor_params(
        TrustedSignerKeyIdConstructorParamsOverrides {
            scheme_id: Some(SignatureSchemeId::Ed25519),
            key_commitment: Some(valid_bytes),
        },
    );

    // Act
    let refused = TrustedSignerKeyId::try_new(zero_params);
    let admitted = TrustedSignerKeyId::try_new(valid_params);

    // Assert
    assert_eq!(
        refused,
        Err(ArtifactVerifierDeclarationError::ZeroTrustedSignerKeyCommitment)
    );
    let key_id = admitted.expect("non-zero signer key id is admitted");
    assert_eq!(key_id.scheme_id(), SignatureSchemeId::Ed25519);
    assert_eq!(key_id.key_commitment(), &valid_bytes);
} // trusted_signer_key_id_refuses_zero_commitment_and_exposes_valid_fields

/// Covers: XA-08, BRANCH-TRUST-RULE-TRY-NEW-ZERO-TIMESTAMP, BRANCH-TRUST-RULE-TRY-NEW-RETIREMENT-PRECEDES-VALIDITY, BRANCH-TRUST-RULE-TRY-NEW-VALID
/// Contract: SignerKeyTrustRule::try_new refuses zero timestamps and retired_at < valid_from, and admits coherent Active, RetiredHistorical, and Revoked rules.
/// Arrange: zero-timestamp specs for every arm, inverted retirement window, and three valid specs.
/// Act: construct every spec via SignerKeyTrustRule::try_new and inspect spec() and lifecycle_state().
/// Assert: invalid specs return exact errors; valid specs return matching spec() and lifecycle_state().
#[test]
fn signer_key_trust_rule_try_new_validates_timestamps_and_windows() {
    // Arrange
    let zero_cases = [
        SignerKeyTrustRuleSpec::Active {
            valid_from_unix_millis: 0,
        },
        SignerKeyTrustRuleSpec::RetiredHistorical {
            valid_from_unix_millis: 0,
            retired_at_unix_millis: 10,
        },
        SignerKeyTrustRuleSpec::RetiredHistorical {
            valid_from_unix_millis: 10,
            retired_at_unix_millis: 0,
        },
        SignerKeyTrustRuleSpec::Revoked {
            revoked_at_unix_millis: 0,
        },
    ];
    let inverted = SignerKeyTrustRuleSpec::RetiredHistorical {
        valid_from_unix_millis: 500,
        retired_at_unix_millis: 499,
    };
    let valid_active = SignerKeyTrustRuleSpec::Active {
        valid_from_unix_millis: 100,
    };
    let valid_retired = SignerKeyTrustRuleSpec::RetiredHistorical {
        valid_from_unix_millis: 100,
        retired_at_unix_millis: 100,
    };
    let valid_revoked = SignerKeyTrustRuleSpec::Revoked {
        revoked_at_unix_millis: 200,
    };

    // Act
    let zero_results: Vec<_> = zero_cases
        .into_iter()
        .map(|spec| {
            SignerKeyTrustRule::try_new(build_signer_key_trust_rule_constructor_params(
                SignerKeyTrustRuleConstructorParamsOverrides { spec: Some(spec) },
            ))
        })
        .collect();
    let inverted_result =
        SignerKeyTrustRule::try_new(build_signer_key_trust_rule_constructor_params(
            SignerKeyTrustRuleConstructorParamsOverrides {
                spec: Some(inverted),
            },
        ));
    let active_rule = SignerKeyTrustRule::try_new(build_signer_key_trust_rule_constructor_params(
        SignerKeyTrustRuleConstructorParamsOverrides {
            spec: Some(valid_active),
        },
    ));
    let retired_rule = SignerKeyTrustRule::try_new(build_signer_key_trust_rule_constructor_params(
        SignerKeyTrustRuleConstructorParamsOverrides {
            spec: Some(valid_retired),
        },
    ));
    let revoked_rule = SignerKeyTrustRule::try_new(build_signer_key_trust_rule_constructor_params(
        SignerKeyTrustRuleConstructorParamsOverrides {
            spec: Some(valid_revoked),
        },
    ));

    // Assert
    for result in zero_results {
        assert_eq!(
            result,
            Err(ArtifactVerifierDeclarationError::ZeroKeyValidityTimestamp)
        );
    }
    assert_eq!(
        inverted_result,
        Err(
            ArtifactVerifierDeclarationError::KeyRetirementPrecedesValidity {
                valid_from_unix_millis: 500,
                retired_at_unix_millis: 499,
            }
        )
    );
    let active_rule = active_rule.expect("valid active rule");
    assert_eq!(active_rule.spec(), valid_active);
    assert_eq!(
        active_rule.lifecycle_state(),
        SigningKeyLifecycleState::Active
    );
    let retired_rule = retired_rule.expect("valid retired rule");
    assert_eq!(retired_rule.spec(), valid_retired);
    assert_eq!(
        retired_rule.lifecycle_state(),
        SigningKeyLifecycleState::RetiredHistorical
    );
    let revoked_rule = revoked_rule.expect("valid revoked rule");
    assert_eq!(revoked_rule.spec(), valid_revoked);
    assert_eq!(
        revoked_rule.lifecycle_state(),
        SigningKeyLifecycleState::Revoked
    );
} // signer_key_trust_rule_try_new_validates_timestamps_and_windows

/// Covers: XA-08, BRANCH-TRUST-RULE-EVALUATE-ZERO-SIGNING-TIME, BRANCH-TRUST-RULE-EVALUATE-ACTIVE-ADMITTED, BRANCH-TRUST-RULE-EVALUATE-HISTORICAL-ADMITTED, BRANCH-TRUST-RULE-EVALUATE-WINDOW-OR-REVOCATION-REFUSED
/// Contract: evaluate_signing_time rejects zero timestamps first, admits active and historical windows, and refuses revoked, pre-validity, and post-retirement timestamps.
/// Arrange: validated Active (1_000..), RetiredHistorical (1_000..=2_000), and Revoked (1_500) trust rules.
/// Act: evaluate signing timestamps 0, 999, 1_000, 2_000, and 2_001 across all three rules.
/// Assert: every timestamp returns its exact SignerTimestampDecision variant.
#[test]
fn signer_key_trust_rule_evaluates_signing_timestamps_fail_closed() {
    // Arrange
    let active = build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
        spec: Some(SignerKeyTrustRuleSpec::Active {
            valid_from_unix_millis: 1_000,
        }),
    });
    let retired = build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
        spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
            valid_from_unix_millis: 1_000,
            retired_at_unix_millis: 2_000,
        }),
    });
    let revoked = build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
        spec: Some(SignerKeyTrustRuleSpec::Revoked {
            revoked_at_unix_millis: 1_500,
        }),
    });

    // Act
    let zero_decisions = [
        active.evaluate_signing_time(0),
        retired.evaluate_signing_time(0),
        revoked.evaluate_signing_time(0),
    ];
    let active_decisions = [
        active.evaluate_signing_time(999),
        active.evaluate_signing_time(1_000),
        active.evaluate_signing_time(5_000),
    ];
    let retired_decisions = [
        retired.evaluate_signing_time(999),
        retired.evaluate_signing_time(1_000),
        retired.evaluate_signing_time(2_000),
        retired.evaluate_signing_time(2_001),
    ];
    let revoked_decisions = [
        revoked.evaluate_signing_time(1_000),
        revoked.evaluate_signing_time(1_500),
    ];

    // Assert
    assert_eq!(
        zero_decisions,
        [
            SignerTimestampDecision::ZeroSigningTimestamp,
            SignerTimestampDecision::ZeroSigningTimestamp,
            SignerTimestampDecision::ZeroSigningTimestamp,
        ]
    );
    assert_eq!(
        active_decisions,
        [
            SignerTimestampDecision::PrecedesKeyValidity,
            SignerTimestampDecision::ActiveWindowAdmitted,
            SignerTimestampDecision::ActiveWindowAdmitted,
        ]
    );
    assert_eq!(
        retired_decisions,
        [
            SignerTimestampDecision::PrecedesKeyValidity,
            SignerTimestampDecision::HistoricalWindowAdmitted,
            SignerTimestampDecision::HistoricalWindowAdmitted,
            SignerTimestampDecision::ExceedsKeyRetirement,
        ]
    );
    assert_eq!(
        revoked_decisions,
        [
            SignerTimestampDecision::SignerRevoked,
            SignerTimestampDecision::SignerRevoked,
        ]
    );
} // signer_key_trust_rule_evaluates_signing_timestamps_fail_closed

/// Covers: SI-04, BRANCH-EXECUTION-CONTEXT-SAGA-RUN-KEY-REFUSED, BRANCH-EXECUTION-CONTEXT-ADMITTED-AND-INFALLIBLE
/// Contract: ArtifactVerifierExecutionContext::try_new refuses SagaRun keys and admits non-SagaRun execution keys identically to infallible from_execution_key.
/// Arrange: SagaRun StageIdempotencyKey, StageExecution StageIdempotencyKey, ExecutionStageIdempotencyKey, and InputFingerprint.
/// Act: invoke try_new on SagaRun and StageExecution keys, and invoke from_execution_key on the narrowed execution key.
/// Assert: SagaRun fails with SagaRunScopeKeyRefused; StageExecution and from_execution_key produce equal contexts with exact accessors.
#[test]
fn execution_context_refuses_saga_run_key_and_binds_execution_key() {
    // Arrange
    let fingerprint =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );

    // Act
    let refused = ArtifactVerifierExecutionContext::try_new(
        build_artifact_verifier_execution_context_constructor_params(
            ArtifactVerifierExecutionContextConstructorParamsOverrides {
                idempotency_key: Some(saga_key),
                input_fingerprint: Some(fingerprint),
            },
        ),
    );
    let admitted = ArtifactVerifierExecutionContext::try_new(
        build_artifact_verifier_execution_context_constructor_params(
            ArtifactVerifierExecutionContextConstructorParamsOverrides {
                idempotency_key: Some(stage_key),
                input_fingerprint: Some(fingerprint),
            },
        ),
    )
    .expect("StageExecution key is admitted");
    let infallible = ArtifactVerifierExecutionContext::from_execution_key(
        build_validated_artifact_execution_context_params(
            ValidatedArtifactExecutionContextParamsOverrides {
                execution_key: Some(exec_key),
                input_fingerprint: Some(fingerprint),
            },
        ),
    );

    // Assert
    assert_eq!(
        refused,
        Err(ArtifactVerifierDeclarationError::SagaRunScopeKeyRefused)
    );
    assert_eq!(admitted, infallible);
    assert_eq!(admitted.execution_idempotency_key(), exec_key);
    assert_eq!(admitted.stage_idempotency_key(), stage_key);
    assert_eq!(admitted.input_fingerprint(), fingerprint);
} // execution_context_refuses_saga_run_key_and_binds_execution_key
