//! Unit tests for [`super::IngestRefusalDetail`], [`super::RecoverableIngestRefusalDetail`], [`super::NonRecoverableIngestRefusalDetail`], and [`super::IngestRefusalDetailNarrowing`] classifications.

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, IdempotencyPrimitiveError, IdempotencyScopeKind,
    InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_fencing_token,
    build_input_fingerprint, build_observed_service_settlement, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretFormDescriptor, SecretWrapperError,
    build_keyed_digest,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdentityError,
    ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, SignatureSchemeId, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    MerkleCommitmentError, build_ct_merkle_512_root,
};

use crate::declaration::{
    AttestationStatementConstructorParamsOverrides, AttestationStatementFromPartsParamsOverrides,
    AttestationStatementPreimage, IngestAttestationSchemePolicy,
    IngestCallBudgetConstructorParamsOverrides, IngestDeclarationError, IngestDomain,
    IngestIdentifier, IngestInputSlot, IngestOutputSlot, IngestTransientFailureKind,
    UpstreamTarballSizeCeilingConstructorParamsOverrides,
    build_attestation_statement_constructor_params, build_attestation_statement_preimage,
    build_ingest_call_budget, build_upstream_tarball_size_ceiling,
};

use super::interface::{
    IngestBoundarySlot, IngestDisposition, IngestFailedCapability, IngestRecoveryAction,
    IngestRefusalDetail, IngestRefusalDetailNarrowing, NonRecoverableIngestRefusalDetail,
    PreEffectIngestDisposition, RecoverableIngestRefusalDetail,
};

#[derive(Debug, PartialEq, Eq)]
struct EvaluatedRefusalClassification {
    disposition: IngestDisposition,
    capability: IngestFailedCapability,
    recovery: IngestRecoveryAction,
    admits_single_use: bool,
    narrowing: IngestRefusalDetailNarrowing,
}

fn evaluate_refusal_detail(detail: &IngestRefusalDetail) -> EvaluatedRefusalClassification {
    EvaluatedRefusalClassification {
        disposition: detail.canonical_disposition(),
        capability: detail.failed_capability(),
        recovery: detail.recovery_action(),
        admits_single_use: detail.admits_single_use_recovery(),
        narrowing: detail.clone().into_narrowing(),
    }
}

fn assert_evaluated_recoverable(
    detail: &IngestRefusalDetail,
    evaluated: EvaluatedRefusalClassification,
    expected_disposition: PreEffectIngestDisposition,
    expected_capability: IngestFailedCapability,
    expected_recovery: IngestRecoveryAction,
) {
    assert_eq!(
        evaluated.disposition,
        expected_disposition.into_disposition()
    );
    assert_eq!(evaluated.capability, expected_capability);
    assert_eq!(evaluated.recovery, expected_recovery);
    assert!(evaluated.admits_single_use);
    match evaluated.narrowing {
        IngestRefusalDetailNarrowing::Recoverable(narrowed) => {
            assert_eq!(
                narrowed.canonical_pre_effect_disposition(),
                expected_disposition
            );
            assert_eq!(narrowed.failed_capability(), expected_capability);
            assert_eq!(narrowed.recovery_action(), expected_recovery);
            assert_eq!(&narrowed.into_refusal_detail(), detail);
        }
        IngestRefusalDetailNarrowing::NonRecoverable(_) => {
            panic!("expected recoverable narrowing for {detail:?}");
        }
    }
}

fn assert_evaluated_non_recoverable(
    detail: &IngestRefusalDetail,
    evaluated: EvaluatedRefusalClassification,
    expected_disposition: IngestDisposition,
    expected_capability: IngestFailedCapability,
    expected_recovery: IngestRecoveryAction,
) {
    assert_eq!(evaluated.disposition, expected_disposition);
    assert_eq!(evaluated.capability, expected_capability);
    assert_eq!(evaluated.recovery, expected_recovery);
    assert!(!evaluated.admits_single_use);
    match evaluated.narrowing {
        IngestRefusalDetailNarrowing::NonRecoverable(narrowed) => {
            assert_eq!(narrowed.canonical_disposition(), expected_disposition);
            assert_eq!(narrowed.failed_capability(), expected_capability);
            assert_eq!(narrowed.recovery_action(), expected_recovery);
            assert_eq!(&narrowed.into_refusal_detail(), detail);
        }
        IngestRefusalDetailNarrowing::Recoverable(_) => {
            panic!("expected non-recoverable narrowing for {detail:?}");
        }
    }
}

/// Covers: XA-04, BRANCH-REFUSAL-DETAIL-DISPATCH-AND-CUSTODY-CLASSIFICATION
/// Contract: dispatch, receipt, idempotency, replay, lease, fingerprint, and claimed-output refusal details project exact dispositions, capabilities, recovery actions, single-use admissibility, and recoverable vs non-recoverable narrowings.
/// Arrange: ReceiptFormRefusal, UnselectedIdentifier, DisallowedIdempotencyScope, LiveLeaseConflict, KeyPayloadMismatch, ReplayedFailure across all four ObservedSettlementFactKind variants, and AlreadyClaimedSingleUseOutput.
/// Act: evaluate canonical_disposition, failed_capability, recovery_action, admits_single_use_recovery, and into_narrowing on each refusal detail.
/// Assert: six pre-effect variants narrow into Recoverable with exact metadata, ReplayedFailure maps NoEffectObserved to ValueRefusal and other facts to SettledPostEffectFailure under NonRecoverable, and AlreadyClaimedSingleUseOutput maps to SettledPostEffectFailure under NonRecoverable.
#[test]
fn dispatch_and_custody_refusal_details_project_exact_metadata_and_narrowing() {
    // Arrange
    let expected_fp =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let actual_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x7E_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let fencing_token = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
    let replayed_cases = [
        (
            ObservedSettlementFactKind::NoEffectObserved,
            IngestDisposition::ValueRefusal,
        ),
        (
            ObservedSettlementFactKind::CounterpartyStateOccupied,
            IngestDisposition::SettledPostEffectFailure,
        ),
        (
            ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
            IngestDisposition::SettledPostEffectFailure,
        ),
        (
            ObservedSettlementFactKind::RevertedOnServiceState,
            IngestDisposition::SettledPostEffectFailure,
        ),
    ];

    let recoverable_cases = [
        (
            IngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Input(IngestInputSlot::TarballFetchRequest),
            },
            PreEffectIngestDisposition::ValueRefusal,
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Output(IngestOutputSlot::VerifiedUpstreamTarball),
            },
            PreEffectIngestDisposition::ValueRefusal,
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestRefusalDetail::UnselectedIdentifier {
                identifier: IngestIdentifier::Npm,
            },
            PreEffectIngestDisposition::PreEffectFailure,
            IngestFailedCapability::FamilyDispatch,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestRefusalDetail::DisallowedIdempotencyScope {
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
            PreEffectIngestDisposition::PreEffectFailure,
            IngestFailedCapability::FamilyDispatch,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestRefusalDetail::LiveLeaseConflict {
                active_fencing_token: Some(fencing_token),
            },
            PreEffectIngestDisposition::PreEffectFailure,
            IngestFailedCapability::FamilyDispatch,
            IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
        ),
        (
            IngestRefusalDetail::KeyPayloadMismatch {
                expected_fingerprint: expected_fp,
                actual_fingerprint: actual_fp,
            },
            PreEffectIngestDisposition::ValueRefusal,
            IngestFailedCapability::FamilyDispatch,
            IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
        ),
    ];
    let non_recoverable_cases: Vec<(IngestRefusalDetail, IngestDisposition)> = replayed_cases
        .into_iter()
        .map(|(fact_kind, expected_disposition)| {
            let observation = build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(fact_kind),
                    ..Default::default()
                },
            );
            let outcome = build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides {
                    observation: Some(observation),
                    ..Default::default()
                },
            );
            (
                IngestRefusalDetail::ReplayedFailure { outcome },
                expected_disposition,
            )
        })
        .chain(std::iter::once((
            IngestRefusalDetail::AlreadyClaimedSingleUseOutput,
            IngestDisposition::SettledPostEffectFailure,
        )))
        .collect();

    // Act
    let evaluated_recoverable = recoverable_cases
        .iter()
        .map(|(detail, ..)| evaluate_refusal_detail(detail))
        .collect::<Vec<_>>();
    let evaluated_non_recoverable = non_recoverable_cases
        .iter()
        .map(|(detail, _)| evaluate_refusal_detail(detail))
        .collect::<Vec<_>>();

    // Assert
    for ((detail, expected_disp, expected_cap, expected_rec), evaluated) in
        recoverable_cases.iter().zip(evaluated_recoverable)
    {
        assert_evaluated_recoverable(
            detail,
            evaluated,
            *expected_disp,
            *expected_cap,
            *expected_rec,
        );
    }
    for ((detail, expected_disp), evaluated) in
        non_recoverable_cases.iter().zip(evaluated_non_recoverable)
    {
        assert_evaluated_non_recoverable(
            detail,
            evaluated,
            *expected_disp,
            IngestFailedCapability::FamilyDispatch,
            IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
        );
    }
} // dispatch_and_custody_refusal_details_project_exact_metadata_and_narrowing

/// Covers: FF-01, PC-02, XA-04, LC08, S30, BRANCH-REFUSAL-DETAIL-DISPATCH-AND-CUSTODY-CLASSIFICATION
/// Contract: DeclarationOrProductValidation classifies every IngestDeclarationError variant deterministically under ValueRefusal into TarballIntegrity, AttestationVerification, EscrowProvenanceBinding, or ReceiptValidation with fail-closed safe recovery actions.
/// Arrange: representative IngestDeclarationError variants covering tarball byte/integrity, source-key/attestation, escrow dead-root/provenance, and framing/form/identifier/declaration categories.
/// Act: wrap each IngestDeclarationError inside DeclarationOrProductValidation and check its canonical projections and Recoverable narrowing.
/// Assert: every variant yields ValueRefusal, its exact category capability, its deterministic fail-closed safe recovery action, and lossless Recoverable narrowing.
#[test]
fn declaration_or_product_validation_classifies_every_declaration_error_category() {
    // Arrange
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let alias = build_attestation_statement_preimage(
        AttestationStatementFromPartsParamsOverrides::default(),
    )
    .alias_key()
    .clone();
    let package_host_decl_error =
        AttestationStatementPreimage::try_new(build_attestation_statement_constructor_params(
            AttestationStatementConstructorParamsOverrides {
                statement: Some("INVALID_UPPER@1.0.0:sha512-x".to_owned()),
            },
        ))
        .expect_err("uppercase npm package name must fail PackageAliasKey admission");
    let cases = vec![
        (
            IngestDeclarationError::EmptyTarballPayload,
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::TarballExceedsCeiling {
                actual_bytes: 99_999,
                ceiling_bytes: 65_536,
            },
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::TarballContentLengthMismatch {
                declared_content_length: 128,
                actual_bytes: 64,
            },
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::TarballCeilingOutOfBounds {
                attempted_bytes: 16,
                min_bytes: 1_024,
                max_bytes: 524_288,
            },
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestDeclarationError::CanonicalTarballUrlDisagreesWithAlias,
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::TarballIntegrityMismatch,
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestDeclarationError::MerkleCommitment(MerkleCommitmentError::EmptyCanonicalEncoding),
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::DisallowedAttestationScheme {
                policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                scheme_id: SignatureSchemeId::MlDsa87,
            },
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::AllZeroSourceKeyId,
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::RefreshGovernanceSourceKeys,
        ),
        (
            IngestDeclarationError::UnknownPublishedSourceKey {
                source_key_id: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
            },
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::RefreshGovernanceSourceKeys,
        ),
        (
            IngestDeclarationError::InactiveOrRevokedSourceKey {
                observed_at_unix_millis: 100,
                active_from_unix_millis: 200,
                revoked_at_unix_millis: None,
            },
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::RefreshGovernanceSourceKeys,
        ),
        (
            IngestDeclarationError::ForgedOrInvalidAttestationSignature,
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::AttestationAliasMismatch {
                expected_alias: alias.clone(),
                covered_alias: alias,
            },
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::TooManySupersededDeadRoots {
                actual_count: 65,
                max_count: 64,
            },
            IngestFailedCapability::EscrowProvenanceBinding,
            IngestRecoveryAction::MarkRootDeadAndBootstrapFreshAlias,
        ),
        (
            IngestDeclarationError::LiveAssetRootListedAsDead { asset_root: root },
            IngestFailedCapability::EscrowProvenanceBinding,
            IngestRecoveryAction::MarkRootDeadAndBootstrapFreshAlias,
        ),
        (
            IngestDeclarationError::DeploymentIdentity(
                DeploymentIdentityError::EmptyProductEncoding,
            ),
            IngestFailedCapability::EscrowProvenanceBinding,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            package_host_decl_error,
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestDeclarationError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength),
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestDeclarationError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroFencingToken,
            ),
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::ReconcileOrEscalateInFlightKey,
        ),
        (
            IngestDeclarationError::KeyCommitment(KeyCommitmentError::EmptyProductEncoding),
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestDeclarationError::EmptyProductEncoding,
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestDeclarationError::UnknownIdentifierName {
                domain: IngestDomain::MemberIdentifier,
                unrecognized_name: "bad".to_owned(),
            },
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestDeclarationError::SourceNamespaceMismatch {
                source_id: IngestIdentifier::Npm,
                namespace: IngestIdentifier::Npm.namespace(),
            },
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestDeclarationError::LeastAuthorityForbidsSingleUseSlot {
                slot: IngestInputSlot::TarballFetchRequest,
                forbidden_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 32,
                    },
                },
            },
            IngestFailedCapability::ReceiptValidation,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
    ];

    // Act
    let wrapped_and_evaluated = cases
        .into_iter()
        .map(|(error, expected_capability, expected_recovery)| {
            let detail = IngestRefusalDetail::DeclarationOrProductValidation { error };
            let evaluated = evaluate_refusal_detail(&detail);
            (detail, evaluated, expected_capability, expected_recovery)
        })
        .collect::<Vec<_>>();

    // Assert
    for (detail, evaluated, expected_capability, expected_recovery) in wrapped_and_evaluated {
        assert_evaluated_recoverable(
            &detail,
            evaluated,
            PreEffectIngestDisposition::ValueRefusal,
            expected_capability,
            expected_recovery,
        );
    }
} // declaration_or_product_validation_classifies_every_declaration_error_category

/// Covers: FF-01, PC-02, XA-04, BRANCH-REFUSAL-DETAIL-UPSTREAM-FETCH-AND-TARBALL-CLASSIFICATION
/// Contract: all six upstream fetch and tarball integrity refusal variants project exact concrete-independent classifications and narrow into RecoverableIngestRefusalDetail with zero verification bypass.
/// Arrange: UpstreamPackageNotFound, TransientUpstreamExhausted, DisallowedTlsProfile, MutableUpstreamResponse, TarballByteBoundViolation, and TarballCommitmentMismatch (both expected_root = Some and None).
/// Act: evaluate canonical projections and into_narrowing on each variant.
/// Assert: TransientUpstreamExhausted maps to PreEffectFailure, the rest map to ValueRefusal, TarballCommitmentMismatch switches recovery action based on expected_root presence, and all narrow losslessly into Recoverable.
#[test]
fn upstream_fetch_and_tarball_refusal_details_project_exact_classifications() {
    // Arrange
    let budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides::default());
    let ceiling = build_upstream_tarball_size_ceiling(
        UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
    );
    let expected_root =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let computed_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xA7_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });

    let cases = [
        (
            IngestRefusalDetail::UpstreamPackageNotFound {
                source_id: IngestIdentifier::Npm,
            },
            PreEffectIngestDisposition::ValueRefusal,
            IngestFailedCapability::UpstreamTransport,
            IngestRecoveryAction::FallbackToSwarmGrantOrCache,
        ),
        (
            IngestRefusalDetail::TransientUpstreamExhausted {
                last_failure: IngestTransientFailureKind::ReadDeadlineElapsed,
                attempts_made: 3_u8,
                budget,
            },
            PreEffectIngestDisposition::PreEffectFailure,
            IngestFailedCapability::UpstreamTransport,
            IngestRecoveryAction::FallbackToSwarmGrantOrCache,
        ),
        (
            IngestRefusalDetail::DisallowedTlsProfile {
                actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            PreEffectIngestDisposition::ValueRefusal,
            IngestFailedCapability::UpstreamTransport,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
        (
            IngestRefusalDetail::MutableUpstreamResponse {
                source_id: IngestIdentifier::Npm,
            },
            PreEffectIngestDisposition::ValueRefusal,
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestRefusalDetail::TarballByteBoundViolation {
                actual_bytes: 128_000,
                declared_content_length: Some(64_000),
                ceiling,
            },
            PreEffectIngestDisposition::ValueRefusal,
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestRefusalDetail::TarballCommitmentMismatch {
                expected_root: Some(expected_root),
                computed_root,
                required_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            PreEffectIngestDisposition::ValueRefusal,
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::MarkRootDeadAndBootstrapFreshAlias,
        ),
        (
            IngestRefusalDetail::TarballCommitmentMismatch {
                expected_root: None,
                computed_root,
                required_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            PreEffectIngestDisposition::ValueRefusal,
            IngestFailedCapability::TarballIntegrity,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
    ];

    // Act
    let evaluated = cases
        .iter()
        .map(|(detail, ..)| evaluate_refusal_detail(detail))
        .collect::<Vec<_>>();

    // Assert
    for ((detail, expected_disp, expected_cap, expected_rec), result) in cases.iter().zip(evaluated)
    {
        assert_evaluated_recoverable(detail, result, *expected_disp, *expected_cap, *expected_rec);
    }
} // upstream_fetch_and_tarball_refusal_details_project_exact_classifications

/// Covers: FF-01, PC-02, XA-04, LC08, S30, BRANCH-REFUSAL-DETAIL-ATTESTATION-AND-ESCROW-CLASSIFICATION
/// Contract: all five LC08/S30 attestation and PC-02 escrow-provenance refusal variants project exact ValueRefusal capabilities, safe recovery actions, and Recoverable narrowings.
/// Arrange: DisallowedAttestationScheme, UntrustedOrInactiveSourceKey, InvalidReleaseAttestationSignature, EscrowDeadRootConflict, and EscrowIdentityFormMismatch.
/// Act: evaluate canonical projections and into_narrowing on each variant.
/// Assert: every variant returns ValueRefusal, its exact AttestationVerification or EscrowProvenanceBinding capability, its exact safe recovery action, and lossless Recoverable narrowing.
#[test]
fn attestation_and_escrow_refusal_details_project_exact_classifications() {
    // Arrange
    let source_key_id = [0x4D_u8; BYTES64_IDENTIFIER_BYTES];
    let offending_root =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let cases = [
        (
            IngestRefusalDetail::DisallowedAttestationScheme {
                policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                scheme_id: SignatureSchemeId::EcdsaP384,
            },
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestRefusalDetail::UntrustedOrInactiveSourceKey {
                source_key_id,
                observed_at_unix_millis: 1_700_000_000_000,
            },
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::RefreshGovernanceSourceKeys,
        ),
        (
            IngestRefusalDetail::InvalidReleaseAttestationSignature {
                scheme_id: SignatureSchemeId::EcdsaP256,
                source_key_id,
            },
            IngestFailedCapability::AttestationVerification,
            IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
        ),
        (
            IngestRefusalDetail::EscrowDeadRootConflict { offending_root },
            IngestFailedCapability::EscrowProvenanceBinding,
            IngestRecoveryAction::MarkRootDeadAndBootstrapFreshAlias,
        ),
        (
            IngestRefusalDetail::EscrowIdentityFormMismatch {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            },
            IngestFailedCapability::EscrowProvenanceBinding,
            IngestRecoveryAction::CorrectAdmittedPlanSelection,
        ),
    ];

    // Act
    let evaluated = cases
        .iter()
        .map(|(detail, ..)| evaluate_refusal_detail(detail))
        .collect::<Vec<_>>();

    // Assert
    for ((detail, expected_cap, expected_rec), result) in cases.iter().zip(evaluated) {
        assert_evaluated_recoverable(
            detail,
            result,
            PreEffectIngestDisposition::ValueRefusal,
            *expected_cap,
            *expected_rec,
        );
    }
} // attestation_and_escrow_refusal_details_project_exact_classifications

/// Covers: XA-04, BRANCH-REFUSAL-DETAIL-DISPATCH-AND-CUSTODY-CLASSIFICATION
/// Contract: RecoverableIngestRefusalDetail and NonRecoverableIngestRefusalDetail constructors and widening preserve variant payloads identically.
/// Arrange: RecoverableIngestRefusalDetail::AlreadyClaimed-excluded ReceiptFormRefusal and NonRecoverableIngestRefusalDetail::AlreadyClaimedSingleUseOutput.
/// Act: widen both narrowed variants into IngestRefusalDetail and re-narrow via into_narrowing.
/// Assert: widening and re-narrowing round-trip identically without altering fields.
#[test]
fn narrowed_refusal_detail_subsets_round_trip_without_loss() {
    // Arrange
    let recoverable = RecoverableIngestRefusalDetail::ReceiptFormRefusal {
        slot: IngestBoundarySlot::Input(IngestInputSlot::EscrowProvenanceBindingInput),
    };
    let non_recoverable = NonRecoverableIngestRefusalDetail::AlreadyClaimedSingleUseOutput;

    // Act
    let widened_rec = recoverable.clone().into_refusal_detail();
    let widened_non_rec = non_recoverable.clone().into_refusal_detail();

    // Assert
    assert_eq!(
        widened_rec.into_narrowing(),
        IngestRefusalDetailNarrowing::Recoverable(recoverable)
    );
    assert_eq!(
        widened_non_rec.into_narrowing(),
        IngestRefusalDetailNarrowing::NonRecoverable(non_recoverable)
    );
} // narrowed_refusal_detail_subsets_round_trip_without_loss
