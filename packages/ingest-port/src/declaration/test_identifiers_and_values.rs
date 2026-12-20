//! Unit tests covering closed-set ordering, identifier admissions, policy projections, [`UpstreamTarballSizeCeiling`], and [`IngestCallBudget`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use package_host_port::declaration::{
    AliasStatementRecord, PackageNamespaceIdentifier,
    SignedAliasStatementConstructorParamsOverrides, build_signed_alias_statement,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    AttestationPresenceKind, EscrowAuthorityPosture, EscrowProvenanceFormDescriptor,
    IngestAttestationSchemePolicy, IngestCallBudget, IngestCrashRepetition,
    IngestCrossSlotRelation, IngestDeclarationError, IngestDomain, IngestEffectPosture,
    IngestEncodingVersion, IngestIdentifier, IngestInheritedProperty, IngestInnerSelection,
    IngestInputSlot, IngestOperationKind, IngestOutputSlot, IngestTransientFailureKind,
    MAX_INGEST_DEADLINE_MILLIS, MAX_INGEST_RETRY_ATTEMPTS, MAX_INGEST_RETRY_BACKOFF_MILLIS,
    MAX_UPSTREAM_TARBALL_CEILING_BYTES, MIN_ECDSA_SIGNATURE_BYTES, MIN_INGEST_DEADLINE_MILLIS,
    MIN_INGEST_RETRY_BACKOFF_MILLIS, MIN_UPSTREAM_TARBALL_CEILING_BYTES,
    ReleaseAttestationFormDescriptor, TarballMutabilityPosture, UpstreamReleaseAttestation,
    UpstreamTarballFormDescriptor, UpstreamTarballSizeCeiling,
};
use super::mock::{
    AdmitTarballBytesParamsOverrides, IngestCallBudgetConstructorParamsOverrides,
    IngestFormConformanceCheck, IngestInputFormBundleOverrides, IngestOutputFormBundleOverrides,
    IngestOutputInheritanceOverrides, IngestStagePlanParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_admit_tarball_bytes_params,
    build_ingest_call_budget, build_ingest_call_budget_constructor_params,
    build_ingest_input_form_bundle, build_ingest_output_form_bundle,
    build_ingest_output_inheritance, build_ingest_stage_plan_params,
    build_upstream_tarball_size_ceiling, build_upstream_tarball_size_ceiling_constructor_params,
};

macro_rules! assert_closed_identifier_contract {
    ($ty:ty, $domain:expr) => {{
        let all = <$ty>::ALL;
        let ordered: Vec<$ty> = all
            .iter()
            .copied()
            .collect::<BTreeSet<$ty>>()
            .into_iter()
            .collect();
        assert_eq!(ordered, all.to_vec());
        let mut names = BTreeSet::new();
        let mut codes = BTreeSet::new();
        let mut prev_code = 0_u8;
        for variant in all {
            let name = variant.name();
            let code = variant.wire_code();
            assert!(!name.is_empty());
            assert!(code > prev_code);
            prev_code = code;
            assert!(names.insert(name));
            assert!(codes.insert(code));
            assert_eq!(<$ty>::try_from_name(name), Ok(variant));
            assert_eq!(<$ty>::try_from(name), Ok(variant));
            assert_eq!(<$ty>::try_from_wire_code(code), Ok(variant));
            assert_eq!(<$ty>::try_from(code), Ok(variant));
        }
        assert_eq!(
            <$ty>::try_from_name("__unknown__"),
            Err(IngestDeclarationError::UnknownIdentifierName {
                domain: $domain,
                unrecognized_name: "__unknown__".to_owned(),
            })
        );
        assert_eq!(
            <$ty>::try_from_wire_code(0_u8),
            Err(IngestDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: 0_u8,
            })
        );
        assert_eq!(
            <$ty>::try_from_wire_code(u8::MAX),
            Err(IngestDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: u8::MAX,
            })
        );
    }};
}

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed identifier ranks identically in ALL and BTreeSet with strictly ascending nonzero wire codes and canonical spellings, admits known names/codes via try_from_* and TryFrom, and refuses unknown names/codes including 0_u8.
/// Arrange: all sixteen closed ingest identifier enums, IngestFormConformanceCheck, parameterized form descriptors, and stage plan/form bundles.
/// Act: verify ALL/BTreeSet ordering, name/wire_code round-trips, unknown refusals, and descriptor/bundle Ord comparisons.
/// Assert: every closed set matches ALL order, round-trips every member, rejects unknown spellings and 0_u8/255_u8 wire codes, and orders descriptors/bundles deterministically.
#[test]
fn closed_identifiers_and_descriptors_enforce_canonical_order_and_admissions() {
    // Arrange
    let max_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(MAX_UPSTREAM_TARBALL_CEILING_BYTES),
        });
    let budget = build_ingest_call_budget(Default::default());
    let default_in = build_ingest_input_form_bundle(Default::default());
    let default_out = build_ingest_output_form_bundle(Default::default());

    // Act
    let checks_ordered: Vec<IngestFormConformanceCheck> = IngestFormConformanceCheck::ALL
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_closed_identifier_contract!(IngestDomain, IngestDomain::Domain);
    assert_closed_identifier_contract!(IngestIdentifier, IngestDomain::MemberIdentifier);
    assert_closed_identifier_contract!(IngestEncodingVersion, IngestDomain::EncodingVersion);
    assert_closed_identifier_contract!(
        IngestAttestationSchemePolicy,
        IngestDomain::AttestationSchemePolicy
    );
    assert_closed_identifier_contract!(
        AttestationPresenceKind,
        IngestDomain::AttestationPresenceKind
    );
    assert_closed_identifier_contract!(TarballMutabilityPosture, IngestDomain::MutabilityPosture);
    assert_closed_identifier_contract!(
        IngestTransientFailureKind,
        IngestDomain::TransientFailureKind
    );
    assert_closed_identifier_contract!(
        EscrowAuthorityPosture,
        IngestDomain::EscrowAuthorityPosture
    );
    assert_closed_identifier_contract!(IngestOperationKind, IngestDomain::OperationKind);
    assert_closed_identifier_contract!(IngestInputSlot, IngestDomain::InputSlot);
    assert_closed_identifier_contract!(IngestOutputSlot, IngestDomain::OutputSlot);
    assert_closed_identifier_contract!(IngestInheritedProperty, IngestDomain::InheritedProperty);
    assert_closed_identifier_contract!(IngestCrossSlotRelation, IngestDomain::CrossSlotRelation);
    assert_closed_identifier_contract!(IngestInnerSelection, IngestDomain::InnerSelection);
    assert_closed_identifier_contract!(IngestEffectPosture, IngestDomain::EffectPosture);
    assert_closed_identifier_contract!(IngestCrashRepetition, IngestDomain::CrashRepetition);

    assert_eq!(checks_ordered, IngestFormConformanceCheck::ALL.to_vec());

    let fetch_max = UpstreamTarballFormDescriptor::FetchRequest {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        tarball_ceiling: max_ceiling,
        call_budget: budget,
        mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
        tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
    };
    assert!(default_in.tarball_fetch < fetch_max);
    assert!(fetch_max < default_out.verified_tarball);
    assert_eq!(default_in.tarball_fetch.wire_code(), 1_u8);
    assert_eq!(default_out.verified_tarball.wire_code(), 2_u8);

    let att_query_p384 = ReleaseAttestationFormDescriptor::VerificationQuery {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let att_validated_p384 = ReleaseAttestationFormDescriptor::ValidatedAttestation {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    assert!(default_in.attestation_query < att_query_p384);
    assert!(att_query_p384 < default_out.validated_attestation);
    assert_eq!(default_in.attestation_query.wire_code(), 1_u8);
    assert_eq!(default_out.validated_attestation.wire_code(), 2_u8);

    let escrow_in_p384 = EscrowProvenanceFormDescriptor::BindingInput {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
    };
    assert!(default_in.escrow_binding < escrow_in_p384);
    assert!(escrow_in_p384 < default_out.escrow_record);
    assert_eq!(default_in.escrow_binding.wire_code(), 1_u8);
    assert_eq!(default_out.escrow_record.wire_code(), 2_u8);

    let plan_a = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides {
        operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
        ..Default::default()
    });
    let plan_b = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides {
        operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
        ..Default::default()
    });
    assert!(plan_a < plan_b);

    let input_b = build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
        tarball_fetch: Some(fetch_max),
        ..Default::default()
    });
    assert!(default_in < input_b);

    let output_b = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides {
        validated_attestation: Some(att_validated_p384),
        ..Default::default()
    });
    assert!(default_out < output_b);

    let inh_a = build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
        property: Some(IngestInheritedProperty::SourceIdentifier),
        ..Default::default()
    });
    let inh_b = build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
        property: Some(IngestInheritedProperty::Namespace),
        ..Default::default()
    });
    assert!(inh_a < inh_b);
} // closed_identifiers_and_descriptors_enforce_canonical_order_and_admissions

/// Covers: LC08, S30, BRANCH-ATTESTATION-POLICY-ADMITS-SCHEME, BRANCH-ATTESTATION-POLICY-REFUSES-DISALLOWED-SCHEME
/// Contract: EcdsaP256Only admits solely EcdsaP256, EcdsaP256OrP384 admits EcdsaP256 and EcdsaP384, and both refuse all protocol-owned PQ/hybrid/Ed25519/Secp256k1 schemes.
/// Arrange: both IngestAttestationSchemePolicy variants and every SignatureSchemeId::ALL variant.
/// Act: evaluate policy.admits_signature_scheme(scheme) across the full Cartesian product.
/// Assert: exact admission boolean for every (policy, scheme) pair.
#[test]
fn attestation_scheme_policy_filters_external_ecdsa_curves_exhaustively() {
    // Arrange
    let p256_only = IngestAttestationSchemePolicy::EcdsaP256Only;
    let p256_or_p384 = IngestAttestationSchemePolicy::EcdsaP256OrP384;

    // Act
    let verdicts: Vec<(SignatureSchemeId, bool, bool)> = SignatureSchemeId::ALL
        .into_iter()
        .map(|scheme| {
            (
                scheme,
                p256_only.admits_signature_scheme(scheme),
                p256_or_p384.admits_signature_scheme(scheme),
            )
        })
        .collect();

    // Assert
    for (scheme, admitted_p256, admitted_both) in verdicts {
        let expected_p256 = matches!(scheme, SignatureSchemeId::EcdsaP256);
        let expected_both = matches!(
            scheme,
            SignatureSchemeId::EcdsaP256 | SignatureSchemeId::EcdsaP384
        );
        assert_eq!(admitted_p256, expected_p256);
        assert_eq!(admitted_both, expected_both);
    }
} // attestation_scheme_policy_filters_external_ecdsa_curves_exhaustively

/// Covers: FF-01, PC-02, BRANCH-SOURCE-NAMESPACE-AND-POSTURE-PROJECTIONS
/// Contract: IngestIdentifier::namespace returns Npm, slots and form descriptors project source_id/namespace and None single_use_form_descriptor, ReadOnlyNonIrreversible returns false, and UpstreamReleaseAttestation projects presence_kind and AliasStatementRecord.
/// Arrange: IngestIdentifier::Npm, all IngestInputSlot variants, all three form descriptors, IngestEffectPosture::ReadOnlyNonIrreversible, and both UpstreamReleaseAttestation arms.
/// Act: invoke namespace, source_id, single_use_form_descriptor, performs_irreversible_effect, presence_kind, and to_alias_statement_record.
/// Assert: every projection matches its exact typed value.
#[test]
fn source_namespace_posture_and_attestation_projections_return_exact_values() {
    // Arrange
    let signed = build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
        signature_bytes: Some(vec![0x7E_u8; MIN_ECDSA_SIGNATURE_BYTES]),
        ..Default::default()
    });
    let verified = UpstreamReleaseAttestation::VerifiedSignature {
        scheme_id: SignatureSchemeId::EcdsaP256,
        signed_statement: signed.clone(),
    };
    let absent = UpstreamReleaseAttestation::RecordedAbsence;
    let out_forms = build_ingest_output_form_bundle(Default::default());
    let tarball_form = out_forms.verified_tarball;
    let attestation_form = out_forms.validated_attestation;
    let escrow_form = out_forms.escrow_record;

    // Act
    let npm_namespace = IngestIdentifier::Npm.namespace();
    let verified_kind = verified.presence_kind();
    let verified_record = verified.to_alias_statement_record();
    let absent_kind = absent.presence_kind();
    let absent_record = absent.to_alias_statement_record();

    // Assert
    assert_eq!(npm_namespace, PackageNamespaceIdentifier::Npm);
    for slot in IngestInputSlot::ALL {
        assert_eq!(slot.single_use_form_descriptor(), None);
    }
    assert_eq!(tarball_form.source_id(), IngestIdentifier::Npm);
    assert_eq!(tarball_form.namespace(), PackageNamespaceIdentifier::Npm);
    assert_eq!(tarball_form.single_use_form_descriptor(), None);
    assert_eq!(attestation_form.source_id(), IngestIdentifier::Npm);
    assert_eq!(
        attestation_form.namespace(),
        PackageNamespaceIdentifier::Npm
    );
    assert_eq!(attestation_form.single_use_form_descriptor(), None);
    assert_eq!(escrow_form.source_id(), IngestIdentifier::Npm);
    assert_eq!(escrow_form.namespace(), PackageNamespaceIdentifier::Npm);
    assert_eq!(escrow_form.single_use_form_descriptor(), None);
    assert!(!IngestEffectPosture::ReadOnlyNonIrreversible.performs_irreversible_effect());
    assert_eq!(verified_kind, AttestationPresenceKind::VerifiedSignature);
    assert_eq!(
        verified_record,
        AliasStatementRecord::SignedStatement(signed)
    );
    assert_eq!(absent_kind, AttestationPresenceKind::RecordedAbsence);
    assert_eq!(absent_record, AliasStatementRecord::RecordedAbsence);
} // source_namespace_posture_and_attestation_projections_return_exact_values

/// Covers: FF-01, BRANCH-TARBALL-CEILING-OUT-OF-BOUNDS, BRANCH-TARBALL-CEILING-VALID, BRANCH-ADMIT-TARBALL-BYTES-EMPTY, BRANCH-ADMIT-TARBALL-BYTES-EXCEEDS-CEILING, BRANCH-ADMIT-TARBALL-BYTES-CONTENT-LENGTH-MISMATCH, BRANCH-ADMIT-TARBALL-BYTES-VALID
/// Contract: UpstreamTarballSizeCeiling rejects out-of-bounds ceilings, admits valid ceilings, and admit_tarball_bytes rejects empty bodies, over-ceiling headers or bodies, and Content-Length mismatches while admitting matching or undeclared in-ceiling bodies.
/// Arrange: sub-floor, over-ceiling, and minimum valid ceilings; empty, over-ceiling, mismatched Content-Length, and valid slices.
/// Act: invoke UpstreamTarballSizeCeiling::try_new and admit_tarball_bytes across every branch.
/// Assert: exact error variants on every refusal path and unchanged borrowed slice on valid paths.
#[test]
fn upstream_tarball_size_ceiling_enforces_bounds_and_content_length_checks() {
    // Arrange
    let valid_payload = vec![0xAB_u8; 64];
    let oversized_payload = vec![0xCD_u8; 1_025];

    // Act
    let min_ok = UpstreamTarballSizeCeiling::try_new(
        build_upstream_tarball_size_ceiling_constructor_params(
            UpstreamTarballSizeCeilingConstructorParamsOverrides {
                max_bytes: Some(MIN_UPSTREAM_TARBALL_CEILING_BYTES),
            },
        ),
    )
    .expect("minimum ceiling is valid");
    let max_ok = UpstreamTarballSizeCeiling::try_new(
        build_upstream_tarball_size_ceiling_constructor_params(
            UpstreamTarballSizeCeilingConstructorParamsOverrides {
                max_bytes: Some(MAX_UPSTREAM_TARBALL_CEILING_BYTES),
            },
        ),
    )
    .expect("maximum ceiling is valid");

    // Assert
    assert_eq!(min_ok.max_bytes(), MIN_UPSTREAM_TARBALL_CEILING_BYTES);
    assert_eq!(max_ok.max_bytes(), MAX_UPSTREAM_TARBALL_CEILING_BYTES);
    for (case_name, attempted_bytes) in [
        (
            "BRANCH-TARBALL-CEILING-OUT-OF-BOUNDS: sub-floor ceiling",
            MIN_UPSTREAM_TARBALL_CEILING_BYTES - 1,
        ),
        (
            "BRANCH-TARBALL-CEILING-OUT-OF-BOUNDS: over-maximum ceiling",
            MAX_UPSTREAM_TARBALL_CEILING_BYTES + 1,
        ),
    ] {
        assert_eq!(
            UpstreamTarballSizeCeiling::try_new(
                build_upstream_tarball_size_ceiling_constructor_params(
                    UpstreamTarballSizeCeilingConstructorParamsOverrides {
                        max_bytes: Some(attempted_bytes),
                    },
                )
            ),
            Err(IngestDeclarationError::TarballCeilingOutOfBounds {
                attempted_bytes,
                min_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES,
                max_bytes: MAX_UPSTREAM_TARBALL_CEILING_BYTES,
            }),
            "{case_name}"
        );
    }
    let no_len = AdmitTarballBytesParamsOverrides {
        declared_content_length: Some(None),
    };
    let zero_len = AdmitTarballBytesParamsOverrides {
        declared_content_length: Some(Some(0)),
    };
    let over_len = AdmitTarballBytesParamsOverrides {
        declared_content_length: Some(Some(u64::from(MIN_UPSTREAM_TARBALL_CEILING_BYTES) + 1)),
    };
    let mismatch_len = AdmitTarballBytesParamsOverrides {
        declared_content_length: Some(Some(128)),
    };
    let refusal_cases = [
        (
            "BRANCH-ADMIT-TARBALL-BYTES-EMPTY: empty body without Content-Length",
            build_admit_tarball_bytes_params(&[], no_len),
            IngestDeclarationError::EmptyTarballPayload,
        ),
        (
            "BRANCH-ADMIT-TARBALL-BYTES-EMPTY: empty body with zero Content-Length",
            build_admit_tarball_bytes_params(&[], zero_len),
            IngestDeclarationError::EmptyTarballPayload,
        ),
        (
            "BRANCH-ADMIT-TARBALL-BYTES-EXCEEDS-CEILING: over-ceiling Content-Length",
            build_admit_tarball_bytes_params(&valid_payload, over_len),
            IngestDeclarationError::TarballExceedsCeiling {
                actual_bytes: u64::from(MIN_UPSTREAM_TARBALL_CEILING_BYTES) + 1,
                ceiling_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES,
            },
        ),
        (
            "BRANCH-ADMIT-TARBALL-BYTES-EXCEEDS-CEILING: over-ceiling body bytes",
            build_admit_tarball_bytes_params(&oversized_payload, no_len),
            IngestDeclarationError::TarballExceedsCeiling {
                actual_bytes: 1_025,
                ceiling_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES,
            },
        ),
        (
            "BRANCH-ADMIT-TARBALL-BYTES-CONTENT-LENGTH-MISMATCH: truncated empty body",
            build_admit_tarball_bytes_params(&[], mismatch_len),
            IngestDeclarationError::TarballContentLengthMismatch {
                declared_content_length: 128,
                actual_bytes: 0,
            },
        ),
        (
            "BRANCH-ADMIT-TARBALL-BYTES-CONTENT-LENGTH-MISMATCH: mismatched non-empty body",
            build_admit_tarball_bytes_params(&valid_payload, mismatch_len),
            IngestDeclarationError::TarballContentLengthMismatch {
                declared_content_length: 128,
                actual_bytes: 64,
            },
        ),
    ];
    for (case_name, params, expected_err) in refusal_cases {
        assert_eq!(
            min_ok.admit_tarball_bytes(params),
            Err(expected_err),
            "{case_name}"
        );
    }
    assert_eq!(
        min_ok.admit_tarball_bytes(build_admit_tarball_bytes_params(&valid_payload, no_len)),
        Ok(valid_payload.as_slice())
    );
    assert_eq!(
        min_ok.admit_tarball_bytes(build_admit_tarball_bytes_params(
            &valid_payload,
            AdmitTarballBytesParamsOverrides::default(),
        )),
        Ok(valid_payload.as_slice())
    );
} // upstream_tarball_size_ceiling_enforces_bounds_and_content_length_checks

/// Covers: FF-01, BRANCH-CALL-BUDGET-DEADLINE-OUT-OF-BOUNDS, BRANCH-CALL-BUDGET-ATTEMPTS-OR-BACKOFF-REFUSED, BRANCH-CALL-BUDGET-VALID
/// Contract: IngestCallBudget enforces deadline, max_attempts, and base_backoff_millis bounds including backoff <= deadline when max_attempts > 1.
/// Arrange: out-of-bounds deadlines, zero/excessive attempts, out-of-bounds or deadline-exceeding backoffs, and valid boundary budgets.
/// Act: invoke IngestCallBudget::try_new and project fields.
/// Assert: exact refusal errors and exact projected values on valid budgets.
#[test]
fn ingest_call_budget_enforces_deadline_attempts_and_backoff_invariants() {
    // Arrange
    let single_try_params =
        build_ingest_call_budget_constructor_params(IngestCallBudgetConstructorParamsOverrides {
            deadline_millis: Some(MIN_INGEST_DEADLINE_MILLIS),
            max_attempts: Some(1),
            base_backoff_millis: Some(MAX_INGEST_RETRY_BACKOFF_MILLIS),
        });
    let multi_try_params =
        build_ingest_call_budget_constructor_params(IngestCallBudgetConstructorParamsOverrides {
            deadline_millis: Some(MAX_INGEST_DEADLINE_MILLIS),
            max_attempts: Some(MAX_INGEST_RETRY_ATTEMPTS),
            base_backoff_millis: Some(MAX_INGEST_RETRY_BACKOFF_MILLIS),
        });
    let default_deadline = build_ingest_call_budget(Default::default()).deadline_millis();
    let refusal_cases = [
        (
            "BRANCH-CALL-BUDGET-DEADLINE-OUT-OF-BOUNDS: sub-floor deadline",
            build_ingest_call_budget_constructor_params(
                IngestCallBudgetConstructorParamsOverrides {
                    deadline_millis: Some(MIN_INGEST_DEADLINE_MILLIS - 1),
                    ..Default::default()
                },
            ),
            IngestDeclarationError::DeadlineOutOfBounds {
                attempted_millis: MIN_INGEST_DEADLINE_MILLIS - 1,
                min_millis: MIN_INGEST_DEADLINE_MILLIS,
                max_millis: MAX_INGEST_DEADLINE_MILLIS,
            },
        ),
        (
            "BRANCH-CALL-BUDGET-DEADLINE-OUT-OF-BOUNDS: over-maximum deadline",
            build_ingest_call_budget_constructor_params(
                IngestCallBudgetConstructorParamsOverrides {
                    deadline_millis: Some(MAX_INGEST_DEADLINE_MILLIS + 1),
                    ..Default::default()
                },
            ),
            IngestDeclarationError::DeadlineOutOfBounds {
                attempted_millis: MAX_INGEST_DEADLINE_MILLIS + 1,
                min_millis: MIN_INGEST_DEADLINE_MILLIS,
                max_millis: MAX_INGEST_DEADLINE_MILLIS,
            },
        ),
        (
            "BRANCH-CALL-BUDGET-ATTEMPTS-OR-BACKOFF-REFUSED: zero attempts",
            build_ingest_call_budget_constructor_params(
                IngestCallBudgetConstructorParamsOverrides {
                    max_attempts: Some(0),
                    ..Default::default()
                },
            ),
            IngestDeclarationError::RetryAttemptsOutOfBounds {
                attempted_count: 0,
                max_count: MAX_INGEST_RETRY_ATTEMPTS,
            },
        ),
        (
            "BRANCH-CALL-BUDGET-ATTEMPTS-OR-BACKOFF-REFUSED: over-maximum attempts",
            build_ingest_call_budget_constructor_params(
                IngestCallBudgetConstructorParamsOverrides {
                    max_attempts: Some(MAX_INGEST_RETRY_ATTEMPTS + 1),
                    ..Default::default()
                },
            ),
            IngestDeclarationError::RetryAttemptsOutOfBounds {
                attempted_count: MAX_INGEST_RETRY_ATTEMPTS + 1,
                max_count: MAX_INGEST_RETRY_ATTEMPTS,
            },
        ),
        (
            "BRANCH-CALL-BUDGET-ATTEMPTS-OR-BACKOFF-REFUSED: sub-floor backoff",
            build_ingest_call_budget_constructor_params(
                IngestCallBudgetConstructorParamsOverrides {
                    base_backoff_millis: Some(MIN_INGEST_RETRY_BACKOFF_MILLIS - 1),
                    ..Default::default()
                },
            ),
            IngestDeclarationError::RetryBackoffOutOfBounds {
                attempted_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS - 1,
                min_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_INGEST_RETRY_BACKOFF_MILLIS,
                deadline_millis: default_deadline,
            },
        ),
        (
            "BRANCH-CALL-BUDGET-ATTEMPTS-OR-BACKOFF-REFUSED: backoff exceeds multi-attempt deadline",
            build_ingest_call_budget_constructor_params(
                IngestCallBudgetConstructorParamsOverrides {
                    deadline_millis: Some(1_000),
                    base_backoff_millis: Some(1_001),
                    ..Default::default()
                },
            ),
            IngestDeclarationError::RetryBackoffOutOfBounds {
                attempted_millis: 1_001,
                min_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_INGEST_RETRY_BACKOFF_MILLIS,
                deadline_millis: 1_000,
            },
        ),
    ];

    // Act
    let single_try = IngestCallBudget::try_new(single_try_params)
        .expect("single-attempt budget allows backoff above deadline");
    let multi_try =
        IngestCallBudget::try_new(multi_try_params).expect("max multi-attempt budget is valid");

    // Assert
    assert_eq!(single_try.deadline_millis(), MIN_INGEST_DEADLINE_MILLIS);
    assert_eq!(single_try.max_attempts(), 1);
    assert_eq!(
        single_try.base_backoff_millis(),
        MAX_INGEST_RETRY_BACKOFF_MILLIS
    );
    assert_eq!(multi_try.deadline_millis(), MAX_INGEST_DEADLINE_MILLIS);
    assert_eq!(multi_try.max_attempts(), MAX_INGEST_RETRY_ATTEMPTS);
    assert_eq!(
        multi_try.base_backoff_millis(),
        MAX_INGEST_RETRY_BACKOFF_MILLIS
    );
    for (case_name, params, expected_err) in refusal_cases {
        assert_eq!(
            IngestCallBudget::try_new(params),
            Err(expected_err),
            "{case_name}"
        );
    }
} // ingest_call_budget_enforces_deadline_attempts_and_backoff_invariants
