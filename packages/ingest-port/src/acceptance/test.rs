//! Unit tests for derived closed-set ordering, [`IngestReceivedSlotForm`] projections, [`IngestCompositionRefusal`] `Display` and `Error::source`, and function-pointer conformance in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, IngestAttestationSchemePolicy,
    IngestCallBudgetConstructorParamsOverrides, IngestCrossSlotRelation, IngestIdentifier,
    IngestInheritedProperty, IngestInnerSelection, IngestInputFormBundleOverrides, IngestInputSlot,
    IngestOperationKind, IngestOutputInheritanceOverrides, ReleaseAttestationFormDescriptor,
    TarballMutabilityPosture, UpstreamTarballFormDescriptor,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_ingest_input_form_bundle, build_ingest_output_inheritance,
    build_upstream_tarball_size_ceiling,
};

use super::{
    AdmitIngestCompositionFn, IngestAcceptanceDepsOverrides, IngestAcceptanceInputForms,
    IngestAcceptanceParamsOverrides, IngestAcceptancePayloadOverrides,
    IngestAcceptedCompositionOverrides, IngestCompositionRefusal, IngestReceivedSlotForm,
    admit_ingest_composition, build_ingest_acceptance_deps, build_ingest_acceptance_params,
    build_ingest_acceptance_payload, build_ingest_accepted_composition,
    mock_admit_ingest_composition,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks IngestReceivedSlotForm and IngestAcceptanceInputForms variants in declared order and orders same-variant single-field variations plus IngestAcceptancePayload and IngestAcceptedComposition lexicographically by fields.
/// Arrange: all three IngestReceivedSlotForm variants plus two AttestationQuery instances differing only in scheme_policy, both IngestAcceptanceInputForms arms plus two FullBundle instances differing only in attestation_query, two payloads differing in plaintext_disclosure_mode, and two accepted compositions differing in operation_kind.
/// Act: insert each tuple of values in reverse order into BTreeSet instances and collect ascending iteration output.
/// Assert: every BTreeSet yields strictly ascending canonical declared and single-field order matching Ord::cmp.
#[test]
fn closed_set_and_record_types_order_deterministically_via_derived_ord() {
    // Arrange
    let bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let pq_attestation_query = ReleaseAttestationFormDescriptor::VerificationQuery {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let pq_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
        attestation_query: Some(pq_attestation_query),
        ..Default::default()
    });
    let tarball_slot = IngestReceivedSlotForm::TarballFetch(bundle.tarball_fetch);
    let attestation_slot = IngestReceivedSlotForm::AttestationQuery(bundle.attestation_query);
    let pq_attestation_slot = IngestReceivedSlotForm::AttestationQuery(pq_attestation_query);
    let escrow_slot = IngestReceivedSlotForm::EscrowBinding(bundle.escrow_binding);

    let full_input = IngestAcceptanceInputForms::FullBundle(bundle);
    let pq_full_input = IngestAcceptanceInputForms::FullBundle(pq_bundle);
    let active_input = IngestAcceptanceInputForms::ActiveSlot(tarball_slot);

    let public_payload =
        build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides::default());
    let keyed_payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
        plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
        ..Default::default()
    });

    let fetch_comp =
        build_ingest_accepted_composition(IngestAcceptedCompositionOverrides::default());
    let attest_comp = build_ingest_accepted_composition(IngestAcceptedCompositionOverrides {
        operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
        ..Default::default()
    });

    // Act
    let slot_set = BTreeSet::from([
        escrow_slot,
        pq_attestation_slot,
        attestation_slot,
        tarball_slot,
    ]);
    let input_forms_set = BTreeSet::from([active_input, pq_full_input, full_input]);
    let payload_set = BTreeSet::from([keyed_payload.clone(), public_payload.clone()]);
    let comp_set = BTreeSet::from([attest_comp.clone(), fetch_comp.clone()]);

    // Assert
    assert!(tarball_slot < attestation_slot);
    assert!(attestation_slot < pq_attestation_slot);
    assert!(pq_attestation_slot < escrow_slot);
    assert_eq!(
        slot_set.into_iter().collect::<Vec<_>>(),
        vec![
            tarball_slot,
            attestation_slot,
            pq_attestation_slot,
            escrow_slot
        ]
    );
    assert!(full_input < pq_full_input);
    assert!(pq_full_input < active_input);
    assert_eq!(
        input_forms_set.into_iter().collect::<Vec<_>>(),
        vec![full_input, pq_full_input, active_input]
    );
    assert!(public_payload < keyed_payload);
    assert_eq!(
        payload_set.into_iter().collect::<Vec<_>>(),
        vec![public_payload, keyed_payload]
    );
    assert!(fetch_comp < attest_comp);
    assert_eq!(
        comp_set.into_iter().collect::<Vec<_>>(),
        vec![fetch_comp, attest_comp]
    );
} // closed_set_and_record_types_order_deterministically_via_derived_ord

/// Covers: IC-05, FF-01, PC-02, BRANCH-RECEIVED-SLOT-PROJECTION
/// Contract: IngestReceivedSlotForm projects slot, source_id, namespace, and single_use_form_descriptor (None) exhaustively across both request and output descriptors.
/// Arrange: request-arm and output-arm descriptors wrapped in TarballFetch, AttestationQuery, and EscrowBinding.
/// Act: invoke slot(), source_id(), namespace(), and single_use_form_descriptor() on all six instances.
/// Assert: each instance returns its owning IngestInputSlot, IngestIdentifier::Npm, PackageNamespaceIdentifier::Npm, and None.
#[test]
fn received_slot_form_projects_slot_source_namespace_and_none_single_use() {
    // Arrange
    let bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let verified_tarball = UpstreamTarballFormDescriptor::VerifiedTarball {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        tarball_ceiling: build_upstream_tarball_size_ceiling(
            UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
        ),
        mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let validated_attestation = ReleaseAttestationFormDescriptor::ValidatedAttestation {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let escrow_record = EscrowProvenanceFormDescriptor::EscrowRecord {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
    };
    let cases = [
        (
            IngestReceivedSlotForm::TarballFetch(bundle.tarball_fetch),
            IngestInputSlot::TarballFetchRequest,
        ),
        (
            IngestReceivedSlotForm::TarballFetch(verified_tarball),
            IngestInputSlot::TarballFetchRequest,
        ),
        (
            IngestReceivedSlotForm::AttestationQuery(bundle.attestation_query),
            IngestInputSlot::AttestationVerificationQuery,
        ),
        (
            IngestReceivedSlotForm::AttestationQuery(validated_attestation),
            IngestInputSlot::AttestationVerificationQuery,
        ),
        (
            IngestReceivedSlotForm::EscrowBinding(bundle.escrow_binding),
            IngestInputSlot::EscrowProvenanceBindingInput,
        ),
        (
            IngestReceivedSlotForm::EscrowBinding(escrow_record),
            IngestInputSlot::EscrowProvenanceBindingInput,
        ),
    ];

    for (received, expected_slot) in cases {
        // Act
        let actual_slot = received.slot();
        let actual_source_id = received.source_id();
        let actual_namespace = received.namespace();
        let actual_single_use = received.single_use_form_descriptor();

        // Assert
        assert_eq!(actual_slot, expected_slot);
        assert_eq!(actual_source_id, IngestIdentifier::Npm);
        assert_eq!(actual_namespace, PackageNamespaceIdentifier::Npm);
        assert_eq!(actual_single_use, None);
    }
} // received_slot_form_projects_slot_source_namespace_and_none_single_use

/// Covers: IC-05, FF-01, PC-02, LC08, S30, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// Contract: every IngestCompositionRefusal variant formats canonical secret-free Display text, returns None from std::error::Error::source, and is Send + Sync + 'static.
/// Arrange: representative values covering all 22 IngestCompositionRefusal variants (including None and Some slots for NonCtMerkle512PlaintextScheme).
/// Act: format each refusal via Display and inspect std::error::Error::source and Send + Sync + 'static bounds.
/// Assert: every Display string is non-empty and includes its expected canonical spellings/numbers, and every Error::source call returns None.
#[test]
fn refusal_display_is_secret_free_and_error_source_is_none_for_every_variant() {
    // Arrange
    assert_send_sync_static::<IngestCompositionRefusal>();
    let ceiling_low =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(2_048),
        });
    let ceiling_high =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(8_192),
        });
    let budget_a = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        deadline_millis: Some(5_000),
        max_attempts: Some(2),
        base_backoff_millis: Some(100),
    });
    let budget_b = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        deadline_millis: Some(9_000),
        max_attempts: Some(3),
        base_backoff_millis: Some(250),
    });
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 48,
    };
    let single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 32,
    };
    let inheritance = build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
        property: Some(IngestInheritedProperty::AuthorityPosture),
        ..Default::default()
    });
    let cases = [
        (
            IngestCompositionRefusal::MemberAndNamespaceAlignment {
                declared_source: IngestIdentifier::Npm,
                requested_source: IngestIdentifier::Npm,
                declared_namespace: PackageNamespaceIdentifier::Npm,
                requested_namespace: PackageNamespaceIdentifier::Npm,
            },
            vec!["declared (npm, npm) vs requested (npm, npm)"],
        ),
        (
            IngestCompositionRefusal::MissingDeclaredSingleUseSlot {
                slot: IngestInputSlot::TarballFetchRequest,
            },
            vec!["tarball_fetch_request"],
        ),
        (
            IngestCompositionRefusal::SingleUseCustodyForbidden {
                slot: IngestInputSlot::AttestationVerificationQuery,
                forbidden_form: single_use_form,
            },
            vec![
                "attestation_verification_query",
                "unscoped:public:signed_intent:32B",
            ],
        ),
        (
            IngestCompositionRefusal::SecretMaterialForbidden {
                slot: IngestInputSlot::EscrowProvenanceBindingInput,
                secret_form,
                custody_class: SecretCustodyClass::MemoryOnly,
            },
            vec![
                "escrow_provenance_binding_input",
                "decrypted_credential:memory_only:48B",
                "memory_only",
            ],
        ),
        (
            IngestCompositionRefusal::DisallowedIdempotencyScope {
                scope_kind: IdempotencyScopeKind::SagaCompensation,
            },
            vec!["saga_compensation"],
        ),
        (
            IngestCompositionRefusal::UnsupportedAttestationSchemePolicy {
                requested_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            },
            vec!["ecdsa_p256_or_p384"],
        ),
        (
            IngestCompositionRefusal::DisallowedAttestationSignatureScheme {
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                disallowed_scheme: SignatureSchemeId::EcdsaP384,
            },
            vec!["ecdsa_p256_only", "ecdsa_p384"],
        ),
        (
            IngestCompositionRefusal::TarballCeilingOutsideDeclaration {
                requested_ceiling: ceiling_high,
                min_declared: ceiling_low,
                max_declared: ceiling_low,
            },
            vec!["8192", "2048"],
        ),
        (
            IngestCompositionRefusal::DeadlineOutsideDeclaration {
                requested_deadline_millis: 500,
                min_declared_millis: 1_000,
                max_declared_millis: 30_000,
            },
            vec!["500", "1000", "30000"],
        ),
        (
            IngestCompositionRefusal::RetryBudgetOutsideDeclaration {
                requested_attempts: 4,
                max_declared_attempts: 2,
                base_backoff_millis: 250,
                deadline_millis: 5_000,
            },
            vec!["4", "2", "250", "5000"],
        ),
        (
            IngestCompositionRefusal::InvalidUpstreamTlsProfileForm {
                actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            vec!["tls_profile_pinned_ml_dsa_87"],
        ),
        (
            IngestCompositionRefusal::NonPublicPlaintextDisclosureMode {
                actual_mode: PlaintextRootDisclosureMode::Keyed,
            },
            vec!["keyed"],
        ),
        (
            IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
                slot: None,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            vec!["plan", "blake3_bao_1k"],
        ),
        (
            IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
                slot: Some(IngestInputSlot::AttestationVerificationQuery),
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            vec!["attestation_verification_query", "blake3_bao_1k"],
        ),
        (
            IngestCompositionRefusal::MissingRequiredCrossSlotRelation {
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                missing_relation: IngestCrossSlotRelation::WebPkiZeroRttRejectingTlsBinding,
            },
            vec![
                "fetch_upstream_tarball",
                "web_pki_zero_rtt_rejecting_tls_binding",
            ],
        ),
        (
            IngestCompositionRefusal::MissingRequiredInnerSelection {
                operation_kind: IngestOperationKind::VerifyReleaseAttestation,
                missing_selection: IngestInnerSelection::Signature,
            },
            vec!["verify_release_attestation", "signature"],
        ),
        (
            IngestCompositionRefusal::InvalidOutputInheritance { inheritance },
            vec![
                "verified_upstream_tarball",
                "authority_posture",
                "tarball_fetch_request",
            ],
        ),
        (
            IngestCompositionRefusal::OperationSlotMismatch {
                operation_kind: IngestOperationKind::BindEscrowProvenance,
                expected_slot: IngestInputSlot::EscrowProvenanceBindingInput,
                received_slot: IngestInputSlot::TarballFetchRequest,
            },
            vec![
                "bind_escrow_provenance",
                "escrow_provenance_binding_input",
                "tarball_fetch_request",
            ],
        ),
        (
            IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot {
                slot: IngestInputSlot::TarballFetchRequest,
            },
            vec!["tarball_fetch_request"],
        ),
        (
            IngestCompositionRefusal::InputSlotTarballCeilingMismatch {
                plan_ceiling: ceiling_low,
                slot_ceiling: ceiling_high,
            },
            vec!["2048", "8192"],
        ),
        (
            IngestCompositionRefusal::InputSlotCallBudgetMismatch {
                plan_budget: budget_a,
                slot_budget: budget_b,
            },
            vec!["5000", "9000"],
        ),
        (
            IngestCompositionRefusal::CrossSlotSchemePolicyMismatch {
                slot: IngestInputSlot::EscrowProvenanceBindingInput,
                plan_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                slot_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            },
            vec![
                "escrow_provenance_binding_input",
                "ecdsa_p256_only",
                "ecdsa_p256_or_p384",
            ],
        ),
        (
            IngestCompositionRefusal::CrossSlotDescriptorFieldMismatch {
                slot: IngestInputSlot::EscrowProvenanceBindingInput,
            },
            vec!["escrow_provenance_binding_input"],
        ),
    ];

    for (refusal, expected_tokens) in cases {
        // Act
        let rendered = refusal.to_string();
        let source = refusal.source();

        // Assert
        assert!(!rendered.is_empty());
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "expected Display '{rendered}' to contain '{token}'"
            );
        }
        assert!(source.is_none());
    }
} // refusal_display_is_secret_free_and_error_source_is_none_for_every_variant

/// Covers: IC-05, BRANCH-ACCEPT-COMPOSITION-AND-COMPUTE-OUTPUT-FORMS
/// Contract: admit_ingest_composition and mock_admit_ingest_composition conform identically to AdmitIngestCompositionFn and agree on default builder inputs.
/// Arrange: default deps, params, and payload built from test-support builders plus function-pointer coercions.
/// Act: invoke both function pointers with identical default inputs.
/// Assert: both return identical Ok(build_ingest_accepted_composition(Default::default())).
#[test]
fn real_and_mock_acceptance_functions_conform_to_fn_pointer_and_match_defaults() {
    // Arrange
    let real_fn: AdmitIngestCompositionFn = admit_ingest_composition;
    let mock_fn: AdmitIngestCompositionFn = mock_admit_ingest_composition;
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides::default());
    let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
        presented_single_use_slots: Some(BTreeMap::from([(
            IngestInputSlot::TarballFetchRequest,
            None,
        )])),
        presented_secret_slots: Some(BTreeMap::from([(
            IngestInputSlot::TarballFetchRequest,
            None,
        )])),
        ..Default::default()
    });
    let expected = build_ingest_accepted_composition(IngestAcceptedCompositionOverrides::default());

    // Act
    let real_result = real_fn(&deps, params.clone(), payload.clone());
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(real_result, Ok(expected.clone()));
    assert_eq!(mock_result, Ok(expected));
} // real_and_mock_acceptance_functions_conform_to_fn_pointer_and_match_defaults
