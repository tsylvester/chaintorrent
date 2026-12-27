//! Unit tests covering static `IngestMemberDeclaration` assembly, inner-family selection bindings, port-refusal propagation, and secret-free error formatting/source delegation in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use hashing_port::declaration::HashingIdentifier;
use ingest_port::declaration::{
    EscrowAuthorityPosture, IngestAttestationSchemePolicy,
    IngestCallBudgetConstructorParamsOverrides, IngestCrashRepetition, IngestCrossSlotRelation,
    IngestDeclarationError, IngestEffectPosture, IngestIdentifier, IngestInheritedProperty,
    IngestInnerSelection, IngestInputSlot, IngestOutputInheritance, IngestOutputSlot,
    IngestTransientFailureKind, MAX_UPSTREAM_TARBALL_CEILING_BYTES, MIN_INGEST_DEADLINE_MILLIS,
    MIN_UPSTREAM_TARBALL_CEILING_BYTES, TarballMutabilityPosture,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_upstream_tarball_size_ceiling,
};
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use signature_port::declaration::{SignatureIdentifier, SignatureLayerRole};

use crate::settings::{NpmIngestSettingsOverrides, build_npm_ingest_settings};

use super::{
    NpmIngestDeclarationDepsOverrides, NpmIngestDeclarationError, NpmIngestDeclarationFn,
    NpmIngestDeclarationParamsOverrides, NpmIngestDeclarationPayloadOverrides,
    NpmIngestInnerSelectionBindingsOverrides, build_npm_ingest_declaration_deps,
    build_npm_ingest_declaration_params, build_npm_ingest_declaration_payload,
    build_npm_ingest_inner_selection_bindings, build_npm_ingest_member_declaration,
    build_npm_ingest_member_declaration_with_floors, mock_build_npm_ingest_member_declaration,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn expected_output_inheritances() -> BTreeSet<IngestOutputInheritance> {
    [
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
            property: IngestInheritedProperty::SourceIdentifier,
            source_input_slot: IngestInputSlot::TarballFetchRequest,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
            property: IngestInheritedProperty::Namespace,
            source_input_slot: IngestInputSlot::TarballFetchRequest,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
            property: IngestInheritedProperty::TarballCeiling,
            source_input_slot: IngestInputSlot::TarballFetchRequest,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
            property: IngestInheritedProperty::MutabilityPosture,
            source_input_slot: IngestInputSlot::TarballFetchRequest,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::ValidatedReleaseAttestation,
            property: IngestInheritedProperty::SourceIdentifier,
            source_input_slot: IngestInputSlot::AttestationVerificationQuery,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::ValidatedReleaseAttestation,
            property: IngestInheritedProperty::Namespace,
            source_input_slot: IngestInputSlot::AttestationVerificationQuery,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::ValidatedReleaseAttestation,
            property: IngestInheritedProperty::AttestationSchemePolicy,
            source_input_slot: IngestInputSlot::AttestationVerificationQuery,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::ValidatedReleaseAttestation,
            property: IngestInheritedProperty::CommitmentScheme,
            source_input_slot: IngestInputSlot::AttestationVerificationQuery,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::EscrowProvenanceRecord,
            property: IngestInheritedProperty::SourceIdentifier,
            source_input_slot: IngestInputSlot::EscrowProvenanceBindingInput,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::EscrowProvenanceRecord,
            property: IngestInheritedProperty::Namespace,
            source_input_slot: IngestInputSlot::EscrowProvenanceBindingInput,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::EscrowProvenanceRecord,
            property: IngestInheritedProperty::AttestationSchemePolicy,
            source_input_slot: IngestInputSlot::EscrowProvenanceBindingInput,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::EscrowProvenanceRecord,
            property: IngestInheritedProperty::CommitmentScheme,
            source_input_slot: IngestInputSlot::EscrowProvenanceBindingInput,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::EscrowProvenanceRecord,
            property: IngestInheritedProperty::DeploymentIdForm,
            source_input_slot: IngestInputSlot::EscrowProvenanceBindingInput,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::EscrowProvenanceRecord,
            property: IngestInheritedProperty::ParameterSetForm,
            source_input_slot: IngestInputSlot::EscrowProvenanceBindingInput,
        },
        IngestOutputInheritance {
            output_slot: IngestOutputSlot::EscrowProvenanceRecord,
            property: IngestInheritedProperty::AuthorityPosture,
            source_input_slot: IngestInputSlot::EscrowProvenanceBindingInput,
        },
    ]
    .into_iter()
    .collect()
}

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-DECLARATION-P256-ONLY-POLICY, BRANCH-INNER-BINDINGS-PROJECTIONS
/// Contract: build_npm_ingest_member_declaration with EcdsaP256Only seals all fixed npm invariants, operational bounds from settings, P256-only scheme policy admission, None-only single-use slots, read-only execution key admission, and CtMerkle + P256 inner bindings.
/// Arrange: validated NpmIngestSettings configured with EcdsaP256Only, 65_536-byte tarball ceiling, 5_000 ms deadline, and 2 retry attempts, plus four execution idempotency keys across all scope kinds.
/// Act: invoke build_npm_ingest_member_declaration and inspect every member_declaration and inner_selections projection.
/// Assert: member_declaration matches every declared npm identity, operational bound, TLS/Option C1/escrow invariant, None-only single-use slot map, 15 output inheritances, cross-slot relations, inner selections, read-only posture, and execution key admission; inner_selections projects CtMerkle, {P256}, and UpstreamIngestAttestation.
#[test]
fn build_declaration_p256_only_policy_seals_all_invariants_and_p256_bindings() {
    // Arrange
    let custom_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(65_536),
        });
    let custom_budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        deadline_millis: Some(5_000),
        max_attempts: Some(2),
        base_backoff_millis: Some(100),
    });
    let settings = build_npm_ingest_settings(NpmIngestSettingsOverrides {
        tarball_ceiling: Some(custom_ceiling),
        call_budget: Some(custom_budget),
        attestation_scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256Only),
        ..NpmIngestSettingsOverrides::default()
    });
    let deps = build_npm_ingest_declaration_deps(NpmIngestDeclarationDepsOverrides::default());
    let params = build_npm_ingest_declaration_params(NpmIngestDeclarationParamsOverrides {
        settings: Some(settings),
    });
    let payload =
        build_npm_ingest_declaration_payload(NpmIngestDeclarationPayloadOverrides::default());
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let inner_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let comp_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let fin_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let expected_single_use: BTreeMap<_, _> = IngestInputSlot::ALL
        .into_iter()
        .map(|slot| (slot, None))
        .collect();

    // Act
    let result = build_npm_ingest_member_declaration(&deps, params, payload);

    // Assert
    assert!(
        result.is_ok(),
        "P256-only settings must assemble valid declaration: {result:?}"
    );
    let Ok(output) = result else {
        return;
    };
    let decl = &output.member_declaration;
    let bindings = &output.inner_selections;

    assert_eq!(decl.identifier(), IngestIdentifier::Npm);
    assert_eq!(decl.namespace(), PackageNamespaceIdentifier::Npm);
    assert_eq!(
        decl.admitted_scheme_policies(),
        &BTreeSet::from([IngestAttestationSchemePolicy::EcdsaP256Only])
    );
    assert_eq!(
        decl.min_tarball_ceiling().max_bytes(),
        MIN_UPSTREAM_TARBALL_CEILING_BYTES
    );
    assert_eq!(decl.max_tarball_ceiling(), custom_ceiling);
    assert_eq!(decl.min_deadline_millis(), MIN_INGEST_DEADLINE_MILLIS);
    assert_eq!(decl.max_deadline_millis(), 5_000);
    assert_eq!(decl.max_retry_attempts(), 2);
    assert_eq!(
        decl.transient_retry_failures(),
        &IngestTransientFailureKind::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.mutability_posture(),
        TarballMutabilityPosture::ImmutableBytesRequired
    );
    assert_eq!(
        decl.accepted_tls_profile_forms(),
        &BTreeSet::from([TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint])
    );
    assert_eq!(
        decl.accepted_commitment_schemes(),
        &BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])
    );
    assert_eq!(
        decl.accepted_deployment_id_forms(),
        &BTreeSet::from([DeploymentIdFormDescriptor::CanonicalBytes64])
    );
    assert_eq!(
        decl.accepted_parameter_set_forms(),
        &BTreeSet::from([ParameterSetDigestFormDescriptor::CanonicalBytes64])
    );
    assert_eq!(
        decl.authority_posture(),
        EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant
    );
    assert_eq!(decl.declared_single_use_slot_forms(), &expected_single_use);
    assert_eq!(decl.output_inheritances(), &expected_output_inheritances());
    assert_eq!(
        decl.cross_slot_relations(),
        &IngestCrossSlotRelation::ALL.into_iter().collect()
    );
    assert_eq!(
        decl.fixed_inner_selections(),
        &BTreeSet::from([
            IngestInnerSelection::Hashing,
            IngestInnerSelection::Signature
        ])
    );
    assert_eq!(
        decl.effect_posture(),
        IngestEffectPosture::ReadOnlyNonIrreversible
    );
    assert!(!decl.performs_irreversible_effect());
    assert!(!decl.refusal_can_follow_irreversible_effect());
    assert_eq!(
        decl.crash_repetition(),
        IngestCrashRepetition::SafeReadOnlyRepeatable
    );
    assert!(decl.can_raise_post_admission_refusal());
    assert!(decl.admits_execution_key(&stage_key));
    assert!(decl.admits_execution_key(&inner_key));
    assert!(!decl.admits_execution_key(&comp_key));
    assert!(!decl.admits_execution_key(&fin_key));

    assert_eq!(bindings.hashing_member(), HashingIdentifier::CtMerkle);
    assert_eq!(
        bindings.signature_members(),
        &BTreeSet::from([SignatureIdentifier::P256])
    );
    assert_eq!(
        bindings.signature_layer_role(),
        SignatureLayerRole::UpstreamIngestAttestation
    );
} // build_declaration_p256_only_policy_seals_all_invariants_and_p256_bindings

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-DECLARATION-P256-OR-P384-POLICY, BRANCH-INNER-BINDINGS-PROJECTIONS
/// Contract: build_npm_ingest_member_declaration with EcdsaP256OrP384 admits both EcdsaP256Only and EcdsaP256OrP384 policies and binds both P256 and P384 signature concretes alongside CtMerkle, matching NpmIngestDeclarationFn.
/// Arrange: default NpmIngestSettings (EcdsaP256OrP384) and function pointers typed as NpmIngestDeclarationFn for production and mock builders.
/// Act: invoke both build_npm_ingest_member_declaration and mock_build_npm_ingest_member_declaration via NpmIngestDeclarationFn.
/// Assert: production output admits {EcdsaP256Only, EcdsaP256OrP384}, binds CtMerkle, {P256, P384}, and UpstreamIngestAttestation, and carries settings bounds; mock output also returns Ok.
#[test]
fn build_declaration_p256_or_p384_policy_admits_both_policies_and_curves() {
    // Arrange
    let prod_fn: NpmIngestDeclarationFn = build_npm_ingest_member_declaration;
    let mock_fn: NpmIngestDeclarationFn = mock_build_npm_ingest_member_declaration;
    let settings = build_npm_ingest_settings(NpmIngestSettingsOverrides {
        attestation_scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
        ..NpmIngestSettingsOverrides::default()
    });
    let expected_ceiling = settings.tarball_ceiling();
    let expected_deadline = settings.call_budget().deadline_millis();
    let expected_attempts = settings.call_budget().max_attempts();
    let deps = build_npm_ingest_declaration_deps(NpmIngestDeclarationDepsOverrides::default());
    let params = build_npm_ingest_declaration_params(NpmIngestDeclarationParamsOverrides {
        settings: Some(settings),
    });
    let payload =
        build_npm_ingest_declaration_payload(NpmIngestDeclarationPayloadOverrides::default());

    // Act
    let prod_result = prod_fn(&deps, params.clone(), payload);
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert!(
        prod_result.is_ok(),
        "P256-or-P384 settings must assemble valid declaration: {prod_result:?}"
    );
    assert!(
        mock_result.is_ok(),
        "mock_build_npm_ingest_member_declaration must return Ok: {mock_result:?}"
    );
    let Ok(output) = prod_result else {
        return;
    };
    assert_eq!(
        output.member_declaration.admitted_scheme_policies(),
        &BTreeSet::from([
            IngestAttestationSchemePolicy::EcdsaP256Only,
            IngestAttestationSchemePolicy::EcdsaP256OrP384,
        ])
    );
    assert_eq!(
        output.member_declaration.max_tarball_ceiling(),
        expected_ceiling
    );
    assert_eq!(
        output.member_declaration.max_deadline_millis(),
        expected_deadline
    );
    assert_eq!(
        output.member_declaration.max_retry_attempts(),
        expected_attempts
    );
    assert_eq!(
        output.inner_selections.hashing_member(),
        HashingIdentifier::CtMerkle
    );
    assert_eq!(
        output.inner_selections.signature_members(),
        &BTreeSet::from([SignatureIdentifier::P256, SignatureIdentifier::P384])
    );
    assert_eq!(
        output.inner_selections.signature_layer_role(),
        SignatureLayerRole::UpstreamIngestAttestation
    );
} // build_declaration_p256_or_p384_policy_admits_both_policies_and_curves

/// Covers: FF-01, BRANCH-DECLARATION-PORT-REFUSAL-PROPAGATED
/// Contract: refusals from UpstreamTarballSizeCeiling::try_new or IngestMemberDeclaration::try_new are propagated unchanged inside NpmIngestDeclarationError::IngestDeclaration.
/// Arrange: valid NpmIngestDeclarationParams with 15_000 ms deadline, tested with zero min_tarball_ceiling_bytes and inverted min_deadline_millis (15_001 ms).
/// Act: invoke build_npm_ingest_member_declaration_with_floors for both invalid floor inputs.
/// Assert: zero ceiling floor returns exact TarballCeilingOutOfBounds wrapped in IngestDeclaration, and inverted deadline floor returns exact InvertedDeclarationDeadlineRange wrapped in IngestDeclaration.
#[test]
fn build_declaration_propagates_port_tarball_ceiling_and_declaration_refusals() {
    // Arrange
    let params =
        build_npm_ingest_declaration_params(NpmIngestDeclarationParamsOverrides::default());
    let max_deadline = params.settings.call_budget().deadline_millis();
    let inverted_min_deadline = max_deadline.saturating_add(1);

    // Act
    let ceiling_refusal = build_npm_ingest_member_declaration_with_floors(
        params.clone(),
        0,
        MIN_INGEST_DEADLINE_MILLIS,
    );
    let declaration_refusal = build_npm_ingest_member_declaration_with_floors(
        params,
        MIN_UPSTREAM_TARBALL_CEILING_BYTES,
        inverted_min_deadline,
    );

    // Assert
    assert_eq!(
        ceiling_refusal,
        Err(NpmIngestDeclarationError::IngestDeclaration(
            IngestDeclarationError::TarballCeilingOutOfBounds {
                attempted_bytes: 0,
                min_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES,
                max_bytes: MAX_UPSTREAM_TARBALL_CEILING_BYTES,
            }
        ))
    );
    assert_eq!(
        declaration_refusal,
        Err(NpmIngestDeclarationError::IngestDeclaration(
            IngestDeclarationError::InvertedDeclarationDeadlineRange {
                min_millis: inverted_min_deadline,
                max_millis: max_deadline,
            }
        ))
    );
} // build_declaration_propagates_port_tarball_ceiling_and_declaration_refusals

/// Covers: LC08, S30, BRANCH-INNER-BINDINGS-ADMITS-SCHEME, BRANCH-INNER-BINDINGS-REFUSES-DISALLOWED-SCHEME
/// Contract: admits_signature_scheme admits EcdsaP256 under P256-only bindings and both EcdsaP256 and EcdsaP384 under P256+P384 bindings while refusing EcdsaP384 under P256-only bindings and all non-ingest protocol schemes fail-closed.
/// Arrange: P256-only and P256+P384 NpmIngestInnerSelectionBindings instances and all six non-ingest SignatureSchemeId variants.
/// Act: evaluate admits_signature_scheme across all eight SignatureSchemeId variants on both bindings.
/// Assert: P256-only admits only EcdsaP256 and refuses EcdsaP384 plus all six protocol schemes; P256+P384 admits EcdsaP256 and EcdsaP384 and refuses all six protocol schemes.
#[test]
fn inner_bindings_admits_configured_ecdsa_curves_and_refuses_disallowed_schemes() {
    // Arrange
    let p256_only =
        build_npm_ingest_inner_selection_bindings(NpmIngestInnerSelectionBindingsOverrides {
            signature_members: Some(BTreeSet::from([SignatureIdentifier::P256])),
            ..NpmIngestInnerSelectionBindingsOverrides::default()
        });
    let p256_or_p384 =
        build_npm_ingest_inner_selection_bindings(NpmIngestInnerSelectionBindingsOverrides {
            signature_members: Some(BTreeSet::from([
                SignatureIdentifier::P256,
                SignatureIdentifier::P384,
            ])),
            ..NpmIngestInnerSelectionBindingsOverrides::default()
        });
    let non_ingest_schemes = [
        SignatureSchemeId::MlDsa87,
        SignatureSchemeId::MlDsa65,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
        SignatureSchemeId::Ed25519,
        SignatureSchemeId::Secp256k1,
    ];

    // Act
    let p256_only_admits_p256 = p256_only.admits_signature_scheme(SignatureSchemeId::EcdsaP256);
    let p256_only_admits_p384 = p256_only.admits_signature_scheme(SignatureSchemeId::EcdsaP384);
    let p256_or_p384_admits_p256 =
        p256_or_p384.admits_signature_scheme(SignatureSchemeId::EcdsaP256);
    let p256_or_p384_admits_p384 =
        p256_or_p384.admits_signature_scheme(SignatureSchemeId::EcdsaP384);

    // Assert
    assert!(p256_only_admits_p256);
    assert!(!p256_only_admits_p384);
    assert!(p256_or_p384_admits_p256);
    assert!(p256_or_p384_admits_p384);
    for scheme in non_ingest_schemes {
        assert!(!p256_only.admits_signature_scheme(scheme));
        assert!(!p256_or_p384.admits_signature_scheme(scheme));
    }
} // inner_bindings_admits_configured_ecdsa_curves_and_refuses_disallowed_schemes

/// Covers: FF-01, PC-02, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE
/// Contract: NpmIngestDeclarationError formats a secret-free Display diagnostic delegating to IngestDeclarationError, surfaces the inner error unchanged via Error::source, and is Send + Sync + 'static.
/// Arrange: IngestDeclarationError::IncompleteMemberDeclaration wrapped in NpmIngestDeclarationError::IngestDeclaration.
/// Act: format via Display and inspect Error::source() with downcast_ref::<IngestDeclarationError>().
/// Assert: NpmIngestDeclarationError satisfies Send + Sync + 'static, Display contains the inner diagnostic without secret bytes, and source() returns Some(&inner) matching the exact inner error.
#[test]
fn declaration_error_display_is_secret_free_and_source_delegates_unchanged() {
    // Arrange
    assert_send_sync_static::<NpmIngestDeclarationError>();
    let inner = IngestDeclarationError::IncompleteMemberDeclaration;
    let expected_inner_display = inner.to_string();
    let error = NpmIngestDeclarationError::IngestDeclaration(inner.clone());

    // Act
    let rendered = error.to_string();
    let source = error.source();
    let downcast = source.and_then(|err| err.downcast_ref::<IngestDeclarationError>());

    // Assert
    assert!(!rendered.is_empty());
    assert!(rendered.contains(&expected_inner_display));
    assert_eq!(downcast, Some(&inner));
} // declaration_error_display_is_secret_free_and_source_delegates_unchanged
