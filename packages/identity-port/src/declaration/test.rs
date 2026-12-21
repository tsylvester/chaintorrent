//! Unit tests for closed-set ordering, identifier/form-descriptor spelling and wire-code admissions, capability-layer projections, and form-descriptor projections.

use std::collections::BTreeSet;
use std::fmt::Debug;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, DidVerificationMethodEncoding,
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityCapabilityLayer,
    IdentityDeclarationDomain, IdentityDeclarationSetKind, IdentityEncodingVersion,
    IdentityFinalityMode, IdentityIdentifier, IdentityOperationKind, IdentityOutputProperty,
    IdentitySlotIdentifier, IdentitySlotRelation, PublisherAuthorityBindingFormDescriptor,
};
use super::interface_conformance::IdentityDeclarationConformanceCheck;
use super::interface_error::IdentityDeclarationError;
use super::interface_plan_and_port::{IdentityInputSlotForms, IdentityOutputSlotForms};
use super::mock_plan_and_port::{
    IdentityOutputFormInheritanceOverrides, IdentityPlanParamsOverrides,
    build_identity_output_form_inheritance, build_identity_plan_params,
};

fn assert_wire_coded_closed_set<T>(
    all: &[T],
    domain: IdentityDeclarationDomain,
    name_of: fn(T) -> &'static str,
    from_name: fn(&str) -> Result<T, IdentityDeclarationError>,
    wire_of: fn(T) -> u8,
    from_wire: fn(u8) -> Result<T, IdentityDeclarationError>,
) where
    T: Copy
        + Ord
        + Debug
        + TryFrom<&'static str, Error = IdentityDeclarationError>
        + TryFrom<u8, Error = IdentityDeclarationError>,
{
    assert!(!all.is_empty());
    let mut names = BTreeSet::new();
    let mut ordered_set = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        ordered_set.insert(variant);
        let expected_wire = u8::try_from(idx.saturating_add(1)).unwrap_or(u8::MAX);
        assert_eq!(wire_of(variant), expected_wire);
        let spelling = name_of(variant);
        assert!(!spelling.is_empty());
        assert!(names.insert(spelling));
        assert_eq!(from_name(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_wire(expected_wire), Ok(variant));
        assert_eq!(T::try_from(expected_wire), Ok(variant));
        if let Some(&next_variant) = all.get(idx.saturating_add(1)) {
            assert!(variant < next_variant);
            assert!(wire_of(variant) < wire_of(next_variant));
        }
    }
    let collected: Vec<T> = ordered_set.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
    assert_eq!(
        from_name("unknown_boundary_token"),
        Err(IdentityDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unknown_boundary_token".to_owned(),
        })
    );
    assert_eq!(
        from_wire(0_u8),
        Err(IdentityDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    let out_of_range = u8::try_from(all.len().saturating_add(1)).unwrap_or(u8::MAX);
    assert_eq!(
        from_wire(out_of_range),
        Err(IdentityDeclarationError::UnknownWireCode {
            domain,
            wire_code: out_of_range,
        })
    );
}

/// Covers: IW-01, IW-03, PC-01, PC-02, S42, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every parameterless wire-coded closed identifier and form descriptor has strictly ascending ALL/Ord/wire_code order, distinct snake-case spellings, round-tripping try_from_name/try_from_wire_code, and typed unknown-name/0/out-of-range refusals.
/// Arrange: all 13 wire-coded closed sets in declaration.
/// Act: verify ALL order, BTreeSet order, spellings, nonzero wire codes, valid round-trips, and unknown-name/0/out-of-range refusals across all 13 enums.
/// Assert: every closed set satisfies exact ordering, round-trip admission, and fail-closed domain-typed refusals.
#[test]
fn wire_coded_closed_sets_enforce_order_spelling_and_wire_code_admissions() {
    // Arrange
    let domains = IdentityDeclarationDomain::ALL;
    let set_kinds = IdentityDeclarationSetKind::ALL;
    let versions = IdentityEncodingVersion::ALL;
    let identifiers = IdentityIdentifier::ALL;
    let operations = IdentityOperationKind::ALL;
    let layers = IdentityCapabilityLayer::ALL;
    let slots = IdentitySlotIdentifier::ALL;
    let relations = IdentitySlotRelation::ALL;
    let outputs = IdentityOutputProperty::ALL;
    let finalities = IdentityFinalityMode::ALL;
    let pub_forms = PublisherAuthorityBindingFormDescriptor::ALL;
    let escrow_forms = EscrowIdentityCommitmentFormDescriptor::ALL;
    let did_forms = DidAnchorRecordFormDescriptor::ALL;

    // Act
    assert_wire_coded_closed_set(
        &domains,
        IdentityDeclarationDomain::Domain,
        IdentityDeclarationDomain::name,
        IdentityDeclarationDomain::try_from_name,
        IdentityDeclarationDomain::wire_code,
        IdentityDeclarationDomain::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &set_kinds,
        IdentityDeclarationDomain::DeclarationSetKind,
        IdentityDeclarationSetKind::name,
        IdentityDeclarationSetKind::try_from_name,
        IdentityDeclarationSetKind::wire_code,
        IdentityDeclarationSetKind::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &versions,
        IdentityDeclarationDomain::EncodingVersion,
        IdentityEncodingVersion::name,
        IdentityEncodingVersion::try_from_name,
        IdentityEncodingVersion::wire_code,
        IdentityEncodingVersion::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &identifiers,
        IdentityDeclarationDomain::MemberIdentifier,
        IdentityIdentifier::name,
        IdentityIdentifier::try_from_name,
        IdentityIdentifier::wire_code,
        IdentityIdentifier::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &operations,
        IdentityDeclarationDomain::OperationKind,
        IdentityOperationKind::name,
        IdentityOperationKind::try_from_name,
        IdentityOperationKind::wire_code,
        IdentityOperationKind::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &layers,
        IdentityDeclarationDomain::CapabilityLayer,
        IdentityCapabilityLayer::name,
        IdentityCapabilityLayer::try_from_name,
        IdentityCapabilityLayer::wire_code,
        IdentityCapabilityLayer::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &slots,
        IdentityDeclarationDomain::SlotIdentifier,
        IdentitySlotIdentifier::name,
        IdentitySlotIdentifier::try_from_name,
        IdentitySlotIdentifier::wire_code,
        IdentitySlotIdentifier::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &relations,
        IdentityDeclarationDomain::SlotRelation,
        IdentitySlotRelation::name,
        IdentitySlotRelation::try_from_name,
        IdentitySlotRelation::wire_code,
        IdentitySlotRelation::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &outputs,
        IdentityDeclarationDomain::OutputProperty,
        IdentityOutputProperty::name,
        IdentityOutputProperty::try_from_name,
        IdentityOutputProperty::wire_code,
        IdentityOutputProperty::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &finalities,
        IdentityDeclarationDomain::FinalityMode,
        IdentityFinalityMode::name,
        IdentityFinalityMode::try_from_name,
        IdentityFinalityMode::wire_code,
        IdentityFinalityMode::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &pub_forms,
        IdentityDeclarationDomain::PublisherAuthorityBindingForm,
        PublisherAuthorityBindingFormDescriptor::name,
        PublisherAuthorityBindingFormDescriptor::try_from_name,
        PublisherAuthorityBindingFormDescriptor::wire_code,
        PublisherAuthorityBindingFormDescriptor::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &escrow_forms,
        IdentityDeclarationDomain::EscrowIdentityCommitmentForm,
        EscrowIdentityCommitmentFormDescriptor::name,
        EscrowIdentityCommitmentFormDescriptor::try_from_name,
        EscrowIdentityCommitmentFormDescriptor::wire_code,
        EscrowIdentityCommitmentFormDescriptor::try_from_wire_code,
    );
    assert_wire_coded_closed_set(
        &did_forms,
        IdentityDeclarationDomain::DidAnchorRecordForm,
        DidAnchorRecordFormDescriptor::name,
        DidAnchorRecordFormDescriptor::try_from_name,
        DidAnchorRecordFormDescriptor::wire_code,
        DidAnchorRecordFormDescriptor::try_from_wire_code,
    );

    // Assert
    assert_eq!(domains.len(), 13);
    assert_eq!(did_forms.len(), 6);
} // wire_coded_closed_sets_enforce_order_spelling_and_wire_code_admissions

/// Covers: IW-01, PC-01, PC-02, BRANCH-CLOSED-SET-ORDER
/// Contract: IdentityDeclarationConformanceCheck ALL matches BTreeSet Ord order with distinct spellings, and parameterized closed sets compare deterministically by variant then field.
/// Arrange: IdentityDeclarationConformanceCheck::ALL and pairs of IdentityPlanParams, IdentityInputSlotForms, IdentityOutputFormInheritance, and IdentityOutputSlotForms.
/// Act: verify adjacent Ord comparisons and BTreeSet ordering across conformance checks and parameterized closed sets.
/// Assert: every parameterless and parameterized closed set orders deterministically with distinct spellings.
#[test]
fn conformance_check_and_parameterized_closed_sets_order_deterministically() {
    // Arrange
    let mut check_names = BTreeSet::new();
    let check_set: BTreeSet<IdentityDeclarationConformanceCheck> =
        IdentityDeclarationConformanceCheck::ALL
            .iter()
            .copied()
            .collect();
    let plan_a = build_identity_plan_params(IdentityPlanParamsOverrides {
        operation: Some(IdentityOperationKind::BindPublisherAuthority),
        ..Default::default()
    });
    let plan_b = build_identity_plan_params(IdentityPlanParamsOverrides {
        operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
        ..Default::default()
    });
    let slot_a = IdentityInputSlotForms::PublisherBinding {
        binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
    };
    let slot_b = IdentityInputSlotForms::EscrowCommitment {
        escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        escrow_parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
    };
    let inh_a = build_identity_output_form_inheritance(IdentityOutputFormInheritanceOverrides {
        output_property: Some(IdentityOutputProperty::BoundPrincipal),
        inherited_from_slot: Some(IdentitySlotIdentifier::Principal),
    });
    let inh_b = build_identity_output_form_inheritance(IdentityOutputFormInheritanceOverrides {
        output_property: Some(IdentityOutputProperty::HandshakeBinding),
        inherited_from_slot: Some(IdentitySlotIdentifier::HandshakeCommitment),
    });
    let out_a = IdentityOutputSlotForms::PublisherBound {
        binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
        inherited_properties: BTreeSet::from([inh_a]),
    };
    let out_b = IdentityOutputSlotForms::EscrowCommitted {
        escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
        inherited_properties: BTreeSet::from([inh_b]),
    };

    // Act
    let ordered_checks: Vec<IdentityDeclarationConformanceCheck> = check_set.into_iter().collect();

    // Assert
    for (idx, &check) in IdentityDeclarationConformanceCheck::ALL.iter().enumerate() {
        assert!(check_names.insert(check.name()));
        if let Some(&next) = IdentityDeclarationConformanceCheck::ALL.get(idx.saturating_add(1)) {
            assert!(check < next);
        }
    }
    assert_eq!(
        ordered_checks.as_slice(),
        &IdentityDeclarationConformanceCheck::ALL
    );
    assert!(plan_a < plan_b);
    assert!(slot_a < slot_b);
    assert!(inh_a < inh_b);
    assert!(out_a < out_b);
} // conformance_check_and_parameterized_closed_sets_order_deterministically

/// Covers: IW-01, BRANCH-CAPABILITY-LAYER-CUSTODY-PROJECTION, BRANCH-CAPABILITY-LAYER-DISTINCT-KEYS-AND-REUSE-GUARD
/// Contract: IdentityCapabilityLayer projects None for PrincipalAccount and CustodyProtected SecretMaterialKind for every secret-bearing layer, admits distinct keys across every pair of distinct layers, and forbids key reuse between RecipientEnvelopeKey and signing/anchor layers.
/// Arrange: all seven IdentityCapabilityLayer variants and all ordered pairs.
/// Act: evaluate secret_material_kind, custody_class, admits_distinct_key_from, and forbids_key_reuse_with across all variants and pairs.
/// Assert: zero MemoryOnly conflation occurs, exact material kinds match, admits_distinct_key_from equals (lhs != rhs), and forbids_key_reuse_with is true solely for RecipientEnvelopeKey paired with ChainSigning, HandshakeSigning, or PostQuantumAnchor.
#[test]
fn capability_layer_projects_custody_distinct_keys_and_reuse_guard() {
    // Arrange
    let expected_kinds = [
        (IdentityCapabilityLayer::PrincipalAccount, None),
        (
            IdentityCapabilityLayer::ChainSigning,
            Some(SecretMaterialKind::IdentitySigningKey),
        ),
        (
            IdentityCapabilityLayer::HandshakeSigning,
            Some(SecretMaterialKind::IdentitySigningKey),
        ),
        (
            IdentityCapabilityLayer::PostQuantumAnchor,
            Some(SecretMaterialKind::PostQuantumAnchorKey),
        ),
        (
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            Some(SecretMaterialKind::RecipientEnvelopeSecret),
        ),
        (
            IdentityCapabilityLayer::KeyCustody,
            Some(SecretMaterialKind::WrappingKey),
        ),
        (
            IdentityCapabilityLayer::AccountRecovery,
            Some(SecretMaterialKind::HolderSeed),
        ),
    ];

    // Act
    let actual_kinds: Vec<(
        IdentityCapabilityLayer,
        Option<SecretMaterialKind>,
        Option<SecretCustodyClass>,
    )> = IdentityCapabilityLayer::ALL
        .iter()
        .map(|&layer| (layer, layer.secret_material_kind(), layer.custody_class()))
        .collect();

    // Assert
    for ((layer, expected_kind), (actual_layer, actual_kind, actual_class)) in
        expected_kinds.into_iter().zip(actual_kinds)
    {
        assert_eq!(actual_layer, layer);
        assert_eq!(actual_kind, expected_kind);
        let expected_class = expected_kind.map(|_| SecretCustodyClass::CustodyProtected);
        assert_eq!(actual_class, expected_class);
    }
    for &lhs in &IdentityCapabilityLayer::ALL {
        for &rhs in &IdentityCapabilityLayer::ALL {
            assert_eq!(lhs.admits_distinct_key_from(rhs), lhs != rhs);
            let expected_forbidden = matches!(
                (lhs, rhs),
                (
                    IdentityCapabilityLayer::RecipientEnvelopeKey,
                    IdentityCapabilityLayer::ChainSigning
                        | IdentityCapabilityLayer::HandshakeSigning
                        | IdentityCapabilityLayer::PostQuantumAnchor,
                ) | (
                    IdentityCapabilityLayer::ChainSigning
                        | IdentityCapabilityLayer::HandshakeSigning
                        | IdentityCapabilityLayer::PostQuantumAnchor,
                    IdentityCapabilityLayer::RecipientEnvelopeKey,
                )
            );
            assert_eq!(lhs.forbids_key_reuse_with(rhs), expected_forbidden);
        }
    }
} // capability_layer_projects_custody_distinct_keys_and_reuse_guard

/// Covers: IW-03, PC-01, PC-02, S42, BRANCH-FORM-DESCRIPTOR-PROJECTIONS
/// Contract: PublisherAuthorityBindingFormDescriptor, EscrowIdentityCommitmentFormDescriptor, and DidAnchorRecordFormDescriptor project exact chain, principal, posture, DID anchor, verification-method, PQ-handshake, explicit-publisher, superseded-dead-root, and PC-02 flags.
/// Arrange: all variants of all three closed form-descriptor enums and all (chain_forms, did_form) pairs.
/// Act: evaluate every projection method and DidAnchorRecordFormDescriptor::from_chain_and_did_form.
/// Assert: every projection matches its declared specification invariant across all variants.
#[test]
fn form_descriptors_project_exact_chain_posture_did_and_escrow_invariants() {
    // Arrange
    let pub_forms = PublisherAuthorityBindingFormDescriptor::ALL;
    let escrow_forms = EscrowIdentityCommitmentFormDescriptor::ALL;
    let did_forms = DidAnchorRecordFormDescriptor::ALL;

    // Act
    let reconstructed_did: Vec<DidAnchorRecordFormDescriptor> = did_forms
        .iter()
        .map(|&form| {
            DidAnchorRecordFormDescriptor::from_chain_and_did_form(
                form.chain_forms(),
                form.did_document_anchor_form(),
            )
        })
        .collect();

    // Assert
    for &form in &pub_forms {
        assert_eq!(
            form.authority_posture(),
            DeploymentAuthorityPosture::ExplicitPublisher
        );
        let is_pq = matches!(
            form,
            PublisherAuthorityBindingFormDescriptor::ChainPqIdentityBinding
                | PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher
        );
        let is_explicit = matches!(
            form,
            PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher
                | PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher
        );
        assert_eq!(
            form.chain_forms(),
            if is_pq {
                SuiteChainFormsIdentifier::ChainPq
            } else {
                SuiteChainFormsIdentifier::Evm
            }
        );
        assert_eq!(
            form.principal_form(),
            if is_pq {
                PrincipalIdFormDescriptor::ProtocolBytes64
            } else {
                PrincipalIdFormDescriptor::EvmBytes20
            }
        );
        assert_eq!(form.requires_post_quantum_or_hybrid_handshake(), is_pq);
        assert_eq!(form.is_explicit_publisher_binding(), is_explicit);
    }

    for &form in &escrow_forms {
        assert_eq!(
            form.authority_posture(),
            DeploymentAuthorityPosture::FirstFinderEscrow
        );
        assert_eq!(
            form.requires_superseded_dead_root(),
            matches!(
                form,
                EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement
            )
        );
        assert!(!form.allows_maintainer_commitment());
        assert!(!form.grants_finder_publisher_rights());
    }

    assert_eq!(reconstructed_did.as_slice(), &did_forms);
    for &form in &did_forms {
        assert_eq!(form.principal_form(), form.chain_forms().principal_form());
        let expected_vm = match form.did_document_anchor_form() {
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest => None,
            DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile => {
                Some(DidVerificationMethodEncoding::JsonWebKeyAkp)
            }
            DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument => {
                Some(DidVerificationMethodEncoding::Multikey)
            }
        };
        assert_eq!(form.verification_method_encoding(), expected_vm);
    }
} // form_descriptors_project_exact_chain_posture_did_and_escrow_invariants
