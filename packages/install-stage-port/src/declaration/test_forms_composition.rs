//! Unit tests for [`InstallCompositionFormDescriptor`] cross-family and cross-product validation in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::{CandidatePeerForm, SwarmCodecKind, SwarmLocatorForm};

use super::interface::{
    ConfigurableEndpointRole, InstallComposedFamilyRole, InstallCompositionFormDescriptor,
    InstallStageDeclarationError, SubsetCollaboratorFamilyRole,
};
use super::mock::{
    InstallCompositionFormDescriptorConstructorParamsOverrides,
    build_install_composition_form_descriptor_constructor_params,
};

/// Covers: SI-09, SI-10, SI-12, IC-04, IC-05, BRANCH-COMPOSITION-MISSING-FAMILY, BRANCH-COMPOSITION-MISSING-ENDPOINT, BRANCH-COMPOSITION-INCOMPATIBLE-RELEASE-SET, BRANCH-COMPOSITION-COLLABORATOR-MISMATCH
/// Contract: InstallCompositionFormDescriptor::try_new refuses missing composed families, missing endpoints, release-set mismatches, and subset-collaborator mismatches.
/// Arrange: default valid pure-PQ composition params mutated independently for each of the four refusal conditions.
/// Act: call InstallCompositionFormDescriptor::try_new on each mutated parameter set.
/// Assert: each call returns its exact expected InstallStageDeclarationError variant.
#[test]
fn composition_form_refuses_missing_roles_release_set_and_collaborator_mismatches() {
    // Arrange
    let mut missing_families: BTreeSet<InstallComposedFamilyRole> =
        InstallComposedFamilyRole::ALL.into_iter().collect();
    missing_families.remove(&InstallComposedFamilyRole::Custody);
    let missing_family_params = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            required_families: Some(missing_families),
            ..Default::default()
        },
    );

    let mut missing_endpoints: BTreeSet<ConfigurableEndpointRole> =
        ConfigurableEndpointRole::ALL.into_iter().collect();
    missing_endpoints.remove(&ConfigurableEndpointRole::Relay);
    let missing_endpoint_params = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            required_endpoints: Some(missing_endpoints),
            ..Default::default()
        },
    );

    let bad_release_set = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
            ..Default::default()
        },
    );

    let mut extra_collaborators = BTreeSet::new();
    extra_collaborators.insert(SubsetCollaboratorFamilyRole::HashToScalar);
    let bad_collaborators = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            required_subset_collaborators: Some(extra_collaborators.clone()),
            ..Default::default()
        },
    );

    // Act
    let family_err = InstallCompositionFormDescriptor::try_new(missing_family_params);
    let endpoint_err = InstallCompositionFormDescriptor::try_new(missing_endpoint_params);
    let release_err = InstallCompositionFormDescriptor::try_new(bad_release_set);
    let collab_err = InstallCompositionFormDescriptor::try_new(bad_collaborators);

    // Assert
    assert_eq!(
        family_err,
        Err(
            InstallStageDeclarationError::MissingRequiredComposedFamily {
                missing_family: InstallComposedFamilyRole::Custody,
            }
        )
    );
    assert_eq!(
        endpoint_err,
        Err(InstallStageDeclarationError::MissingRequiredEndpointRole {
            missing_endpoint: ConfigurableEndpointRole::Relay,
        })
    );
    assert_eq!(
        release_err,
        Err(
            InstallStageDeclarationError::IncompatibleReleaseCompatibilitySet {
                release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    assert_eq!(
        collab_err,
        Err(InstallStageDeclarationError::SubsetCollaboratorMismatch {
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            required_collaborators: extra_collaborators,
        })
    );
} // composition_form_refuses_missing_roles_release_set_and_collaborator_mismatches

/// Covers: SI-10, IC-05, BRANCH-COMPOSITION-CREDENTIAL-MISMATCH, BRANCH-COMPOSITION-ENVELOPE-OR-DELIVERY-MISMATCH
/// Contract: InstallCompositionFormDescriptor::try_new refuses misaligned credential statement forms, derivative forms, envelope algebras/products, and delivery verifier/statement/proof pairings.
/// Arrange: valid pure-PQ composition params mutated independently across credential statement, parameter-set derivative, envelope product, and delivery proof mismatches.
/// Act: call InstallCompositionFormDescriptor::try_new on all four mutated parameter sets.
/// Assert: each call returns its exact expected mismatch error variant.
#[test]
fn composition_form_refuses_credential_envelope_and_delivery_mismatches() {
    // Arrange
    let bad_cred_stmt = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            ..Default::default()
        },
    );
    let bad_derivative = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
            ..Default::default()
        },
    );
    let bad_envelope = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            envelope_product_form: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
            ..Default::default()
        },
    );
    let bad_delivery = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            delivery_proof_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA),
            ..Default::default()
        },
    );

    // Act
    let cred_stmt_err = InstallCompositionFormDescriptor::try_new(bad_cred_stmt);
    let derivative_err = InstallCompositionFormDescriptor::try_new(bad_derivative);
    let envelope_err = InstallCompositionFormDescriptor::try_new(bad_envelope);
    let delivery_err = InstallCompositionFormDescriptor::try_new(bad_delivery);

    // Assert
    assert_eq!(
        cred_stmt_err,
        Err(InstallStageDeclarationError::CredentialFormStatementMismatch)
    );
    assert_eq!(
        derivative_err,
        Err(InstallStageDeclarationError::CredentialFormDerivativeMismatch)
    );
    assert_eq!(
        envelope_err,
        Err(InstallStageDeclarationError::EnvelopeAlgebraCompositionMismatch)
    );
    assert_eq!(
        delivery_err,
        Err(InstallStageDeclarationError::DeliveryVerifierCompositionMismatch)
    );
} // composition_form_refuses_credential_envelope_and_delivery_mismatches

/// Covers: SI-10, IC-05, BRANCH-COMPOSITION-GEOMETRY-SWARM-OR-PRINCIPAL-MISMATCH
/// Contract: InstallCompositionFormDescriptor::try_new refuses counter-layout, commitment-scheme (including MerkleRootForm Ciphertext/Sidecar/PlaintextKeyed), principal/entitlement parity, and hash-card terms/disclosure mismatches.
/// Arrange: valid pure-PQ composition params mutated independently for counter-layout, Merkle ciphertext scheme, principal/entitlement mismatch, hash-card content-terms mismatch, and hash-card disclosure-mode mismatch.
/// Act: call InstallCompositionFormDescriptor::try_new on all five mutated parameter sets.
/// Assert: each call returns CounterLayoutCompositionMismatch, CommitmentSchemeCompositionMismatch, PrincipalFormCompositionMismatch, or HashCardCompositionMismatch.
#[test]
fn composition_form_refuses_geometry_scheme_principal_and_hash_card_mismatches() {
    // Arrange
    let bad_counter = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            piece_group_key_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
            ..Default::default()
        },
    );
    let bad_merkle_scheme = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            merkle_root_form: Some(MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            ..Default::default()
        },
    );
    let bad_principal_pair = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            entitlement_id_form: Some(EntitlementIdFormDescriptor::EvmUint256),
            ..Default::default()
        },
    );
    let bad_hash_terms = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
            ..Default::default()
        },
    );
    let bad_hash_disclosure = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            merkle_root_form: Some(MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            ..Default::default()
        },
    );

    // Act
    let counter_err = InstallCompositionFormDescriptor::try_new(bad_counter);
    let scheme_err = InstallCompositionFormDescriptor::try_new(bad_merkle_scheme);
    let principal_err = InstallCompositionFormDescriptor::try_new(bad_principal_pair);
    let terms_err = InstallCompositionFormDescriptor::try_new(bad_hash_terms);
    let disclosure_err = InstallCompositionFormDescriptor::try_new(bad_hash_disclosure);

    // Assert
    assert_eq!(
        counter_err,
        Err(InstallStageDeclarationError::CounterLayoutCompositionMismatch)
    );
    assert_eq!(
        scheme_err,
        Err(InstallStageDeclarationError::CommitmentSchemeCompositionMismatch)
    );
    assert_eq!(
        principal_err,
        Err(InstallStageDeclarationError::PrincipalFormCompositionMismatch)
    );
    assert_eq!(
        terms_err,
        Err(InstallStageDeclarationError::HashCardCompositionMismatch)
    );
    assert_eq!(
        disclosure_err,
        Err(InstallStageDeclarationError::HashCardCompositionMismatch)
    );
} // composition_form_refuses_geometry_scheme_principal_and_hash_card_mismatches

/// Covers: SI-09, SI-10, SI-12, IC-04, IC-05, BRANCH-COMPOSITION-FORM-VALID, BRANCH-COMPOSITION-GEOMETRY-SWARM-OR-PRINCIPAL-MISMATCH
/// Contract: InstallCompositionFormDescriptor::try_new admits aligned PurePostQuantumLattice and ClassicalPairingLaunch compositions (with exact subset collaborators on pairing suites) while refusing classical suites on ProtocolBytes64 chains.
/// Arrange: valid pure-PQ params, valid DualStage ClassicalPairingLaunch EVM params with both subset collaborators, and classical pairing params paired with ProtocolBytes64.
/// Act: call InstallCompositionFormDescriptor::try_new on all three parameter sets.
/// Assert: pure-PQ and classical EVM compositions return Ok with matching accessors, while classical pairing on ProtocolBytes64 fails with PrincipalFormCompositionMismatch.
#[test]
fn composition_form_admits_pure_pq_and_classical_evm_and_refuses_classical_on_pq_chain() {
    // Arrange
    let pq_params =
        build_install_composition_form_descriptor_constructor_params(Default::default());
    let pairing_collaborators: BTreeSet<SubsetCollaboratorFamilyRole> =
        SubsetCollaboratorFamilyRole::ALL.into_iter().collect();
    let classical_evm_params = build_install_composition_form_descriptor_constructor_params(
        InstallCompositionFormDescriptorConstructorParamsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            deployment_hash_card_form: Some(
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            ),
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            entitlement_id_form: Some(EntitlementIdFormDescriptor::EvmUint256),
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            merkle_root_form: Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            swarm_locator_form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            candidate_peer_form: Some(CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            issuance_secret_form: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            sidecar_entry_form: Some(
                SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed,
            ),
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBls12_381),
            envelope_public_key_form: Some(
                EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            ),
            envelope_secret_key_form: Some(
                EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
            ),
            pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
            envelope_product_form: Some(
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            ),
            verifier_form: Some(VerifierForm::SchnorrG2Direct),
            delivery_statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            delivery_proof_form: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            claim_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            required_subset_collaborators: Some(pairing_collaborators.clone()),
            ..Default::default()
        },
    );
    let mut classical_pq_chain = classical_evm_params.clone();
    classical_pq_chain.principal_form = PrincipalIdFormDescriptor::ProtocolBytes64;
    classical_pq_chain.entitlement_id_form = EntitlementIdFormDescriptor::ProtocolBytes64;
    classical_pq_chain.signed_intent_form = SignedIntentFormDescriptor::PqNativeMlDsa87;
    classical_pq_chain.claim_voucher_form = ClaimVoucherFormDescriptor::PqPureMlDsa87;

    // Act
    let pq_res = InstallCompositionFormDescriptor::try_new(pq_params);
    let classical_res = InstallCompositionFormDescriptor::try_new(classical_evm_params);
    let classical_pq_err = InstallCompositionFormDescriptor::try_new(classical_pq_chain);

    // Assert
    let pq_desc = pq_res.expect("valid pure-PQ composition must succeed");
    assert_eq!(
        pq_desc.compatibility_statement_form(),
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
    );
    assert!(pq_desc.required_subset_collaborators().is_empty());
    assert_eq!(pq_desc.required_families().len(), 19);
    assert_eq!(pq_desc.required_endpoints().len(), 4);

    let classical_desc = classical_res.expect("valid classical EVM composition must succeed");
    assert_eq!(
        classical_desc.required_subset_collaborators(),
        &pairing_collaborators
    );
    assert_eq!(
        classical_desc.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        classical_pq_err,
        Err(InstallStageDeclarationError::PrincipalFormCompositionMismatch)
    );
} // composition_form_admits_pure_pq_and_classical_evm_and_refuses_classical_on_pq_chain
