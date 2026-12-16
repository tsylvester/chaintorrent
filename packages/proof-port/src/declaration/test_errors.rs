//! Unit tests for `DeliveryProofDeclarationError` `Display`, `Error::source`, and `Send + Sync + 'static` invariants.

use std::error::Error;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementsError, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::{
    DeliveryProofDeclarationDomain, DeliveryProofDeclarationError, DeliveryProofIdentifier,
    DeliveryProofInputSlot, DeliveryProofOperationKind,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-09, S32, X31, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: DeliveryProofDeclarationError is Send + Sync + 'static, formats secret-free Display diagnostics using canonical .name() spellings across all 21 variants, and exposes Error::source() solely on DeliveryStatements(error).
/// Arrange: one instance of every closed DeliveryProofDeclarationError variant, including a wrapped DeliveryStatementsError::ZeroChainId.
/// Act: format each variant via std::fmt::Display and inspect Error::source().
/// Assert: DeliveryStatements delegates Display and returns Some(&inner) via downcast_ref, while all 20 leaf variants format non-empty canonical identifier diagnostics and return None from source().
#[test]
fn declaration_error_display_and_source_cover_all_twenty_one_variants_and_thread_safety() {
    // Arrange
    assert_send_sync_static::<DeliveryProofDeclarationError>();
    let inner = DeliveryStatementsError::ZeroChainId;
    let wrapped = DeliveryProofDeclarationError::DeliveryStatements(inner.clone());
    let leaf_cases: [(DeliveryProofDeclarationError, &str); 20] = [
        (
            DeliveryProofDeclarationError::UnknownIdentifierName {
                domain: DeliveryProofDeclarationDomain::MemberIdentifier,
                unrecognized_name: "bad_member".to_owned(),
            },
            "delivery_proof_member",
        ),
        (
            DeliveryProofDeclarationError::UnknownWireCode {
                domain: DeliveryProofDeclarationDomain::OperationKind,
                wire_code: 0_u8,
            },
            "delivery_proof_operation",
        ),
        (
            DeliveryProofDeclarationError::NonUnitLnp22NormRelaxation { attempted_c_bar: 3 },
            "3",
        ),
        (
            DeliveryProofDeclarationError::NonUnitLnp22NormSlack {
                attempted_alpha_slack: 5,
            },
            "5",
        ),
        (
            DeliveryProofDeclarationError::InvalidLnp22FiatShamirRoundCount {
                expected_rounds: 4,
                actual_rounds: 2,
            },
            "4",
        ),
        (
            DeliveryProofDeclarationError::InvalidLnp22ChallengeDigestBits {
                expected_bits: 512,
                actual_bits: 256,
            },
            "512",
        ),
        (
            DeliveryProofDeclarationError::OuterParallelRepetitionForbidden {
                attempted_repetitions: 4,
            },
            "4",
        ),
        (
            DeliveryProofDeclarationError::MissingLnp22SoundnessProfile {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
            },
            "lnp22_ve_cat5",
        ),
        (
            DeliveryProofDeclarationError::UnexpectedLnp22SoundnessProfile {
                identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            },
            "schnorr_bls12_381_arkworks",
        ),
        (
            DeliveryProofDeclarationError::NonRecipientEnvelopeAlgebra {
                envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
            "ml_kem_1024_pairwise",
        ),
        (
            DeliveryProofDeclarationError::EmptyAdmittedFormSet {
                identifier: DeliveryProofIdentifier::Lnp22VeCat3,
                slot: DeliveryProofInputSlot::SingleUseWitness,
            },
            "single_use_witness",
        ),
        (
            DeliveryProofDeclarationError::DeclarationCapabilityMismatch {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
                expected_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_choice: AlgebraicCapabilityChoice::Bn254,
            },
            "module_lwe_cat5",
        ),
        (
            DeliveryProofDeclarationError::DeclarationConstructionMismatch {
                identifier: DeliveryProofIdentifier::DualLnp22SchnorrBls12_381,
            },
            "dual_lnp22_schnorr_bls12_381",
        ),
        (
            DeliveryProofDeclarationError::DeclarationCollaboratorMismatch {
                identifier: DeliveryProofIdentifier::SchnorrBn254Halo2curves,
            },
            "schnorr_bn254_halo2curves",
        ),
        (
            DeliveryProofDeclarationError::UnadmittedVerifierForm {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
                verifier_form: VerifierForm::SchnorrG2Direct,
            },
            "schnorr_g2_direct",
        ),
        (
            DeliveryProofDeclarationError::UnadmittedCredentialForm {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
                credential_form: CredentialForm::BonehBoyenBn254Asset,
            },
            "boneh_boyen_bn254_asset",
        ),
        (
            DeliveryProofDeclarationError::IncompatibleVerifierAndCredentialForm {
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                credential_form: CredentialForm::C12MpCat3Asset,
            },
            "lnp22_ve_cat5_regime_b",
        ),
        (
            DeliveryProofDeclarationError::UnadmittedChainForms {
                identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
            "pq",
        ),
        (
            DeliveryProofDeclarationError::DisallowedPurposeForOperation {
                operation: DeliveryProofOperationKind::ProveMint,
                purpose: DeliveryPurpose::Resale,
            },
            "prove_mint",
        ),
        (
            DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                identity_scope: IdentityScope::Entitlement,
            },
            "entitlement_scope",
        ),
    ];

    // Act
    let wrapped_display = wrapped.to_string();
    let wrapped_source = wrapped
        .source()
        .and_then(|err| err.downcast_ref::<DeliveryStatementsError>());

    // Assert
    assert_eq!(wrapped_display, inner.to_string());
    assert_eq!(wrapped_source, Some(&inner));
    for (err, expected_token) in leaf_cases {
        let rendered = err.to_string();
        assert!(
            rendered.contains(expected_token),
            "expected '{expected_token}' in '{rendered}'"
        );
        assert!(err.source().is_none(), "unexpected source on {rendered}");
    }
} // declaration_error_display_and_source_cover_all_twenty_one_variants_and_thread_safety
