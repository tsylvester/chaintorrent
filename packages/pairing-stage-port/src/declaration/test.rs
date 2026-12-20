//! Unit tests for closed-set canonical ordering, canonical spellings, boundary admission, and [`PairingKemSuite`] projections and narrowing in [`super`].

use std::collections::BTreeSet;

use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, HPKE_KEM_ID_ML_KEM_1024, HPKE_KEM_ID_MLKEM1024_P384,
    PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};

use super::interface::{
    PairingCommitRevealFormDescriptor, PairingCrashRepetition, PairingDeclarationDomain,
    PairingEffectPosture, PairingInnerCollaborator, PairingInputSlot, PairingKemSuite,
    PairingOutputSlot, PairingPostAdmissionFailurePosture, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingSlotRelation, PairingStageDeclarationError,
    PairingStageIdentifier, PairingStageInputForms, PairingStageOutputForms,
    Q17gCommitRevealCoverage, Q17gKemSuiteCoverage, RecipientDeliverySecretForm,
    RootWrapBootstrapInputForms, VerifiedAdmissionSettlementTier,
};
use super::mock::{
    CommitRevealWrapBootstrapFormsOverrides, IssuedChallengeOutputFormsOverrides,
    PreparedBootstrapOutputFormsOverrides, Qr512WrapBootstrapFormsOverrides,
    ReaderBootstrapInputFormsOverrides, ReaderUnwrapSecretsInputFormsOverrides,
    RootChallengeInputFormsOverrides, RootWrapSecretsInputFormsOverrides,
    SyncedReaderSecretsOutputFormsOverrides, WrappedSecretsOutputFormsOverrides,
    build_commit_reveal_wrap_bootstrap_forms, build_issued_challenge_output_forms,
    build_prepared_bootstrap_output_forms, build_qr512_wrap_bootstrap_forms,
    build_reader_bootstrap_input_forms, build_reader_unwrap_secrets_input_forms,
    build_root_challenge_input_forms, build_root_wrap_secrets_input_forms,
    build_synced_reader_secrets_output_forms, build_wrapped_secrets_output_forms,
};

fn assert_closed_set_order_and_admission<T>(
    all: &[T],
    domain: PairingDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, PairingStageDeclarationError>,
) where
    T: Copy + Ord + std::fmt::Debug + TryFrom<&'static str, Error = PairingStageDeclarationError>,
{
    assert!(!all.is_empty());
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let collected: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
    for &variant in all {
        let spelling = name_fn(variant);
        assert!(seen_names.insert(spelling));
        assert_eq!(try_from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
    }
    assert_eq!(
        try_from_name_fn("unrecognized_pairing_spelling"),
        Err(PairingStageDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_pairing_spelling".to_owned(),
        })
    );
    assert_eq!(
        T::try_from("unrecognized_pairing_spelling"),
        Err(PairingStageDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_pairing_spelling".to_owned(),
        })
    );
}

/// Covers: IW-05, XA-02, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: all 17 closed-set enums have strictly ascending ALL order, distinct canonical spellings, round-trip try_from_name/TryFrom<&str>, fail-closed unknown spelling errors, and monotonic widened Ord ordering.
/// Arrange: ALL slices for all 17 closed-set types in declaration.
/// Act: check adjacent Ord comparisons, reversed-insertion BTreeSet order, canonical spellings, admission, refusal, and widened Ord monotonicity.
/// Assert: every closed set's ALL matches BTreeSet iteration with unique spellings, PairingStageIdentifier::Q17g maps to "q17g", unknown spellings return exact UnknownIdentifierName errors, and widened RecipientDeliverySecretForm and VerifiedAdmissionSettlementTier preserve strict ascending Ord.
#[test]
fn closed_set_enums_satisfy_canonical_order_spelling_and_admission() {
    // Arrange
    let recipient_all = RecipientDeliverySecretForm::ALL;
    let tier_all = VerifiedAdmissionSettlementTier::ALL;

    // Act
    assert_closed_set_order_and_admission(
        &PairingDeclarationDomain::ALL,
        PairingDeclarationDomain::Domain,
        PairingDeclarationDomain::name,
        PairingDeclarationDomain::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingStageIdentifier::ALL,
        PairingDeclarationDomain::StageIdentifier,
        PairingStageIdentifier::name,
        PairingStageIdentifier::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingKemSuite::ALL,
        PairingDeclarationDomain::KemSuite,
        PairingKemSuite::name,
        PairingKemSuite::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingCommitRevealFormDescriptor::ALL,
        PairingDeclarationDomain::CommitRevealForm,
        PairingCommitRevealFormDescriptor::name,
        PairingCommitRevealFormDescriptor::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingSasConfirmationFormDescriptor::ALL,
        PairingDeclarationDomain::SasConfirmationForm,
        PairingSasConfirmationFormDescriptor::name,
        PairingSasConfirmationFormDescriptor::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingSessionFormDescriptor::ALL,
        PairingDeclarationDomain::SessionForm,
        PairingSessionFormDescriptor::name,
        PairingSessionFormDescriptor::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &RecipientDeliverySecretForm::ALL,
        PairingDeclarationDomain::RecipientSecretForm,
        RecipientDeliverySecretForm::name,
        RecipientDeliverySecretForm::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &VerifiedAdmissionSettlementTier::ALL,
        PairingDeclarationDomain::SettlementTier,
        VerifiedAdmissionSettlementTier::name,
        VerifiedAdmissionSettlementTier::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingInputSlot::ALL,
        PairingDeclarationDomain::InputSlot,
        PairingInputSlot::name,
        PairingInputSlot::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingOutputSlot::ALL,
        PairingDeclarationDomain::OutputSlot,
        PairingOutputSlot::name,
        PairingOutputSlot::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingSlotRelation::ALL,
        PairingDeclarationDomain::SlotRelation,
        PairingSlotRelation::name,
        PairingSlotRelation::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingInnerCollaborator::ALL,
        PairingDeclarationDomain::InnerCollaborator,
        PairingInnerCollaborator::name,
        PairingInnerCollaborator::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingEffectPosture::ALL,
        PairingDeclarationDomain::EffectPosture,
        PairingEffectPosture::name,
        PairingEffectPosture::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingCrashRepetition::ALL,
        PairingDeclarationDomain::CrashRepetition,
        PairingCrashRepetition::name,
        PairingCrashRepetition::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &PairingPostAdmissionFailurePosture::ALL,
        PairingDeclarationDomain::FailurePosture,
        PairingPostAdmissionFailurePosture::name,
        PairingPostAdmissionFailurePosture::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &Q17gKemSuiteCoverage::ALL,
        PairingDeclarationDomain::KemCoverage,
        Q17gKemSuiteCoverage::name,
        Q17gKemSuiteCoverage::try_from_name,
    );
    assert_closed_set_order_and_admission(
        &Q17gCommitRevealCoverage::ALL,
        PairingDeclarationDomain::CommitRevealCoverage,
        Q17gCommitRevealCoverage::name,
        Q17gCommitRevealCoverage::try_from_name,
    );

    // Assert
    assert_eq!(PairingStageIdentifier::Q17g.name(), "q17g");
    assert_eq!(PairingStageIdentifier::ALL, [PairingStageIdentifier::Q17g]);
    for pair in recipient_all.windows(2) {
        assert!(pair[0].into_envelope_secret_key_form() < pair[1].into_envelope_secret_key_form());
    }
    for pair in tier_all.windows(2) {
        assert!(pair[0].into_settlement_tier() < pair[1].into_settlement_tier());
    }
} // closed_set_enums_satisfy_canonical_order_spelling_and_admission

/// Covers: IW-05, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized input, bootstrap, and output form sums order variants in declaration order and same-variant pairs by field order.
/// Arrange: all variants of PairingStageInputForms, RootWrapBootstrapInputForms, and PairingStageOutputForms plus same-variant pairs differing in kem_suite.
/// Act: collect into BTreeSet from reversed order and compare same-variant pairs.
/// Assert: BTreeSet iteration reproduces declaration order and PureMlKem1024 sorts strictly ahead of HybridMlKem1024P384.
#[test]
fn parameterized_form_sums_preserve_declared_variant_and_field_order() {
    // Arrange
    let input_pure = PairingStageInputForms::BootstrapPrepare(build_reader_bootstrap_input_forms(
        ReaderBootstrapInputFormsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            ..Default::default()
        },
    ));
    let input_hybrid = PairingStageInputForms::BootstrapPrepare(
        build_reader_bootstrap_input_forms(ReaderBootstrapInputFormsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            ..Default::default()
        }),
    );
    let input_variants = [
        input_pure.clone(),
        PairingStageInputForms::ChallengeEncapsulate(build_root_challenge_input_forms(
            RootChallengeInputFormsOverrides::default(),
        )),
        PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
            RootWrapSecretsInputFormsOverrides::default(),
        )),
        PairingStageInputForms::VerifyAndUnwrap(build_reader_unwrap_secrets_input_forms(
            ReaderUnwrapSecretsInputFormsOverrides::default(),
        )),
    ];
    let bootstrap_variants = [
        RootWrapBootstrapInputForms::Qr512Direct(build_qr512_wrap_bootstrap_forms(
            Qr512WrapBootstrapFormsOverrides::default(),
        )),
        RootWrapBootstrapInputForms::CommitRevealSession(build_commit_reveal_wrap_bootstrap_forms(
            CommitRevealWrapBootstrapFormsOverrides::default(),
        )),
    ];
    let output_pure = PairingStageOutputForms::PreparedBootstrap(
        build_prepared_bootstrap_output_forms(PreparedBootstrapOutputFormsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            ..Default::default()
        }),
    );
    let output_hybrid = PairingStageOutputForms::PreparedBootstrap(
        build_prepared_bootstrap_output_forms(PreparedBootstrapOutputFormsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            ..Default::default()
        }),
    );
    let output_variants = [
        output_pure.clone(),
        PairingStageOutputForms::IssuedChallenge(build_issued_challenge_output_forms(
            IssuedChallengeOutputFormsOverrides::default(),
        )),
        PairingStageOutputForms::WrappedSecrets(build_wrapped_secrets_output_forms(
            WrappedSecretsOutputFormsOverrides::default(),
        )),
        PairingStageOutputForms::SyncedSecrets(build_synced_reader_secrets_output_forms(
            SyncedReaderSecretsOutputFormsOverrides::default(),
        )),
    ];

    // Act
    let sorted_inputs: Vec<_> = input_variants
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_bootstraps: Vec<_> = bootstrap_variants
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_outputs: Vec<_> = output_variants
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(sorted_inputs.as_slice(), &input_variants);
    assert_eq!(sorted_bootstraps.as_slice(), &bootstrap_variants);
    assert_eq!(sorted_outputs.as_slice(), &output_variants);
    assert!(input_pure < input_hybrid);
    assert!(output_pure < output_hybrid);
} // parameterized_form_sums_preserve_declared_variant_and_field_order

/// Covers: IW-05, X33, BRANCH-KEM-SUITE-PURE-ML-KEM-1024-PROJECTIONS
/// Contract: PairingKemSuite::PureMlKem1024 projects HPKE 0x0042, is_pure_post_quantum() == true, and all MlKem1024Pairwise* product form descriptors.
/// Arrange: PairingKemSuite::PureMlKem1024.
/// Act: call all projection methods on PureMlKem1024.
/// Assert: every projection matches FIPS 203 ML-KEM-1024 0x0042 pairwise descriptors.
#[test]
fn pairing_kem_suite_pure_ml_kem_1024_projects_expected_descriptors() {
    // Arrange
    let suite = PairingKemSuite::PureMlKem1024;

    // Act
    let hpke_id = suite.hpke_kem_id();
    let pure_pq = suite.is_pure_post_quantum();
    let algebra = suite.envelope_algebra();
    let pk_form = suite.ephemeral_public_key_form();
    let sk_form = suite.ephemeral_secret_key_form();
    let pop_form = suite.device_binding_pop_form();
    let env_form = suite.pairwise_sync_envelope_form();
    let coins_form = suite.hedged_wrap_coins_form();

    // Assert
    assert_eq!(hpke_id, HPKE_KEM_ID_ML_KEM_1024);
    assert!(pure_pq);
    assert_eq!(algebra, EnvelopeAlgebraIdentifier::MlKem1024Pairwise);
    assert_eq!(
        pk_form,
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
    );
    assert_eq!(
        sk_form,
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral
    );
    assert_eq!(
        pop_form,
        PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
    );
    assert_eq!(
        env_form,
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
    );
    assert_eq!(
        coins_form,
        WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
    );
} // pairing_kem_suite_pure_ml_kem_1024_projects_expected_descriptors

/// Covers: IW-05, X33, BRANCH-KEM-SUITE-HYBRID-P384-PROJECTIONS
/// Contract: PairingKemSuite::HybridMlKem1024P384 projects HPKE 0x0051, is_pure_post_quantum() == false, and all MlKem1024P384Pairwise* product form descriptors.
/// Arrange: PairingKemSuite::HybridMlKem1024P384.
/// Act: call all projection methods on HybridMlKem1024P384.
/// Assert: every projection matches MLKEM1024-P384 0x0051 hybrid floor descriptors.
#[test]
fn pairing_kem_suite_hybrid_p384_projects_expected_descriptors() {
    // Arrange
    let suite = PairingKemSuite::HybridMlKem1024P384;

    // Act
    let hpke_id = suite.hpke_kem_id();
    let pure_pq = suite.is_pure_post_quantum();
    let algebra = suite.envelope_algebra();
    let pk_form = suite.ephemeral_public_key_form();
    let sk_form = suite.ephemeral_secret_key_form();
    let pop_form = suite.device_binding_pop_form();
    let env_form = suite.pairwise_sync_envelope_form();
    let coins_form = suite.hedged_wrap_coins_form();

    // Assert
    assert_eq!(hpke_id, HPKE_KEM_ID_MLKEM1024_P384);
    assert!(!pure_pq);
    assert_eq!(algebra, EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise);
    assert_eq!(
        pk_form,
        EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral
    );
    assert_eq!(
        sk_form,
        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral
    );
    assert_eq!(
        pop_form,
        PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding
    );
    assert_eq!(
        env_form,
        EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync
    );
    assert_eq!(
        coins_form,
        WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync
    );
} // pairing_kem_suite_hybrid_p384_projects_expected_descriptors

/// Covers: IW-05, BRANCH-KEM-SUITE-FROM-PAIRWISE-ALGEBRA-VALID
/// Contract: PairingKemSuite::try_from_envelope_algebra admits MlKem1024Pairwise and MlKem1024P384Pairwise.
/// Arrange: the two pairwise EnvelopeAlgebraIdentifier variants.
/// Act: invoke PairingKemSuite::try_from_envelope_algebra on both.
/// Assert: returns Ok(PureMlKem1024) and Ok(HybridMlKem1024P384).
#[test]
fn pairing_kem_suite_from_pairwise_envelope_algebra_admits_both_suites() {
    // Arrange
    let pure_algebra = EnvelopeAlgebraIdentifier::MlKem1024Pairwise;
    let hybrid_algebra = EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise;

    // Act
    let pure_result = PairingKemSuite::try_from_envelope_algebra(pure_algebra);
    let hybrid_result = PairingKemSuite::try_from_envelope_algebra(hybrid_algebra);

    // Assert
    assert_eq!(pure_result, Ok(PairingKemSuite::PureMlKem1024));
    assert_eq!(hybrid_result, Ok(PairingKemSuite::HybridMlKem1024P384));
} // pairing_kem_suite_from_pairwise_envelope_algebra_admits_both_suites

/// Covers: IW-05, BRANCH-KEM-SUITE-FROM-NON-PAIRWISE-ALGEBRA-REFUSED
/// Contract: PairingKemSuite::try_from_envelope_algebra refuses all 5 recipient-delivery EnvelopeAlgebraIdentifier variants with NonPairwiseEnvelopeAlgebra.
/// Arrange: all 5 recipient-delivery EnvelopeAlgebraIdentifier variants.
/// Act: invoke PairingKemSuite::try_from_envelope_algebra on each.
/// Assert: each returns Err(NonPairwiseEnvelopeAlgebra { actual_algebra }).
#[test]
fn pairing_kem_suite_from_non_pairwise_envelope_algebra_refuses_all_recipient_algebras() {
    // Arrange
    let recipient_algebras = [
        EnvelopeAlgebraIdentifier::ModuleLweCat5,
        EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        EnvelopeAlgebraIdentifier::ElGamalBn254,
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
        EnvelopeAlgebraIdentifier::ModuleLweCat3,
    ];

    // Act
    let results: Vec<_> = recipient_algebras
        .into_iter()
        .map(|algebra| (algebra, PairingKemSuite::try_from_envelope_algebra(algebra)))
        .collect();

    // Assert
    for (algebra, result) in results {
        assert_eq!(
            result,
            Err(PairingStageDeclarationError::NonPairwiseEnvelopeAlgebra {
                actual_algebra: algebra,
            })
        );
    }
} // pairing_kem_suite_from_non_pairwise_envelope_algebra_refuses_all_recipient_algebras
