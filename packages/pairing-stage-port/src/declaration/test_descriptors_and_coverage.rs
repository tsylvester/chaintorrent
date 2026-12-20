//! Unit tests for commit-reveal, SAS confirmation, session form, recipient-secret narrowing, settlement-tier narrowing, posture, and `Q17g` coverage projections in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use super::interface::{
    PAIRING_PRESENCE_NONCE_BYTES, PairingCommitRevealFormDescriptor, PairingCrashRepetition,
    PairingEffectPosture, PairingKemSuite, PairingPostAdmissionFailurePosture,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor,
    PairingStageDeclarationError, Q17gCommitRevealCoverage, Q17gKemSuiteCoverage,
    RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier,
};

/// Covers: X33, BRANCH-COMMIT-REVEAL-REQUIRES-REVEAL-PHASE
/// Contract: requires_reveal_phase returns false on ScannedQr512Commitment and true on PreEncapsulationCommitThenReveal.
/// Arrange: both PairingCommitRevealFormDescriptor variants.
/// Act: evaluate requires_reveal_phase on each variant.
/// Assert: ScannedQr512Commitment returns false and PreEncapsulationCommitThenReveal returns true.
#[test]
fn commit_reveal_requires_reveal_phase_matches_bootstrap_form() {
    // Arrange
    let qr = PairingCommitRevealFormDescriptor::ScannedQr512Commitment;
    let commit_reveal = PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal;

    // Act
    let qr_requires = qr.requires_reveal_phase();
    let cr_requires = commit_reveal.requires_reveal_phase();

    // Assert
    assert!(!qr_requires);
    assert!(cr_requires);
} // commit_reveal_requires_reveal_phase_matches_bootstrap_form

/// Covers: XA-02, BRANCH-SAS-CONFIRMATION-COMMIT-REVEAL-COMPATIBILITY
/// Contract: admits_commit_reveal_form refuses (QrOutOfBandPresence, PreEncapsulationCommitThenReveal) and admits the remaining 3 combinations.
/// Arrange: all 4 (PairingSasConfirmationFormDescriptor, PairingCommitRevealFormDescriptor) pairs.
/// Act: evaluate admits_commit_reveal_form across every pair.
/// Assert: only (QrOutOfBandPresence, PreEncapsulationCommitThenReveal) returns false.
#[test]
fn sas_confirmation_admits_commit_reveal_form_enforces_qr_presence_boundary() {
    // Arrange
    let qr_presence = PairingSasConfirmationFormDescriptor::QrOutOfBandPresence;
    let sas_interactive = PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval;
    let qr_commit = PairingCommitRevealFormDescriptor::ScannedQr512Commitment;
    let pre_encap = PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal;

    // Act
    let qr_with_qr = qr_presence.admits_commit_reveal_form(qr_commit);
    let qr_with_cr = qr_presence.admits_commit_reveal_form(pre_encap);
    let sas_with_qr = sas_interactive.admits_commit_reveal_form(qr_commit);
    let sas_with_cr = sas_interactive.admits_commit_reveal_form(pre_encap);

    // Assert
    assert!(qr_with_qr);
    assert!(!qr_with_cr);
    assert!(sas_with_qr);
    assert!(sas_with_cr);
} // sas_confirmation_admits_commit_reveal_form_enforces_qr_presence_boundary

/// Covers: XA-02, BRANCH-SAS-CONFIRMATION-PRESENCE-NONCE-FORM
/// Contract: presence_nonce_form_descriptor returns PublicUnscoped { PresenceConfirmationNonce, 32 } on every variant.
/// Arrange: all PairingSasConfirmationFormDescriptor variants.
/// Act: call presence_nonce_form_descriptor on each variant.
/// Assert: every variant returns the exact 32-byte PresenceConfirmationNonce SingleUseFormDescriptor.
#[test]
fn sas_confirmation_presence_nonce_form_returns_32_byte_public_presence_descriptor() {
    // Arrange
    let expected = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };

    // Act
    let descriptors: Vec<_> = PairingSasConfirmationFormDescriptor::ALL
        .into_iter()
        .map(PairingSasConfirmationFormDescriptor::presence_nonce_form_descriptor)
        .collect();

    // Assert
    for descriptor in descriptors {
        assert_eq!(descriptor, expected);
    }
} // sas_confirmation_presence_nonce_form_returns_32_byte_public_presence_descriptor

/// Covers: X33, BRANCH-SESSION-FORM-COMMIT-REVEAL-COMPATIBILITY
/// Contract: admits_commit_reveal_form returns false only for (RootChallengeEncapsulate, ScannedQr512Commitment) and true for all other 7 pairs.
/// Arrange: all 8 (PairingSessionFormDescriptor, PairingCommitRevealFormDescriptor) pairs.
/// Act: evaluate admits_commit_reveal_form on every pair.
/// Assert: (RootChallengeEncapsulate, ScannedQr512Commitment) is false and all other 7 pairs are true.
#[test]
fn session_form_admits_commit_reveal_form_confines_challenge_step_to_commit_reveal() {
    // Arrange
    let pairs: Vec<_> = PairingSessionFormDescriptor::ALL
        .into_iter()
        .flat_map(|session| {
            PairingCommitRevealFormDescriptor::ALL
                .into_iter()
                .map(move |commit_reveal| (session, commit_reveal))
        })
        .collect();

    // Act
    let evaluated: Vec<_> = pairs
        .into_iter()
        .map(|(session, commit_reveal)| {
            (
                session,
                commit_reveal,
                session.admits_commit_reveal_form(commit_reveal),
            )
        })
        .collect();

    // Assert
    for (session, commit_reveal, admitted) in evaluated {
        let expected = !(session == PairingSessionFormDescriptor::RootChallengeEncapsulate
            && commit_reveal == PairingCommitRevealFormDescriptor::ScannedQr512Commitment);
        assert_eq!(admitted, expected);
    }
} // session_form_admits_commit_reveal_form_confines_challenge_step_to_commit_reveal

/// Covers: IW-05, XA-02, X33, BRANCH-SESSION-FORM-PRESENCE-COINS-AND-ERASURE
/// Contract: requires_local_presence_nonce is true on wrap/unwrap, requires_hedged_wrap_coins is true on RootChallengeEncapsulate and (RootConfirmAndWrapSecrets, ScannedQr512Commitment), and erases_ephemeral_secrets_on_exit is true for all 4 forms.
/// Arrange: all 4 PairingSessionFormDescriptor variants and both PairingCommitRevealFormDescriptor variants.
/// Act: evaluate requires_local_presence_nonce, requires_hedged_wrap_coins, and erases_ephemeral_secrets_on_exit.
/// Assert: every capability flag matches the Q17g session specification.
#[test]
fn session_form_presence_coins_and_erasure_flags_match_q17g_contract() {
    // Arrange
    let qr = PairingCommitRevealFormDescriptor::ScannedQr512Commitment;
    let cr = PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal;

    // Act
    let presence_flags: Vec<_> = PairingSessionFormDescriptor::ALL
        .into_iter()
        .map(PairingSessionFormDescriptor::requires_local_presence_nonce)
        .collect();
    let coins_qr: Vec<_> = PairingSessionFormDescriptor::ALL
        .into_iter()
        .map(|s| s.requires_hedged_wrap_coins(qr))
        .collect();
    let coins_cr: Vec<_> = PairingSessionFormDescriptor::ALL
        .into_iter()
        .map(|s| s.requires_hedged_wrap_coins(cr))
        .collect();
    let erase_flags: Vec<_> = PairingSessionFormDescriptor::ALL
        .into_iter()
        .map(PairingSessionFormDescriptor::erases_ephemeral_secrets_on_exit)
        .collect();

    // Assert
    assert_eq!(presence_flags, vec![false, false, true, true]);
    assert_eq!(coins_qr, vec![false, true, true, false]);
    assert_eq!(coins_cr, vec![false, true, false, false]);
    assert_eq!(erase_flags, vec![true, true, true, true]);
} // session_form_presence_coins_and_erasure_flags_match_q17g_contract

/// Covers: IW-05, BRANCH-RECIPIENT-SECRET-FORM-PROJECTIONS, BRANCH-RECIPIENT-SECRET-FORM-NARROW-VALID
/// Contract: RecipientDeliverySecretForm maps each of its 5 variants onto its CustodyProtected EnvelopeSecretKeyFormDescriptor and AlgebraicCapabilityChoice, matches CredentialForm::capability_choice, and round-trips via try_from_envelope_secret_key_form.
/// Arrange: table of all 5 RecipientDeliverySecretForm variants with expected EnvelopeSecretKeyFormDescriptor and AlgebraicCapabilityChoice.
/// Act: evaluate into_envelope_secret_key_form, capability_choice, admits_credential_form, and try_from_envelope_secret_key_form.
/// Assert: all 5 projections, credential-form matches across CredentialForm::ALL, and round-trip narrowing calls match exactly.
#[test]
fn recipient_delivery_secret_form_projections_and_narrowing_round_trip() {
    // Arrange
    let cases = [
        (
            RecipientDeliverySecretForm::ModuleLweCat5,
            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            AlgebraicCapabilityChoice::ModuleLweCat5,
        ),
        (
            RecipientDeliverySecretForm::ElGamalBls12_381,
            EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
            AlgebraicCapabilityChoice::Bls12_381,
        ),
        (
            RecipientDeliverySecretForm::ElGamalBn254,
            EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
            AlgebraicCapabilityChoice::Bn254,
        ),
        (
            RecipientDeliverySecretForm::AlternativeDDual,
            EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
            AlgebraicCapabilityChoice::DualModuleLweBls12_381,
        ),
        (
            RecipientDeliverySecretForm::ModuleLweCat3,
            EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
            AlgebraicCapabilityChoice::ModuleLweCat3,
        ),
    ];

    // Act
    let evaluated: Vec<_> = cases
        .into_iter()
        .map(|(form, expected_sk_form, expected_capability)| {
            let sk_form = form.into_envelope_secret_key_form();
            let capability = form.capability_choice();
            let narrowed = RecipientDeliverySecretForm::try_from_envelope_secret_key_form(sk_form);
            let cred_matches: Vec<_> = CredentialForm::ALL
                .into_iter()
                .map(|c| (c, form.admits_credential_form(c)))
                .collect();
            (
                form,
                expected_sk_form,
                expected_capability,
                sk_form,
                capability,
                narrowed,
                cred_matches,
            )
        })
        .collect();

    // Assert
    for (
        form,
        expected_sk_form,
        expected_capability,
        sk_form,
        capability,
        narrowed,
        cred_matches,
    ) in evaluated
    {
        assert_eq!(sk_form, expected_sk_form);
        assert_eq!(capability, expected_capability);
        assert_eq!(narrowed, Ok(form));
        for (cred_form, admitted) in cred_matches {
            assert_eq!(
                admitted,
                cred_form.capability_choice() == expected_capability
            );
        }
    }
} // recipient_delivery_secret_form_projections_and_narrowing_round_trip

/// Covers: IW-05, BRANCH-RECIPIENT-SECRET-FORM-REFUSE-PAIRWISE-EPHEMERAL
/// Contract: RecipientDeliverySecretForm::try_from_envelope_secret_key_form refuses both MemoryOnly pairwise dk_pair forms with PairwiseEphemeralKeyForbiddenInSyncBundle.
/// Arrange: MlKem1024PairwiseEphemeral and MlKem1024P384PairwiseEphemeral descriptors.
/// Act: call RecipientDeliverySecretForm::try_from_envelope_secret_key_form on both.
/// Assert: each returns Err(PairwiseEphemeralKeyForbiddenInSyncBundle { actual_form }).
#[test]
fn recipient_delivery_secret_form_refuses_pairwise_ephemeral_forms() {
    // Arrange
    let pairwise_forms = [
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
    ];

    // Act
    let results: Vec<_> = pairwise_forms
        .into_iter()
        .map(|form| {
            (
                form,
                RecipientDeliverySecretForm::try_from_envelope_secret_key_form(form),
            )
        })
        .collect();

    // Assert
    for (form, result) in results {
        assert_eq!(
            result,
            Err(
                PairingStageDeclarationError::PairwiseEphemeralKeyForbiddenInSyncBundle {
                    actual_form: form,
                }
            )
        );
    }
} // recipient_delivery_secret_form_refuses_pairwise_ephemeral_forms

/// Covers: IW-05, BRANCH-SETTLEMENT-TIER-NARROW-VERIFIED, BRANCH-SETTLEMENT-TIER-REFUSE-UNVERIFIED-INCLUDED
/// Contract: VerifiedAdmissionSettlementTier admits Soft/Hard/Settled with lossless widening and refuses Included with UnverifiedAdmissionSettlementTier.
/// Arrange: all 4 SettlementTierIdentifier variants.
/// Act: invoke VerifiedAdmissionSettlementTier::try_from_settlement_tier on each and into_settlement_tier on verified results.
/// Assert: Included returns Err(UnverifiedAdmissionSettlementTier { actual_tier: Included }) and Soft/Hard/Settled round-trip identically.
#[test]
fn verified_admission_settlement_tier_narrows_confirmed_tiers_and_refuses_included() {
    // Arrange
    let confirmed_cases = [
        (
            SettlementTierIdentifier::Soft,
            VerifiedAdmissionSettlementTier::Soft,
        ),
        (
            SettlementTierIdentifier::Hard,
            VerifiedAdmissionSettlementTier::Hard,
        ),
        (
            SettlementTierIdentifier::Settled,
            VerifiedAdmissionSettlementTier::Settled,
        ),
    ];

    // Act
    let included_result = VerifiedAdmissionSettlementTier::try_from_settlement_tier(
        SettlementTierIdentifier::Included,
    );

    // Assert
    assert_eq!(
        included_result,
        Err(
            PairingStageDeclarationError::UnverifiedAdmissionSettlementTier {
                actual_tier: SettlementTierIdentifier::Included,
            }
        )
    );
    for (tier, expected_verified) in confirmed_cases {
        let narrowed = VerifiedAdmissionSettlementTier::try_from_settlement_tier(tier);
        assert_eq!(narrowed, Ok(expected_verified));
        assert_eq!(expected_verified.into_settlement_tier(), tier);
    }
} // verified_admission_settlement_tier_narrows_confirmed_tiers_and_refuses_included

/// Covers: IW-05, BRANCH-EFFECT-AND-FAILURE-POSTURE-INVARIANTS
/// Contract: PairingEffectPosture and PairingPostAdmissionFailurePosture report non-irreversible in-process execution with immediate memory erasure and runtime refusal without prior effect.
/// Arrange: PairingEffectPosture::NonIrreversibleInProcess and PairingPostAdmissionFailurePosture::RuntimeRefusalWithoutIrreversibleEffect.
/// Act: call performs_irreversible_effect, crash_repetition, can_raise_post_admission_refusal, and refusal_can_follow_own_effect.
/// Assert: performs_irreversible_effect is false, crash_repetition is FreshSessionRestartWithImmediateMemoryErasure, can_raise_post_admission_refusal is true, and refusal_can_follow_own_effect is false.
#[test]
fn effect_and_failure_posture_report_non_irreversible_in_process_invariants() {
    // Arrange
    let effect = PairingEffectPosture::NonIrreversibleInProcess;
    let failure = PairingPostAdmissionFailurePosture::RuntimeRefusalWithoutIrreversibleEffect;

    // Act
    let irreversible = effect.performs_irreversible_effect();
    let crash = effect.crash_repetition();
    let can_refuse = failure.can_raise_post_admission_refusal();
    let follows_effect = failure.refusal_can_follow_own_effect();

    // Assert
    assert!(!irreversible);
    assert_eq!(
        crash,
        PairingCrashRepetition::FreshSessionRestartWithImmediateMemoryErasure
    );
    assert!(can_refuse);
    assert!(!follows_effect);
} // effect_and_failure_posture_report_non_irreversible_in_process_invariants

/// Covers: IW-05, XA-02, X33, BRANCH-Q17G-COVERAGE-SET-EXPANSION
/// Contract: Q17gKemSuiteCoverage and Q17gCommitRevealCoverage expand each of their 3 variants into non-empty cross-compatible BTreeSets, omitting QrOutOfBandPresence on CommitThenRevealOnly and omitting RootChallengeEncapsulate on ScannedQr512Only.
/// Arrange: all 3 Q17gKemSuiteCoverage variants and all 3 Q17gCommitRevealCoverage variants.
/// Act: call accepted_kem_suites, accepted_commit_reveal_forms, accepted_sas_confirmation_forms, and accepted_session_forms.
/// Assert: every returned BTreeSet matches the exact expected coverage subset.
#[test]
fn q17g_coverage_profiles_expand_exact_compatible_sets() {
    // Arrange
    let both_kem = Q17gKemSuiteCoverage::BothTargetAndHybridFloor;
    let pure_kem = Q17gKemSuiteCoverage::PureMlKem1024Only;
    let hybrid_kem = Q17gKemSuiteCoverage::HybridMlKem1024P384Only;

    let both_cr = Q17gCommitRevealCoverage::BothQr512AndCommitThenReveal;
    let qr_only = Q17gCommitRevealCoverage::ScannedQr512Only;
    let cr_only = Q17gCommitRevealCoverage::CommitThenRevealOnly;

    // Act
    let both_kem_set = both_kem.accepted_kem_suites();
    let pure_kem_set = pure_kem.accepted_kem_suites();
    let hybrid_kem_set = hybrid_kem.accepted_kem_suites();
    let both_cr_forms = both_cr.accepted_commit_reveal_forms();
    let both_sas_forms = both_cr.accepted_sas_confirmation_forms();
    let both_sess_forms = both_cr.accepted_session_forms();
    let qr_cr_forms = qr_only.accepted_commit_reveal_forms();
    let qr_sas_forms = qr_only.accepted_sas_confirmation_forms();
    let qr_sess_forms = qr_only.accepted_session_forms();
    let cr_cr_forms = cr_only.accepted_commit_reveal_forms();
    let cr_sas_forms = cr_only.accepted_sas_confirmation_forms();
    let cr_sess_forms = cr_only.accepted_session_forms();

    // Assert
    assert_eq!(
        both_kem_set,
        BTreeSet::from([
            PairingKemSuite::PureMlKem1024,
            PairingKemSuite::HybridMlKem1024P384,
        ])
    );
    assert_eq!(
        pure_kem_set,
        BTreeSet::from([PairingKemSuite::PureMlKem1024])
    );
    assert_eq!(
        hybrid_kem_set,
        BTreeSet::from([PairingKemSuite::HybridMlKem1024P384])
    );
    assert_eq!(
        both_cr_forms,
        BTreeSet::from(PairingCommitRevealFormDescriptor::ALL)
    );
    assert_eq!(
        both_sas_forms,
        BTreeSet::from(PairingSasConfirmationFormDescriptor::ALL)
    );
    assert_eq!(
        both_sess_forms,
        BTreeSet::from(PairingSessionFormDescriptor::ALL)
    );
    assert_eq!(
        qr_cr_forms,
        BTreeSet::from([PairingCommitRevealFormDescriptor::ScannedQr512Commitment])
    );
    assert_eq!(
        qr_sas_forms,
        BTreeSet::from(PairingSasConfirmationFormDescriptor::ALL)
    );
    assert_eq!(
        qr_sess_forms,
        BTreeSet::from([
            PairingSessionFormDescriptor::ReaderBootstrapPrepare,
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
        ])
    );
    assert_eq!(
        cr_cr_forms,
        BTreeSet::from([PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal])
    );
    assert_eq!(
        cr_sas_forms,
        BTreeSet::from([PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval])
    );
    assert_eq!(
        cr_sess_forms,
        BTreeSet::from(PairingSessionFormDescriptor::ALL)
    );
} // q17g_coverage_profiles_expand_exact_compatible_sets
