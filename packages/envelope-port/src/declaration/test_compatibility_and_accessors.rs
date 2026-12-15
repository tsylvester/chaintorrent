//! Unit tests for `EnvelopeIdentifier` credential-form and chain-forms compatibility predicates, `declaration_params`, validated `EnvelopeMemberDeclaration::try_new` construction, and typed read accessors.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::CredentialForm;

use super::{
    EnvelopeChannelRole, EnvelopeCrashRepetitionPolicy, EnvelopeDeclaredEffect, EnvelopeIdentifier,
    EnvelopeMemberDeclaration, EnvelopeMemberDeclarationConstructorParamsOverrides,
    EnvelopeOperation, build_envelope_member_declaration,
};

/// Covers: CR-04, IW-05, S32, BRANCH-MEMBER-CREDENTIAL-FORM-ADMITTED, BRANCH-MEMBER-CREDENTIAL-FORM-REFUSED
/// Contract: EnvelopeIdentifier::admits_credential_form admits exact category and curve/combiner matches on recipient members while refusing cross-category lattice pairs, cross-algebra pairs, and all Q17g pairwise members.
/// Arrange: all nine EnvelopeIdentifier variants paired with their independent expected admitted CredentialForm slices across CredentialForm::ALL.
/// Act: evaluate member.admits_credential_form(credential_form) for every (EnvelopeIdentifier, CredentialForm) pair (63 pairs).
/// Assert: returns true solely for exact algebra/category matches and false for cross-category (Cat5 vs Cat3), cross-curve, and Q17g pairwise pairs.
#[test]
fn member_admits_compatible_credential_forms_and_refuses_cross_category_or_pairwise() {
    // Arrange
    let matrix: [(EnvelopeIdentifier, &[CredentialForm]); 9] = [
        (
            EnvelopeIdentifier::MlweCat5,
            &[CredentialForm::C12MpCat5Asset],
        ),
        (
            EnvelopeIdentifier::MlweCat3,
            &[CredentialForm::C12MpCat3Asset],
        ),
        (EnvelopeIdentifier::MlKem1024, &[]),
        (EnvelopeIdentifier::MlKem1024P384, &[]),
        (
            EnvelopeIdentifier::DualMlweElgamalBls12_381,
            &[CredentialForm::AlternativeDDualEntitlement],
        ),
        (
            EnvelopeIdentifier::ElgamalBls12_381Arkworks,
            &[
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
            ],
        ),
        (
            EnvelopeIdentifier::ElgamalBls12_381Halo2curves,
            &[
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
            ],
        ),
        (
            EnvelopeIdentifier::ElgamalBn254Arkworks,
            &[
                CredentialForm::BonehBoyenBn254Asset,
                CredentialForm::BonehBoyenBn254Entitlement,
            ],
        ),
        (
            EnvelopeIdentifier::ElgamalBn254Halo2curves,
            &[
                CredentialForm::BonehBoyenBn254Asset,
                CredentialForm::BonehBoyenBn254Entitlement,
            ],
        ),
    ];

    for (member, expected_admitted) in matrix {
        for credential_form in CredentialForm::ALL {
            // Act
            let actual = member.admits_credential_form(credential_form);

            // Assert
            let expected = expected_admitted.contains(&credential_form);
            assert_eq!(
                actual,
                expected,
                "member={} credential_form={}",
                member.name(),
                credential_form.name()
            );
        }
    }
} // member_admits_compatible_credential_forms_and_refuses_cross_category_or_pairwise

/// Covers: LC-08, IW-05, S32, BRANCH-MEMBER-CHAIN-FORMS-ADMITTED, BRANCH-MEMBER-CHAIN-FORMS-REFUSED-CLASSICAL-ON-PQ
/// Contract: EnvelopeIdentifier::admits_chain_forms admits lattice, Alternative D hybrid, and Q17g pairwise members across Evm and ChainPq while confining purely classical ElGamal recipient members to Evm.
/// Arrange: all nine EnvelopeIdentifier variants paired with expected (admits_evm, admits_chain_pq) booleans.
/// Act: evaluate member.admits_chain_forms(Evm) and member.admits_chain_forms(ChainPq) for every member.
/// Assert: every member returns true on Evm; lattice, dual, and pairwise members return true on ChainPq; all four Elgamal* members return false on ChainPq.
#[test]
fn member_admits_chain_forms_by_quantum_posture_and_refuses_classical_elgamal_on_chain_pq() {
    // Arrange
    let expectations = [
        (EnvelopeIdentifier::MlweCat5, true, true),
        (EnvelopeIdentifier::MlweCat3, true, true),
        (EnvelopeIdentifier::MlKem1024, true, true),
        (EnvelopeIdentifier::MlKem1024P384, true, true),
        (EnvelopeIdentifier::DualMlweElgamalBls12_381, true, true),
        (EnvelopeIdentifier::ElgamalBls12_381Arkworks, true, false),
        (EnvelopeIdentifier::ElgamalBls12_381Halo2curves, true, false),
        (EnvelopeIdentifier::ElgamalBn254Arkworks, true, false),
        (EnvelopeIdentifier::ElgamalBn254Halo2curves, true, false),
    ];

    for (member, expected_evm, expected_pq) in expectations {
        // Act
        let actual_evm = member.admits_chain_forms(SuiteChainFormsIdentifier::Evm);
        let actual_pq = member.admits_chain_forms(SuiteChainFormsIdentifier::ChainPq);

        // Assert
        assert_eq!(actual_evm, expected_evm, "{} on Evm", member.name());
        assert_eq!(actual_pq, expected_pq, "{} on ChainPq", member.name());
    }
} // member_admits_chain_forms_by_quantum_posture_and_refuses_classical_elgamal_on_chain_pq

/// Covers: CR-04, LC-08, IW-05, S32, BRANCH-MEMBER-DECLARATION-PARAMS@v2, BRANCH-DECLARATION-VALID, BRANCH-DECLARATION-ACCESSORS@v2
/// Contract: declaration_params() and EnvelopeMemberDeclaration::try_new construct a validated declaration for every closed EnvelopeIdentifier variant and expose every field and exhaustive four-operation lookup without heap allocation.
/// Arrange: all nine EnvelopeIdentifier variants in EnvelopeIdentifier::ALL alongside build_envelope_member_declaration.
/// Act: build declaration_params(), validate via try_new, construct via build_envelope_member_declaration, and query all typed accessors and operation_declaration across all four operations.
/// Assert: declaration equals build_envelope_member_declaration, every projected accessor and operation_declaration matches the member's static projections, accepted_seed_material_kinds equals [DerivedKeyMaterial, EntropyDraw] with seed bounds (32, 64), pairwise bounds equal None/(0, 0) on RecipientDelivery and Some(RecipientEnvelopeSecret)/(16, 262_128) on PairwiseDevicePairing, declared_effect is StatelessInProcess (performs_irreversible_effect false, finality_mode None, refusal_can_follow_own_effect false), crash_repetition_policy is SingleUseWrapCoinsGuarded, and can_raise_post_admission_refusal is true.
#[test]
fn declaration_params_and_try_new_construct_valid_declarations_and_expose_accessors() {
    // Arrange
    let members = EnvelopeIdentifier::ALL;

    for member in members {
        // Act
        let params = member.declaration_params();
        let declaration = EnvelopeMemberDeclaration::try_new(params.clone())
            .expect("canonical declaration_params must validate");
        let built = build_envelope_member_declaration(
            EnvelopeMemberDeclarationConstructorParamsOverrides {
                identifier: Some(member),
                ..Default::default()
            },
        );

        // Assert
        assert_eq!(declaration, built);
        assert_eq!(declaration.identifier(), member);
        assert_eq!(declaration.envelope_algebra(), member.envelope_algebra());
        assert_eq!(declaration.channel_role(), member.channel_role());
        assert_eq!(declaration.capability_choice(), member.capability_choice());
        assert_eq!(
            declaration.suite_envelope_construction(),
            member.suite_envelope_construction()
        );
        assert_eq!(
            declaration.compatibility_statement_form(),
            member.compatibility_statement_form()
        );
        assert_eq!(
            declaration.pairwise_hpke_kem_id(),
            member.pairwise_hpke_kem_id()
        );
        assert_eq!(
            declaration.did_key_agreement_suite(),
            member.did_key_agreement_suite()
        );
        assert_eq!(declaration.public_key_form(), member.public_key_form());
        assert_eq!(declaration.secret_key_form(), member.secret_key_form());
        assert_eq!(
            declaration.secret_key_material_kind(),
            member.secret_key_material_kind()
        );
        assert_eq!(
            declaration.secret_key_custody_class(),
            member.secret_key_custody_class()
        );
        assert_eq!(
            declaration.pop_statement_form(),
            member.pop_statement_form()
        );
        assert_eq!(
            declaration.accepted_seed_material_kinds(),
            &BTreeSet::from([
                SecretMaterialKind::DerivedKeyMaterial,
                SecretMaterialKind::EntropyDraw,
            ])
        );
        assert_eq!(declaration.min_seed_bytes(), 32);
        assert_eq!(declaration.max_seed_bytes(), 64);
        assert_eq!(
            declaration.accepted_credential_forms(),
            &member
                .accepted_credential_forms()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            declaration.accepted_envelope_forms(),
            &member
                .accepted_envelope_forms()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            declaration.accepted_wrap_coins_forms(),
            &member
                .accepted_wrap_coins_forms()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            declaration.accepted_wrap_commit_modes(),
            &member
                .accepted_wrap_commit_modes()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        );
        match member.channel_role() {
            EnvelopeChannelRole::RecipientDelivery => {
                assert_eq!(declaration.pairwise_synced_secret_material_kind(), None);
                assert_eq!(declaration.min_pairwise_plaintext_secrets_bytes(), 0);
                assert_eq!(declaration.max_pairwise_plaintext_secrets_bytes(), 0);
            }
            EnvelopeChannelRole::PairwiseDevicePairing => {
                assert_eq!(
                    declaration.pairwise_synced_secret_material_kind(),
                    Some(SecretMaterialKind::RecipientEnvelopeSecret)
                );
                assert_eq!(declaration.min_pairwise_plaintext_secrets_bytes(), 16);
                assert_eq!(declaration.max_pairwise_plaintext_secrets_bytes(), 262_128);
            }
        }
        assert_eq!(
            declaration.admitted_chain_forms(),
            &member
                .admitted_chain_forms()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            declaration.admitted_suite_kdfs(),
            &member
                .admitted_suite_kdfs()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            declaration.admitted_hash_to_scalars(),
            &member
                .admitted_hash_to_scalars()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            declaration.operation_declarations(),
            member.operation_declarations()
        );
        assert_eq!(
            declaration.declared_effect(),
            EnvelopeDeclaredEffect::StatelessInProcess
        );
        assert_eq!(
            declaration.crash_repetition_policy(),
            EnvelopeCrashRepetitionPolicy::SingleUseWrapCoinsGuarded
        );
        assert!(declaration.can_raise_post_admission_refusal());
        assert!(!declaration.performs_irreversible_effect());
        assert_eq!(declaration.finality_mode(), None);
        assert!(!declaration.refusal_can_follow_own_effect());
        for (idx, op) in EnvelopeOperation::ALL.iter().enumerate() {
            assert_eq!(
                declaration.operation_declaration(*op),
                &member.operation_declarations()[idx]
            );
        }
    }
} // declaration_params_and_try_new_construct_valid_declarations_and_expose_accessors
