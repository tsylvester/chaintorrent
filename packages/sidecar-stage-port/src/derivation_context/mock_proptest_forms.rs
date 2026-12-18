//! Multi-sample seeded `proptest` generator [`arb_derivation_context_form`] covering every closed [`DerivationContextForm`] combination.

#![allow(clippy::expect_used)]

use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use proptest::sample::select;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{DeploymentAuthorityPosture, SuiteKdfIdentifier};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;

use super::interface::{DerivationContextForm, DerivationContextFormStrategy, DerivationRole};

fn kdf_strategy_for_form(
    credential_form: CredentialForm,
) -> proptest::prelude::BoxedStrategy<SuiteKdfIdentifier> {
    if credential_form.capability_choice().uses_lattice_algebra() {
        Just(SuiteKdfIdentifier::Kmac256).boxed()
    } else {
        select(SuiteKdfIdentifier::ALL.to_vec()).boxed()
    }
}

fn wrap_suite_strategy_for_form(
    credential_form: CredentialForm,
) -> proptest::prelude::BoxedStrategy<SidecarWrapSuiteIdentifier> {
    if credential_form.capability_choice().uses_lattice_algebra() {
        Just(SidecarWrapSuiteIdentifier::Kmac256OptionH1).boxed()
    } else {
        select(SidecarWrapSuiteIdentifier::ALL.to_vec()).boxed()
    }
}

fn scheme_and_disclosure_strategy(
    credential_form: CredentialForm,
    posture: DeploymentAuthorityPosture,
) -> proptest::prelude::BoxedStrategy<(CommitmentSchemeId, PlaintextRootDisclosureMode)> {
    let uses_lattice = credential_form.capability_choice().uses_lattice_algebra();
    let schemes = if uses_lattice {
        vec![CommitmentSchemeId::CtMerkle512_4kV1]
    } else {
        CommitmentSchemeId::ALL.to_vec()
    };
    let disclosures = if posture == DeploymentAuthorityPosture::FirstFinderEscrow || !uses_lattice {
        vec![PlaintextRootDisclosureMode::Public]
    } else {
        PlaintextRootDisclosureMode::ALL.to_vec()
    };
    (select(schemes), select(disclosures)).boxed()
}

/// Multi-sample seeded `proptest` generator emitting every valid closed [`DerivationContextForm`] combination.
pub fn arb_derivation_context_form() -> DerivationContextFormStrategy {
    let publisher_root = select(CredentialForm::ALL.to_vec()).prop_flat_map(|credential_form| {
        kdf_strategy_for_form(credential_form).prop_map(move |suite_kdf| {
            DerivationContextForm::PublisherHierarchyRoot {
                credential_form,
                suite_kdf,
            }
        })
    });

    let asset_setup = (
        select(vec![
            DerivationRole::AssetSeed,
            DerivationRole::IssuanceSecretSeed,
            DerivationRole::ParameterSetPublicCoins,
        ]),
        select(CredentialForm::ALL.to_vec()),
    )
        .prop_flat_map(|(role, credential_form)| {
            kdf_strategy_for_form(credential_form).prop_map(move |suite_kdf| {
                DerivationContextForm::AssetSetup {
                    role,
                    credential_form,
                    suite_kdf,
                }
            })
        });

    let deployment_group_key = (
        select(CredentialForm::ALL.to_vec()),
        select(CounterLayout::ALL.to_vec()),
    )
        .prop_flat_map(|(credential_form, counter_layout)| {
            (
                kdf_strategy_for_form(credential_form),
                scheme_and_disclosure_strategy(
                    credential_form,
                    DeploymentAuthorityPosture::ExplicitPublisher,
                ),
            )
                .prop_map(
                    move |(
                        suite_kdf,
                        (deployment_commitment_scheme, plaintext_disclosure_mode),
                    )| {
                        DerivationContextForm::DeploymentGroupKey {
                            credential_form,
                            suite_kdf,
                            counter_layout,
                            deployment_commitment_scheme,
                            plaintext_disclosure_mode,
                        }
                    },
                )
        });

    let escrow_param_group = (
        select(vec![
            DerivationRole::KemEncapsulation,
            DerivationRole::SidecarKeyWrap,
        ]),
        select(vec![
            CredentialForm::C12MpCat5Asset,
            CredentialForm::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBn254Asset,
            CredentialForm::C12MpCat3Asset,
        ]),
        select(CounterLayout::ALL.to_vec()),
    )
        .prop_flat_map(|(role, credential_form, counter_layout)| {
            (
                wrap_suite_strategy_for_form(credential_form),
                scheme_and_disclosure_strategy(
                    credential_form,
                    DeploymentAuthorityPosture::FirstFinderEscrow,
                ),
            )
                .prop_map(
                    move |(
                        wrap_suite,
                        (deployment_commitment_scheme, plaintext_disclosure_mode),
                    )| {
                        DerivationContextForm::ParameterSetGroup {
                            role,
                            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                            credential_form,
                            wrap_suite,
                            counter_layout,
                            deployment_commitment_scheme,
                            plaintext_disclosure_mode,
                        }
                    },
                )
        });

    let publisher_param_group = (
        select(vec![
            DerivationRole::PublisherCapsuleCoins,
            DerivationRole::KemEncapsulation,
            DerivationRole::SidecarKeyWrap,
        ]),
        select(CredentialForm::ALL.to_vec()),
        select(CounterLayout::ALL.to_vec()),
    )
        .prop_flat_map(|(role, credential_form, counter_layout)| {
            (
                wrap_suite_strategy_for_form(credential_form),
                scheme_and_disclosure_strategy(
                    credential_form,
                    DeploymentAuthorityPosture::ExplicitPublisher,
                ),
            )
                .prop_map(
                    move |(
                        wrap_suite,
                        (deployment_commitment_scheme, plaintext_disclosure_mode),
                    )| {
                        DerivationContextForm::ParameterSetGroup {
                            role,
                            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                            credential_form,
                            wrap_suite,
                            counter_layout,
                            deployment_commitment_scheme,
                            plaintext_disclosure_mode,
                        }
                    },
                )
        });

    let dual_kem_param_group = (
        select(CounterLayout::ALL.to_vec()),
        select(PlaintextRootDisclosureMode::ALL.to_vec()),
    )
        .prop_map(|(counter_layout, plaintext_disclosure_mode)| {
            DerivationContextForm::ParameterSetGroup {
                role: DerivationRole::DualKemCombine,
                authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                counter_layout,
                deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                plaintext_disclosure_mode,
            }
        });

    prop_oneof![
        publisher_root,
        asset_setup,
        deployment_group_key,
        escrow_param_group,
        publisher_param_group,
        dual_kem_param_group,
    ]
    .boxed()
}
