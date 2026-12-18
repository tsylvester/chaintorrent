//! Seeded `proptest` generator [`arb_disjoint_derivation_context_pair`] covering all three [`NonceDisjointnessClassification`] variants.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::Strategy;
use proptest::sample::select;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{DeploymentAuthorityPosture, SuiteKdfIdentifier};
use protocol_products::piece_geometry::{ExtentWireWidth, MIN_PIECE_SIZE_BYTES};

use super::interface::{
    DerivationContextForm, DerivationRole, NonceDisjointnessClassification,
    RelatedDisjointDerivationContextPair, RelatedDisjointDerivationContextPairStrategy,
};
use super::mock_proptest::{
    GeneratedGroupContextInput, GroupGeometrySample, GroupScopeKind, arb_derivation_context_form,
    build_generated_group_context,
};

/// Multi-sample seeded `proptest` generator emitting [`RelatedDisjointDerivationContextPair`] samples across all three [`NonceDisjointnessClassification`] variants.
pub fn arb_disjoint_derivation_context_pair() -> RelatedDisjointDerivationContextPairStrategy {
    let group_form_strategy = arb_derivation_context_form().prop_filter_map(
        "deployment-scoped form required for nonce disjointness",
        |form| match form {
            DerivationContextForm::DeploymentGroupKey {
                counter_layout,
                deployment_commitment_scheme,
                plaintext_disclosure_mode,
                ..
            } => Some((
                form,
                GroupScopeKind::DeploymentGroupKey,
                counter_layout,
                deployment_commitment_scheme,
                plaintext_disclosure_mode,
            )),
            DerivationContextForm::ParameterSetGroup {
                role,
                counter_layout,
                deployment_commitment_scheme,
                plaintext_disclosure_mode,
                ..
            } => Some((
                form,
                GroupScopeKind::ParameterSetGroup { role },
                counter_layout,
                deployment_commitment_scheme,
                plaintext_disclosure_mode,
            )),
            DerivationContextForm::PublisherHierarchyRoot { .. }
            | DerivationContextForm::AssetSetup { .. } => None,
        },
    );

    (
        group_form_strategy,
        select(NonceDisjointnessClassification::ALL.to_vec()),
        1_u8..=200_u8,
        1_u8..=200_u8,
    )
        .prop_map(
            |(
                (left_form, left_kind, counter_layout, scheme, disclosure),
                classification,
                seed_byte,
                iv_byte,
            )| {
                let base_sample = GroupGeometrySample {
                    piece_bytes: MIN_PIECE_SIZE_BYTES,
                    group_bytes: MIN_PIECE_SIZE_BYTES * 2,
                    total_bytes: u128::from(MIN_PIECE_SIZE_BYTES) * 8,
                    group_index_raw: 0_u64,
                    use_evm_abi: true,
                    extent_width: ExtentWireWidth::SixtyFour,
                };
                let left = build_generated_group_context(GeneratedGroupContextInput {
                    form: left_form,
                    scope_kind: left_kind,
                    counter_layout,
                    deployment_commitment_scheme: scheme,
                    plaintext_disclosure_mode: disclosure,
                    seed_byte,
                    iv_byte,
                    geom_sample: base_sample,
                });
                let right = match classification {
                    NonceDisjointnessClassification::DistinctDeployments => {
                        build_generated_group_context(GeneratedGroupContextInput {
                            form: left_form,
                            scope_kind: left_kind,
                            counter_layout,
                            deployment_commitment_scheme: scheme,
                            plaintext_disclosure_mode: disclosure,
                            seed_byte: seed_byte.saturating_add(17),
                            iv_byte,
                            geom_sample: base_sample,
                        })
                    }
                    NonceDisjointnessClassification::DisjointGroupCounterSpans => {
                        let mut right_sample = base_sample;
                        right_sample.group_index_raw = 2_u64;
                        build_generated_group_context(GeneratedGroupContextInput {
                            form: left_form,
                            scope_kind: left_kind,
                            counter_layout,
                            deployment_commitment_scheme: scheme,
                            plaintext_disclosure_mode: disclosure,
                            seed_byte,
                            iv_byte,
                            geom_sample: right_sample,
                        })
                    }
                    NonceDisjointnessClassification::SeparatedRoleOrParameterSet => match left_form
                    {
                        DerivationContextForm::DeploymentGroupKey {
                            credential_form,
                            suite_kdf,
                            ..
                        }
                        | DerivationContextForm::PublisherHierarchyRoot {
                            credential_form,
                            suite_kdf,
                        }
                        | DerivationContextForm::AssetSetup {
                            credential_form,
                            suite_kdf,
                            ..
                        } => {
                            let wrap_suite = match suite_kdf {
                                SuiteKdfIdentifier::Kmac256 => {
                                    SidecarWrapSuiteIdentifier::Kmac256OptionH1
                                }
                                SuiteKdfIdentifier::Blake3Keyed => {
                                    SidecarWrapSuiteIdentifier::Blake3KeyedClassical
                                }
                            };
                            let right_form = DerivationContextForm::ParameterSetGroup {
                                role: DerivationRole::SidecarKeyWrap,
                                authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                                credential_form,
                                wrap_suite,
                                counter_layout,
                                deployment_commitment_scheme: scheme,
                                plaintext_disclosure_mode: disclosure,
                            };
                            build_generated_group_context(GeneratedGroupContextInput {
                                form: right_form,
                                scope_kind: GroupScopeKind::ParameterSetGroup {
                                    role: DerivationRole::SidecarKeyWrap,
                                },
                                counter_layout,
                                deployment_commitment_scheme: scheme,
                                plaintext_disclosure_mode: disclosure,
                                seed_byte,
                                iv_byte,
                                geom_sample: base_sample,
                            })
                        }
                        DerivationContextForm::ParameterSetGroup {
                            role,
                            authority_posture,
                            credential_form,
                            wrap_suite,
                            ..
                        } => {
                            let alt_role = if role == DerivationRole::SidecarKeyWrap {
                                DerivationRole::KemEncapsulation
                            } else {
                                DerivationRole::SidecarKeyWrap
                            };
                            let right_form = DerivationContextForm::ParameterSetGroup {
                                role: alt_role,
                                authority_posture,
                                credential_form,
                                wrap_suite,
                                counter_layout,
                                deployment_commitment_scheme: scheme,
                                plaintext_disclosure_mode: disclosure,
                            };
                            build_generated_group_context(GeneratedGroupContextInput {
                                form: right_form,
                                scope_kind: GroupScopeKind::ParameterSetGroup { role: alt_role },
                                counter_layout,
                                deployment_commitment_scheme: scheme,
                                plaintext_disclosure_mode: disclosure,
                                seed_byte,
                                iv_byte,
                                geom_sample: base_sample,
                            })
                        }
                    },
                };
                RelatedDisjointDerivationContextPair {
                    left,
                    right,
                    expected_classification: classification,
                }
            },
        )
        .boxed()
}
