//! Multi-sample deterministic seeded `proptest` generators (`arb_derivation_context_for_form` and `arb_derivation_context`) and strategy re-exports for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, PayloadCipherIvOverrides, build_payload_cipher_iv,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, DeploymentIdConstructorParamsOverrides,
    DeploymentIdViewOverrides, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view, build_deployment_id, build_deployment_id_view,
    build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root, build_plaintext_root_commitment,
};
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
    AddressableExtentConstructorParamsOverrides, CounterLayout, ExtentWireWidth,
    GroupIndexConstructorParamsOverrides, GroupIndexForm, GroupIndexProductOverrides,
    GroupIndexViewOverrides, MAX_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryForm, PieceGeometryProductOverrides,
    PieceGeometryViewOverrides, PieceGroupSizeConstructorParamsOverrides,
    PieceSizeConstructorParamsOverrides, build_addressable_extent, build_group_index,
    build_group_index_product, build_group_index_view, build_piece_geometry,
    build_piece_geometry_product, build_piece_geometry_view, build_piece_group_size,
    build_piece_size,
};

use super::interface::{
    DerivationContext, DerivationContextConstructorParams, DerivationContextForm,
    DerivationContextStrategy, DerivationRole, DerivationScopeParams,
};
use super::mock::canonical_root_bytes;
pub use super::mock_proptest_forms::arb_derivation_context_form;
pub use super::mock_proptest_pairs::arb_disjoint_derivation_context_pair;

#[derive(Clone, Copy, Debug)]
pub(super) struct GroupGeometrySample {
    pub(super) piece_bytes: u32,
    pub(super) group_bytes: u32,
    pub(super) total_bytes: u128,
    pub(super) group_index_raw: u64,
    pub(super) use_evm_abi: bool,
    pub(super) extent_width: ExtentWireWidth,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum GroupScopeKind {
    DeploymentGroupKey,
    ParameterSetGroup { role: DerivationRole },
}

fn group_geometry_sample_strategy(
    counter_layout: CounterLayout,
) -> proptest::prelude::BoxedStrategy<GroupGeometrySample> {
    match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => prop_oneof![
            Just(GroupGeometrySample {
                piece_bytes: MIN_PIECE_SIZE_BYTES,
                group_bytes: MIN_PIECE_SIZE_BYTES,
                total_bytes: u128::from(MIN_PIECE_SIZE_BYTES) * 2,
                group_index_raw: 0_u64,
                use_evm_abi: true,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
            Just(GroupGeometrySample {
                piece_bytes: MAX_PIECE_SIZE_BYTES,
                group_bytes: MAX_PIECE_SIZE_BYTES,
                total_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
                group_index_raw: (1_u64 << 37) - 1_u64,
                use_evm_abi: false,
                extent_width: ExtentWireWidth::TwoFiftySix,
            }),
            (1_u32..=4_u32, 0_u64..4_u64, proptest::bool::ANY).prop_map(
                |(mult, idx, use_evm_abi)| {
                    let group_bytes = MIN_PIECE_SIZE_BYTES * mult;
                    let total_bytes = u128::from(group_bytes) * 4_u128;
                    GroupGeometrySample {
                        piece_bytes: MIN_PIECE_SIZE_BYTES,
                        group_bytes,
                        total_bytes,
                        group_index_raw: idx,
                        use_evm_abi,
                        extent_width: ExtentWireWidth::SixtyFour,
                    }
                }
            ),
        ]
        .boxed(),
        CounterLayout::NinetySixIvThirtyTwo => prop_oneof![
            Just(GroupGeometrySample {
                piece_bytes: MIN_PIECE_SIZE_BYTES,
                group_bytes: MIN_PIECE_SIZE_BYTES,
                total_bytes: u128::from(MIN_PIECE_SIZE_BYTES) * 2,
                group_index_raw: 0_u64,
                use_evm_abi: true,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
            Just(GroupGeometrySample {
                piece_bytes: MIN_PIECE_SIZE_BYTES,
                group_bytes: MIN_PIECE_SIZE_BYTES,
                total_bytes: AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
                group_index_raw: (1_u64 << 22) - 1_u64,
                use_evm_abi: false,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
            (1_u32..=4_u32, 0_u64..4_u64, proptest::bool::ANY).prop_map(
                |(mult, idx, use_evm_abi)| {
                    let group_bytes = MIN_PIECE_SIZE_BYTES * mult;
                    let total_bytes = u128::from(group_bytes) * 4_u128;
                    GroupGeometrySample {
                        piece_bytes: MIN_PIECE_SIZE_BYTES,
                        group_bytes,
                        total_bytes,
                        group_index_raw: idx,
                        use_evm_abi,
                        extent_width: ExtentWireWidth::TwoFiftySix,
                    }
                }
            ),
        ]
        .boxed(),
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct GeneratedGroupContextInput {
    pub(super) form: DerivationContextForm,
    pub(super) scope_kind: GroupScopeKind,
    pub(super) counter_layout: CounterLayout,
    pub(super) deployment_commitment_scheme: CommitmentSchemeId,
    pub(super) plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    pub(super) seed_byte: u8,
    pub(super) iv_byte: u8,
    pub(super) geom_sample: GroupGeometrySample,
}

/// Multi-sample seeded `proptest` generator emitting validated [`DerivationContext`] instances for `form` across boundary and interior counter-block ranges (`u64::MAX` under `64/64` and `u32::MAX` under `96/32`).
pub fn arb_derivation_context_for_form(form: DerivationContextForm) -> DerivationContextStrategy {
    match form {
        DerivationContextForm::PublisherHierarchyRoot { .. } => (1_u8..=254_u8)
            .prop_map(move |suite_fill| {
                let compatibility_suite_id =
                    build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_compatibility_suite_id_view(
                            CompatibilitySuiteIdViewOverrides {
                                bytes: Some([suite_fill; BYTES64_IDENTIFIER_BYTES]),
                            },
                        )),
                    });
                DerivationContext::try_new(DerivationContextConstructorParams {
                    form,
                    scope: DerivationScopeParams::PublisherHierarchyRoot {
                        compatibility_suite_id,
                    },
                })
                .expect("generated PublisherHierarchyRoot context satisfies invariants")
            })
            .boxed(),
        DerivationContextForm::AssetSetup { .. } => (1_u8..=254_u8, 1_u8..=254_u8)
            .prop_map(move |(suite_fill, root_fill)| {
                let compatibility_suite_id =
                    build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_compatibility_suite_id_view(
                            CompatibilitySuiteIdViewOverrides {
                                bytes: Some([suite_fill; BYTES64_IDENTIFIER_BYTES]),
                            },
                        )),
                    });
                let asset_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    bytes: Some(canonical_root_bytes(
                        CommitmentSchemeId::CtMerkle512_4kV1,
                        root_fill,
                    )),
                });
                DerivationContext::try_new(DerivationContextConstructorParams {
                    form,
                    scope: DerivationScopeParams::AssetSetup {
                        compatibility_suite_id,
                        asset_root,
                    },
                })
                .expect("generated AssetSetup context satisfies invariants")
            })
            .boxed(),
        DerivationContextForm::DeploymentGroupKey {
            counter_layout,
            deployment_commitment_scheme,
            plaintext_disclosure_mode,
            ..
        } => (
            1_u8..=250_u8,
            1_u8..=250_u8,
            group_geometry_sample_strategy(counter_layout),
        )
            .prop_map(move |(seed_byte, iv_byte, geom_sample)| {
                build_generated_group_context(GeneratedGroupContextInput {
                    form,
                    scope_kind: GroupScopeKind::DeploymentGroupKey,
                    counter_layout,
                    deployment_commitment_scheme,
                    plaintext_disclosure_mode,
                    seed_byte,
                    iv_byte,
                    geom_sample,
                })
            })
            .boxed(),
        DerivationContextForm::ParameterSetGroup {
            role,
            counter_layout,
            deployment_commitment_scheme,
            plaintext_disclosure_mode,
            ..
        } => (
            1_u8..=250_u8,
            1_u8..=250_u8,
            group_geometry_sample_strategy(counter_layout),
        )
            .prop_map(move |(seed_byte, iv_byte, geom_sample)| {
                build_generated_group_context(GeneratedGroupContextInput {
                    form,
                    scope_kind: GroupScopeKind::ParameterSetGroup { role },
                    counter_layout,
                    deployment_commitment_scheme,
                    plaintext_disclosure_mode,
                    seed_byte,
                    iv_byte,
                    geom_sample,
                })
            })
            .boxed(),
    }
}

pub(super) fn build_generated_group_context(
    input: GeneratedGroupContextInput,
) -> DerivationContext {
    let GeneratedGroupContextInput {
        form,
        scope_kind,
        counter_layout,
        deployment_commitment_scheme,
        plaintext_disclosure_mode,
        seed_byte,
        iv_byte,
        geom_sample,
    } = input;
    let compatibility_suite_id =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_compatibility_suite_id_view(
                CompatibilitySuiteIdViewOverrides {
                    bytes: Some([seed_byte; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([seed_byte.saturating_add(1); BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let asset_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some(canonical_root_bytes(
            CommitmentSchemeId::CtMerkle512_4kV1,
            seed_byte.saturating_add(2),
        )),
    });
    let ciphertext_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(deployment_commitment_scheme),
        bytes: Some(canonical_root_bytes(
            deployment_commitment_scheme,
            seed_byte.saturating_add(3),
        )),
    });
    let pt_bytes = match plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => canonical_root_bytes(
            CommitmentSchemeId::CtMerkle512_4kV1,
            seed_byte.saturating_add(2),
        ),
        PlaintextRootDisclosureMode::Keyed => {
            canonical_root_bytes(deployment_commitment_scheme, seed_byte.saturating_add(4))
        }
        PlaintextRootDisclosureMode::Absent => [0_u8; MERKLE_ROOT_BYTE_LENGTH],
    };
    let plaintext_commitment =
        build_plaintext_root_commitment(PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(plaintext_disclosure_mode),
            deployment_scheme_id: Some(deployment_commitment_scheme),
            root_bytes: Some(pt_bytes),
        });
    let iv_width = match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
        CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
    };
    let initialization_vector = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(counter_layout),
        bytes: Some(vec![iv_byte; iv_width]),
    });
    let accepted_geometry_form = if geom_sample.use_evm_abi {
        PieceGeometryForm::EvmAbi {
            counter_layout,
            extent_width: geom_sample.extent_width,
        }
    } else {
        PieceGeometryForm::FieldFrame {
            counter_layout,
            extent_width: geom_sample.extent_width,
        }
    };
    let geometry = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(geom_sample.piece_bytes),
        })),
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(geom_sample.group_bytes),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(counter_layout),
                total_bytes: Some(geom_sample.total_bytes),
            },
        )),
    });
    let piece_geometry = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(accepted_geometry_form),
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(geometry),
        })),
    });
    let accepted_group_index_form = if geom_sample.use_evm_abi {
        GroupIndexForm::EvmAbi
    } else {
        GroupIndexForm::FieldFrame
    };
    let group_index = build_group_index_product(GroupIndexProductOverrides {
        form: Some(accepted_group_index_form),
        view: Some(build_group_index_view(GroupIndexViewOverrides {
            group_index: Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(geom_sample.group_index_raw),
            })),
        })),
    });
    let scope = match scope_kind {
        GroupScopeKind::DeploymentGroupKey => DerivationScopeParams::DeploymentGroupKey {
            compatibility_suite_id,
            asset_root,
            deployment_id,
            ciphertext_root,
            plaintext_commitment,
            initialization_vector,
            piece_geometry,
            accepted_geometry_form,
            group_index,
            accepted_group_index_form,
        },
        GroupScopeKind::ParameterSetGroup { role } => {
            let parameter_set_digest =
                build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_parameter_set_digest_view(
                        ParameterSetDigestViewOverrides {
                            bytes: Some([seed_byte.saturating_add(5); BYTES64_IDENTIFIER_BYTES]),
                        },
                    )),
                });
            let publisher_asset_root = if role == DerivationRole::PublisherCapsuleCoins {
                Some(asset_root)
            } else {
                None
            };
            DerivationScopeParams::ParameterSetGroup {
                compatibility_suite_id,
                parameter_set_digest,
                publisher_asset_root,
                deployment_id,
                ciphertext_root,
                plaintext_commitment,
                initialization_vector,
                piece_geometry,
                accepted_geometry_form,
                group_index,
                accepted_group_index_form,
            }
        }
    };
    DerivationContext::try_new(DerivationContextConstructorParams { form, scope })
        .expect("generated group-scoped DerivationContext satisfies invariants")
}

/// Multi-sample seeded `proptest` generator sampling [`DerivationContext`] instances across all closed [`DerivationContextForm`] variants.
pub fn arb_derivation_context() -> DerivationContextStrategy {
    arb_derivation_context_form()
        .prop_flat_map(arb_derivation_context_for_form)
        .boxed()
}
