//! Internal `test-support` aligned fixture builders for `ValidateManifestAndSidecar` and exact-declared-bound valid cases across [`super`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementView, DeploymentHashCardConstructorParamsOverrides,
    DeploymentHashCardFormDescriptor, DeploymentHashCardViewOverrides, HashCardSidecarBindingView,
    MAX_LOCATORS_PER_SWARM_OBJECT, PairingCompatibilityStatementViewOverrides,
    PurePostQuantumCompatibilityStatementViewOverrides,
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    ReleaseCompatibilitySetProduct, ReleaseCompatibilitySetViewOverrides,
    SuiteChainFormsIdentifier, build_compatibility_statement_common_context,
    build_compatibility_statement_product, build_deployment_hash_card_product,
    build_deployment_hash_card_view, build_pairing_compatibility_statement_view,
    build_pure_post_quantum_compatibility_statement_view, build_release_compatibility_set_product,
    build_release_compatibility_set_view,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, DeploymentId, ParameterSetDigest, SettlementTierIdentifier,
    build_compatibility_suite_id, build_compatibility_suite_id_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root_product, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view, build_plaintext_root_commitment,
};
use protocol_products::piece_geometry::{
    GroupIndexConstructorParamsOverrides, GroupIndexProductOverrides, GroupIndexViewOverrides,
    MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, build_group_index,
    build_group_index_product, build_group_index_view,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MerkleStreamLocatorView, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use crate::declaration::{
    HeaderSidecarBundleForm, SidecarLocatorSetKind, SidecarReleaseAdmissionPolicy,
    SidecarValidatePlanParams, SidecarValidationTargetScope, ValidatedSidecarGateConstructorParams,
    ValidatedSidecarGateForm, ValidatedSidecarGateProduct, ValidatedSidecarGateView,
};
use crate::port::{
    SidecarVerificationCarrierInput, ValidateManifestAndSidecarInput,
    ValidateManifestAndSidecarOutput,
};

use super::mock_fixtures::{
    build_dep_id, build_param_digest, build_parameter_set_for_form, build_sidecar_entry_for_params,
    canonical_root_for_scheme,
};
use super::mock_fixtures_bundle::{
    AlignedBundleFixtureParams, build_aligned_bundle_product, build_geometry_product,
    build_keyed_verification_entry, build_statement_for_params, group_index_form_from_wire,
    piece_geometry_form_from_parts,
};

pub(super) struct SidecarLocatorFixtureParams<'a> {
    pub(super) locator_set_kind: SidecarLocatorSetKind,
    pub(super) scheme_id: CommitmentSchemeId,
    pub(super) codec_kind: SwarmCodecKind,
    pub(super) deployment_id: &'a DeploymentId,
    pub(super) parameter_set_digest: &'a ParameterSetDigest,
    pub(super) sidecar_root: MerkleRoot,
    pub(super) count: usize,
    pub(super) seed: u8,
}

pub(super) fn build_sidecar_locators_with_count(
    params: SidecarLocatorFixtureParams<'_>,
) -> Vec<SwarmLocatorProduct> {
    let SidecarLocatorFixtureParams {
        locator_set_kind,
        scheme_id,
        codec_kind,
        deployment_id,
        parameter_set_digest,
        sidecar_root,
        count,
        seed,
    } = params;
    let bounded_count = count.clamp(1, MAX_LOCATORS_PER_SWARM_OBJECT);
    let make_bt = |idx: u8| -> SwarmLocatorProduct {
        let mut btih = [seed.max(1); BTIH_V1_BYTE_LENGTH];
        btih[0] = idx.wrapping_add(1).max(1);
        let hex: String = btih.iter().map(|b| format!("{b:02x}")).collect();
        SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            },
            view: SwarmLocatorView {
                target: SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id: deployment_id.clone(),
                    parameter_set_digest: parameter_set_digest.clone(),
                    object_root: sidecar_root,
                },
                addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih,
                    magnet_uri: format!("magnet:?xt=urn:btih:{hex}"),
                }),
            },
        })
        .expect("BitTorrentV1DeploymentSidecar locator builds validly")
    };
    let make_merkle = |idx: u8| -> SwarmLocatorProduct {
        SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            },
            view: SwarmLocatorView {
                target: SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id: deployment_id.clone(),
                    parameter_set_digest: parameter_set_digest.clone(),
                    object_root: sidecar_root,
                },
                addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri: Some(format!("iroh://relay-{idx}.chaintorrent.example")),
                }),
            },
        })
        .expect("MerkleStreamDeploymentSidecar locator builds validly")
    };
    let mut locators = Vec::with_capacity(bounded_count);
    for idx in 0..bounded_count {
        let idx_u8 = u8::try_from(idx).unwrap_or(0);
        let loc = match locator_set_kind {
            SidecarLocatorSetKind::BitTorrentV1Only => make_bt(idx_u8),
            SidecarLocatorSetKind::MerkleStreamNativeOnly => make_merkle(idx_u8),
            SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream => {
                if idx % 2 == 0 {
                    make_bt(idx_u8)
                } else {
                    make_merkle(idx_u8)
                }
            }
        };
        locators.push(loc);
    }
    locators
}

fn build_release_set_for_policy(
    policy: SidecarReleaseAdmissionPolicy,
    statement: &CompatibilityStatementProduct,
    uses_lattice: bool,
) -> Option<ReleaseCompatibilitySetProduct> {
    match policy {
        SidecarReleaseAdmissionPolicy::StandaloneStatement => None,
        SidecarReleaseAdmissionPolicy::EnforceReleaseSet(release_form) => {
            let statements = match release_form {
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly => vec![statement.clone()],
                ReleaseCompatibilitySetFormDescriptor::DualStage => {
                    if uses_lattice {
                        let classical_suite = build_compatibility_suite_id(
                            CompatibilitySuiteIdConstructorParamsOverrides {
                                form_descriptor: None,
                                view: Some(build_compatibility_suite_id_view(
                                    CompatibilitySuiteIdViewOverrides {
                                        bytes: Some([0x05_u8; BYTES64_IDENTIFIER_BYTES]),
                                    },
                                )),
                            },
                        );
                        let classical_common = build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                suite_id: Some(classical_suite),
                                credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        );
                        let classical_stmt = build_compatibility_statement_product(
                            CompatibilityStatementConstructorParamsOverrides {
                                form_descriptor: Some(
                                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                                ),
                                view: Some(CompatibilityStatementView::ClassicalPairingLaunch(
                                    build_pairing_compatibility_statement_view(
                                        PairingCompatibilityStatementViewOverrides {
                                            common: Some(classical_common),
                                            pairing_collaborators: None,
                                        },
                                    ),
                                )),
                            },
                        );
                        vec![classical_stmt, statement.clone()]
                    } else {
                        let pq_suite = build_compatibility_suite_id(
                            CompatibilitySuiteIdConstructorParamsOverrides {
                                form_descriptor: None,
                                view: Some(build_compatibility_suite_id_view(
                                    CompatibilitySuiteIdViewOverrides {
                                        bytes: Some([0xFE_u8; BYTES64_IDENTIFIER_BYTES]),
                                    },
                                )),
                            },
                        );
                        let pq_common = build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                suite_id: Some(pq_suite),
                                credential_form: Some(CredentialForm::C12MpCat5Asset),
                                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        );
                        let pq_stmt = build_compatibility_statement_product(
                            CompatibilityStatementConstructorParamsOverrides {
                                form_descriptor: Some(
                                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                                ),
                                view: Some(CompatibilityStatementView::PurePostQuantumLattice(
                                    build_pure_post_quantum_compatibility_statement_view(
                                        PurePostQuantumCompatibilityStatementViewOverrides {
                                            common: Some(pq_common),
                                        },
                                    ),
                                )),
                            },
                        );
                        vec![statement.clone(), pq_stmt]
                    }
                }
            };
            Some(build_release_compatibility_set_product(
                ReleaseCompatibilitySetConstructorParamsOverrides {
                    form_descriptor: Some(release_form),
                    view: Some(build_release_compatibility_set_view(
                        ReleaseCompatibilitySetViewOverrides {
                            release_form: Some(release_form),
                            release_set_digest: None,
                            admitted_statements: Some(statements),
                        },
                    )),
                },
            ))
        }
    }
}

pub(super) fn build_aligned_validate_input_with_locator_count(
    plan: SidecarValidatePlanParams,
    piece_bytes: u32,
    group_bytes: u32,
    group_count: u64,
    selected_group: u64,
    locator_count: usize,
    seed: u8,
) -> ValidateManifestAndSidecarInput {
    let nz = seed.clamp(0x20, 0xDF);
    let dep = build_dep_id(nz);
    let digest = build_param_digest(nz ^ 0x15);
    let (_, statement) = build_statement_for_params(
        plan.credential_form,
        plan.wrap_suite,
        plan.deployment_commitment_scheme,
        nz,
    );
    let release_compatibility_set = build_release_set_for_policy(
        plan.release_admission_policy,
        &statement,
        plan.credential_form
            .capability_choice()
            .uses_lattice_algebra(),
    );
    let parameter_set = build_parameter_set_for_form(plan.credential_form, digest.clone());
    let geometry_form = piece_geometry_form_from_parts(
        plan.geometry_wire_encoding,
        plan.counter_layout,
        plan.extent_wire_width,
    );
    let actual_group_count = match plan.target_scope {
        SidecarValidationTargetScope::FullSidecarBundle => group_count,
        SidecarValidationTargetScope::SingleGroupVerifiedSlice => group_count.max(1),
    };
    let piece_geometry =
        build_geometry_product(geometry_form, piece_bytes, group_bytes, actual_group_count);
    let sidecar_root_val = canonical_root_for_scheme(plan.deployment_commitment_scheme, nz ^ 0x33);
    let ciphertext_root_val =
        canonical_root_for_scheme(plan.deployment_commitment_scheme, nz ^ 0x41);
    let expected_sidecar_root =
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::Sidecar {
                scheme_id: plan.deployment_commitment_scheme,
                codec_kind: plan.merkle_codec_kind,
            }),
            view: Some(MerkleRootView::Sidecar {
                scheme_id: plan.deployment_commitment_scheme,
                root: sidecar_root_val,
            }),
        });
    let sidecar_locators = build_sidecar_locators_with_count(SidecarLocatorFixtureParams {
        locator_set_kind: plan.locator_set_kind,
        scheme_id: plan.deployment_commitment_scheme,
        codec_kind: plan.swarm_codec_kind,
        deployment_id: &dep,
        parameter_set_digest: &digest,
        sidecar_root: sidecar_root_val,
        count: locator_count,
        seed: nz,
    });
    let hc_locators = build_sidecar_locators_with_count(SidecarLocatorFixtureParams {
        locator_set_kind: plan.locator_set_kind,
        scheme_id: plan.deployment_commitment_scheme,
        codec_kind: SwarmCodecKind::EvmAbi,
        deployment_id: &dep,
        parameter_set_digest: &digest,
        sidecar_root: sidecar_root_val,
        count: locator_count,
        seed: nz,
    });
    let pt_bytes = match plan.plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => {
            canonical_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, nz ^ 0x22).to_bytes()
        }
        PlaintextRootDisclosureMode::Keyed => {
            canonical_root_for_scheme(plan.deployment_commitment_scheme, nz ^ 0x27).to_bytes()
        }
        PlaintextRootDisclosureMode::Absent => [0_u8; MERKLE_ROOT_BYTE_LENGTH],
    };
    let plaintext_commitment =
        build_plaintext_root_commitment(PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(plan.plaintext_disclosure_mode),
            deployment_scheme_id: Some(plan.deployment_commitment_scheme),
            root_bytes: Some(pt_bytes),
        });
    let force_unpriced = !plan
        .credential_form
        .capability_choice()
        .uses_lattice_algebra()
        && plan.hash_card_form
            == DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder;
    let hc_view = build_deployment_hash_card_view(DeploymentHashCardViewOverrides {
        hash_card_form: Some(plan.hash_card_form),
        authority_posture: Some(plan.hash_card_form.authority_posture()),
        deployment_id: Some(dep.clone()),
        compatibility_statement: Some(statement.clone()),
        counter_layout: Some(plan.counter_layout),
        piece_geometry: Some(piece_geometry.clone()),
        deployment_commitment_scheme: Some(plan.deployment_commitment_scheme),
        ciphertext_root: Some(ciphertext_root_val),
        plaintext_commitment: Some(plaintext_commitment),
        is_priced: if force_unpriced { Some(false) } else { None },
        min_settlement_tier: if force_unpriced {
            Some(SettlementTierIdentifier::Included)
        } else {
            None
        },
        live_sidecars: Some(vec![HashCardSidecarBindingView {
            parameter_set_digest: digest.clone(),
            sidecar_root: sidecar_root_val,
            sidecar_locators: hc_locators,
        }]),
        ..DeploymentHashCardViewOverrides::default()
    });
    let hash_card =
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(plan.hash_card_form),
            view: Some(hc_view),
        });
    let entry_form = SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
        .expect("valid SidecarValidatePlanParams resolves SidecarEntryFormDescriptor");
    let mut entries = Vec::new();
    for idx in 0..actual_group_count {
        let g_idx = build_group_index(GroupIndexConstructorParamsOverrides { index: Some(idx) });
        let fill = nz
            .wrapping_add(u8::try_from(idx & 0x3F).unwrap_or(1))
            .max(1);
        entries.push(build_sidecar_entry_for_params(
            entry_form,
            plan.counter_layout,
            &dep,
            &digest,
            g_idx,
            fill,
        ));
    }
    let keyed_entry = if plan.plaintext_disclosure_mode == PlaintextRootDisclosureMode::Keyed {
        Some(build_keyed_verification_entry(
            entry_form,
            &dep,
            &digest,
            nz ^ 0x5A,
        ))
    } else {
        None
    };
    let (target_group_index, verification_carrier) = match plan.target_scope {
        SidecarValidationTargetScope::FullSidecarBundle => {
            let bundle_form = HeaderSidecarBundleForm {
                authority_posture: plan.hash_card_form.authority_posture(),
                entry_form,
                piece_geometry_form: geometry_form,
                deployment_commitment_scheme: plan.deployment_commitment_scheme,
                merkle_codec_kind: plan.merkle_codec_kind,
                plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
            };
            let bundle = build_aligned_bundle_product(AlignedBundleFixtureParams {
                form: bundle_form,
                deployment_id: &dep,
                parameter_set_digest: &digest,
                piece_geometry: piece_geometry.clone(),
                entries,
                keyed_verification_entry: keyed_entry,
                sidecar_root_val,
                fill: nz,
            });
            (None, SidecarVerificationCarrierInput::FullBundle(bundle))
        }
        SidecarValidationTargetScope::SingleGroupVerifiedSlice => {
            let idx = selected_group.min(actual_group_count.saturating_sub(1));
            let g_idx =
                build_group_index(GroupIndexConstructorParamsOverrides { index: Some(idx) });
            let g_prod = build_group_index_product(GroupIndexProductOverrides {
                form: Some(group_index_form_from_wire(plan.geometry_wire_encoding)),
                view: Some(build_group_index_view(GroupIndexViewOverrides {
                    group_index: Some(g_idx),
                })),
            });
            let candidate_entry = entries
                .into_iter()
                .nth(usize::try_from(idx).unwrap_or(0))
                .expect("SingleGroupVerifiedSlice has at least one entry");
            let verified_slice = build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(MerkleVerifiedSliceForm::Sidecar {
                        scheme_id: plan.deployment_commitment_scheme,
                        codec_kind: plan.merkle_codec_kind,
                    }),
                    view: Some(build_merkle_verified_slice_view(
                        MerkleVerifiedSliceViewOverrides {
                            scheme_id: Some(plan.deployment_commitment_scheme),
                            disclosure_mode: Some(None),
                            root: Some(sidecar_root_val),
                            ..MerkleVerifiedSliceViewOverrides::default()
                        },
                    )),
                },
            );
            (
                Some(g_prod),
                SidecarVerificationCarrierInput::VerifiedGroupSlice {
                    verified_slice,
                    candidate_entry,
                    candidate_keyed_verification_entry: keyed_entry,
                },
            )
        }
    };
    ValidateManifestAndSidecarInput {
        hash_card,
        release_compatibility_set,
        compatibility_statement: statement,
        deployment_id: dep,
        parameter_set,
        piece_geometry,
        target_group_index,
        expected_sidecar_root,
        locator_set_kind: plan.locator_set_kind,
        swarm_codec_kind: plan.swarm_codec_kind,
        sidecar_locators,
        verification_carrier,
    }
}

pub(super) fn build_aligned_validate_input(
    plan: SidecarValidatePlanParams,
    piece_bytes: u32,
    group_bytes: u32,
    group_count: u64,
    selected_group: u64,
    seed: u8,
) -> ValidateManifestAndSidecarInput {
    let default_loc_count = match plan.locator_set_kind {
        SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream => 2,
        SidecarLocatorSetKind::BitTorrentV1Only | SidecarLocatorSetKind::MerkleStreamNativeOnly => {
            1
        }
    };
    build_aligned_validate_input_with_locator_count(
        plan,
        piece_bytes,
        group_bytes,
        group_count,
        selected_group,
        default_loc_count,
        seed,
    )
}

pub(super) fn build_aligned_validate_output_for_plan(
    plan: SidecarValidatePlanParams,
    seed: u8,
) -> ValidateManifestAndSidecarOutput {
    let input = build_aligned_validate_input(
        plan,
        MIN_PIECE_SIZE_BYTES,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        1,
        0,
        seed,
    );
    let (suite_id, _) = build_statement_for_params(
        plan.credential_form,
        plan.wrap_suite,
        plan.deployment_commitment_scheme,
        seed.clamp(0x20, 0xDF),
    );
    let entry_form = SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
        .expect("valid SidecarValidatePlanParams resolves SidecarEntryFormDescriptor");
    let geometry_form = piece_geometry_form_from_parts(
        plan.geometry_wire_encoding,
        plan.counter_layout,
        plan.extent_wire_width,
    );
    let gate_form = ValidatedSidecarGateForm {
        hash_card_form: plan.hash_card_form,
        release_admission_policy: plan.release_admission_policy,
        entry_form,
        piece_geometry_form: geometry_form,
        deployment_commitment_scheme: plan.deployment_commitment_scheme,
        merkle_codec_kind: plan.merkle_codec_kind,
        swarm_codec_kind: plan.swarm_codec_kind,
        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
        locator_set_kind: plan.locator_set_kind,
        target_scope: plan.target_scope,
    };
    let (validated_entries, validated_keyed, target_group_index) = match input.verification_carrier
    {
        SidecarVerificationCarrierInput::FullBundle(bundle) => {
            let decoded = bundle
                .decode_receipt(crate::declaration::DecodeHeaderSidecarBundleParams {
                    accepted_form: HeaderSidecarBundleForm {
                        authority_posture: plan.hash_card_form.authority_posture(),
                        entry_form,
                        piece_geometry_form: geometry_form,
                        deployment_commitment_scheme: plan.deployment_commitment_scheme,
                        merkle_codec_kind: plan.merkle_codec_kind,
                        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
                    },
                })
                .expect("aligned FullBundle decodes cleanly");
            (decoded.entries, decoded.keyed_verification_entry, None)
        }
        SidecarVerificationCarrierInput::VerifiedGroupSlice {
            verified_slice: _,
            candidate_entry,
            candidate_keyed_verification_entry,
        } => (
            vec![candidate_entry],
            candidate_keyed_verification_entry,
            Some(build_group_index(GroupIndexConstructorParamsOverrides {
                index: Some(0),
            })),
        ),
    };
    let digest = build_param_digest(seed.clamp(0x20, 0xDF) ^ 0x15);
    let validated_gate =
        ValidatedSidecarGateProduct::try_new(ValidatedSidecarGateConstructorParams {
            hash_card: &input.hash_card,
            admitted_release_set: input.release_compatibility_set.as_ref(),
            parameter_set: &input.parameter_set,
            form: gate_form,
            view: ValidatedSidecarGateView {
                deployment_id: input.deployment_id,
                compatibility_suite_id: suite_id,
                parameter_set_digest: digest,
                piece_geometry: input.piece_geometry,
                sidecar_root: input.expected_sidecar_root,
                authenticated_locators: input.sidecar_locators,
                validated_entries,
                validated_keyed_verification_entry: validated_keyed,
                target_group_index,
            },
        })
        .expect("aligned ValidatedSidecarGateProduct builds validly");
    ValidateManifestAndSidecarOutput { validated_gate }
}
