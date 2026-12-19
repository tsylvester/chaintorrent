//! Coverage-guided `libfuzzer-sys` fuzz target for `transport_port::declaration` untrusted boundary admissions and receipt validators (`SW-01`, `SW-06`, `EC-02`).

#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, arb_malformed_deployment_id,
    arb_malformed_parameter_set_digest, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_root_product,
    arb_malformed_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    MalformedPieceGeometryStrategyParamsOverrides, PieceIndex,
    PieceIndexConstructorParamsOverrides, arb_malformed_piece_geometry_product,
    build_malformed_piece_geometry_strategy_params, build_piece_index_constructor_params,
};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
    arb_malformed_candidate_peer_product_for_form, arb_malformed_swarm_locator_product_for_form,
};
use transport_port::declaration::{
    ObjectSeedingEnvelopeConstructorParamsOverrides, ObjectSeedingTransferEnvelope,
    PieceAcquisitionEnvelopeConstructorParamsOverrides, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelope, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParamsOverrides, SwarmObjectIdentity,
    SwarmObjectTarget, SwarmObjectTargetConstructorParamsOverrides, SwarmObjectTargetOverrides,
    TransportCapabilityField, TransportCrashRepetitionPolicy, TransportDeclaration,
    TransportDeclarationConstructorParamsOverrides, TransportDialingOperationKind, TransportDomain,
    TransportFamilyOutput, TransportFinalityProfile, TransportFingerprintParamsOverrides,
    TransportHolderScope, TransportHolderScopeConstructorParamsOverrides, TransportIdentifier,
    TransportInputSlot, TransportLocatorTranslationConstructorParamsOverrides,
    TransportLocatorTranslationForm, TransportLocatorTranslationProduct, TransportObjectKind,
    TransportObjectTargetForm, TransportObjectTargetFormOverrides, TransportOperationKind,
    TransportPeerDialPolicy, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportSlotRelation, TransportStagePlanParams,
    TransportStagePlanParamsConstructorParamsOverrides, TransportTransferEnvelope,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    ValidateTransportFamilyOutputParamsOverrides, ValidateTransportTransferEnvelopeParamsOverrides,
    VerifiedPieceAcquisitionOutput, VerifiedPieceAcquisitionOutputConstructorParamsOverrides,
    VerifiedSeedStagingOutput, VerifiedSeedStagingOutputConstructorParamsOverrides,
    VerifiedTransportPiece, VerifiedTransportPieceConstructorParamsOverrides,
    build_object_seeding_envelope_constructor_params, build_object_seeding_transfer_envelope,
    build_piece_acquisition_envelope_constructor_params,
    build_root_to_locator_translation_envelope,
    build_root_to_locator_translation_envelope_constructor_params, build_swarm_object_target,
    build_swarm_object_target_constructor_params, build_transport_declaration_constructor_params,
    build_transport_fingerprint_params, build_transport_holder_scope_constructor_params,
    build_transport_locator_translation_constructor_params,
    build_transport_locator_translation_product, build_transport_object_target_form,
    build_transport_stage_plan_params_constructor_params,
    build_validate_transport_family_output_params,
    build_validate_transport_transfer_envelope_params,
    build_verified_piece_acquisition_output_constructor_params,
    build_verified_seed_staging_output_constructor_params,
    build_verified_transport_piece_constructor_params,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

macro_rules! check_closed_wire_codes {
    ($byte:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_wire_code($byte) {
                assert_eq!(variant.wire_code(), $byte);
                assert_eq!($ty::try_from($byte), Ok(variant));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($text:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_name($text) {
                assert_eq!(variant.name(), $text);
                assert_eq!($ty::try_from($text), Ok(variant));
            }
        )*
    };
}

fn exercise_identifiers_and_declarations(data: &[u8]) {
    for &byte in data.iter().take(16) {
        check_closed_wire_codes!(
            byte,
            [
                TransportDomain,
                TransportIdentifier,
                TransportObjectKind,
                TransportOperationKind,
                TransportInputSlot,
                TransportSlotRelation,
                TransportPieceVerificationAuthority,
                TransportFinalityProfile,
                TransportCrashRepetitionPolicy,
                TransportPostAdmissionRefusalCapability,
                TransportCapabilityField,
                TransportPeerDialPolicy,
                TransportDialingOperationKind,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                TransportDomain,
                TransportIdentifier,
                TransportObjectKind,
                TransportOperationKind,
                TransportInputSlot,
                TransportSlotRelation,
                TransportPieceVerificationAuthority,
                TransportFinalityProfile,
                TransportCrashRepetitionPolicy,
                TransportPostAdmissionRefusalCapability,
                TransportCapabilityField,
                TransportPeerDialPolicy,
                TransportDialingOperationKind,
            ]
        );
    }

    let b0 = data.first().copied().unwrap_or(0);
    let b1 = data.get(1).copied().unwrap_or(0);
    let b2 = data.get(2).copied().unwrap_or(0);
    let target_form = select_from_slice(
        &TransportObjectTargetForm::ALL,
        b0,
        TransportObjectTargetForm::ALL[0],
    );
    let op = select_from_slice(
        &TransportOperationKind::ALL,
        b1,
        TransportOperationKind::AcquireVerifiedPieces,
    );
    let locator_kind =
        select_from_slice(&SwarmLocatorKind::ALL, b2, SwarmLocatorKind::BitTorrentV1);
    let swarm_codec_kind = select_from_slice(
        &SwarmCodecKind::ALL,
        b0.rotate_right(2),
        SwarmCodecKind::FieldFrame,
    );
    let policy_choice = match b2.checked_rem(4).unwrap_or(0) {
        0 => None,
        1 => Some(CandidatePeerPolicy::ObservedUnfiltered),
        2 => Some(CandidatePeerPolicy::LocalNetworkAdmitted),
        _ => Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
    };
    let _ =
        TransportStagePlanParams::try_new(build_transport_stage_plan_params_constructor_params(
            TransportStagePlanParamsConstructorParamsOverrides {
                operation_kind: Some(op),
                target_form: Some(target_form),
                locator_kind: Some(locator_kind),
                swarm_codec_kind: Some(swarm_codec_kind),
                peer_dial_policy: Some(policy_choice),
            },
        ));

    let mut allowed_ops = BTreeSet::new();
    if (b0 & 1) != 0 {
        allowed_ops.insert(TransportOperationKind::TranslateRootToLocator);
    }
    if (b0 & 2) != 0 {
        allowed_ops.insert(TransportOperationKind::AcquireVerifiedPieces);
    }
    if (b0 & 4) != 0 {
        allowed_ops.insert(TransportOperationKind::StageVerifiedObjectForSeeding);
    }
    let mut allowed_policies = BTreeSet::new();
    if let Some(pol) = policy_choice {
        allowed_policies.insert(pol);
    }
    let _ = TransportHolderScope::try_new(build_transport_holder_scope_constructor_params(
        TransportHolderScopeConstructorParamsOverrides {
            allowed_operations: Some(allowed_ops.clone()),
            allowed_object_kinds: Some(BTreeSet::from([target_form.object_kind])),
            allowed_locator_kinds: Some(BTreeSet::from([locator_kind])),
            allowed_peer_dial_policies: Some(allowed_policies.clone()),
        },
    ));
    let _ = TransportDeclaration::try_new(build_transport_declaration_constructor_params(
        TransportDeclarationConstructorParamsOverrides {
            identifier: Some(TransportIdentifier::Rqbit),
            supported_operations: Some(allowed_ops),
            accepted_object_kinds: Some(BTreeSet::from([target_form.object_kind])),
            accepted_commitment_schemes: Some(BTreeSet::from([target_form.commitment_scheme_id])),
            accepted_locator_kinds: Some(BTreeSet::from([locator_kind])),
            accepted_merkle_codecs: Some(BTreeSet::from([target_form.merkle_codec_kind])),
            accepted_swarm_codecs: Some(BTreeSet::from([swarm_codec_kind])),
            accepted_geometry_forms: Some(BTreeSet::from([target_form.geometry_form])),
            accepted_peer_dial_policies: Some(allowed_policies),
            required_slot_relations: Some(
                TransportSlotRelation::ALL
                    .iter()
                    .take(usize::from(b1.checked_rem(6).unwrap_or(0)))
                    .copied()
                    .collect(),
            ),
            verification_authority: Some(
                TransportPieceVerificationAuthority::StreamingMerkleRootOnly,
            ),
            finality_profile: Some(TransportFinalityProfile::NonIrreversible),
            crash_repetition_policy: Some(
                TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow,
            ),
            post_admission_refusal_capability: Some(
                TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure,
            ),
        },
    ));
}

fn exercise_receipt_decoders(data: &[u8], seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let b0 = data.first().copied().unwrap_or(0);
    let b1 = data.get(1).copied().unwrap_or(0);
    let target_form = select_from_slice(
        &TransportObjectTargetForm::ALL,
        b0,
        TransportObjectTargetForm::ALL[0],
    );
    let valid_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(target_form),
        ..Default::default()
    });

    if let Ok(tree) = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
        .new_tree(&mut runner)
    {
        let dep_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
            object_kind: Some(TransportObjectKind::DeploymentCiphertext),
            commitment_scheme_id: Some(target_form.commitment_scheme_id),
            merkle_codec_kind: Some(target_form.merkle_codec_kind),
            geometry_form: Some(target_form.geometry_form),
        });
        assert!(
            SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
                SwarmObjectTargetConstructorParamsOverrides {
                    form: Some(dep_form),
                    identity: Some(SwarmObjectIdentity::DeploymentCiphertext {
                        deployment_id: tree.current(),
                    }),
                    ..Default::default()
                },
            ))
            .is_err()
        );
    }
    if let Ok(tree) =
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
    {
        let sidecar_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
            object_kind: Some(TransportObjectKind::HeaderSidecar),
            commitment_scheme_id: Some(target_form.commitment_scheme_id),
            merkle_codec_kind: Some(target_form.merkle_codec_kind),
            geometry_form: Some(target_form.geometry_form),
        });
        assert!(
            SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
                SwarmObjectTargetConstructorParamsOverrides {
                    form: Some(sidecar_form),
                    identity: Some(SwarmObjectIdentity::HeaderSidecar {
                        deployment_id: build_deployment_id(Default::default()),
                        parameter_set_digest: tree.current(),
                    }),
                    ..Default::default()
                },
            ))
            .is_err()
        );
    }
    if let Ok(tree) =
        arb_malformed_merkle_root_product(target_form.merkle_root_form()).new_tree(&mut runner)
    {
        assert!(
            SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
                SwarmObjectTargetConstructorParamsOverrides {
                    form: Some(target_form),
                    object_root: Some(tree.current()),
                    ..Default::default()
                },
            ))
            .is_err()
        );
    }
    let geom_strategy_params = build_malformed_piece_geometry_strategy_params(
        MalformedPieceGeometryStrategyParamsOverrides {
            form: Some(target_form.geometry_form),
        },
    );
    if let Ok(tree) =
        arb_malformed_piece_geometry_product(geom_strategy_params).new_tree(&mut runner)
    {
        assert!(
            SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
                SwarmObjectTargetConstructorParamsOverrides {
                    form: Some(target_form),
                    piece_geometry: Some(tree.current()),
                    ..Default::default()
                },
            ))
            .is_err()
        );
    }

    if let Ok(tree) =
        arb_malformed_merkle_verified_slice_product(target_form.merkle_verified_slice_form())
            .new_tree(&mut runner)
    {
        assert!(
            VerifiedTransportPiece::try_new(build_verified_transport_piece_constructor_params(
                VerifiedTransportPieceConstructorParamsOverrides {
                    expected_target_form: Some(target_form),
                    target: Some(valid_target.clone()),
                    verified_slices: Some(vec![tree.current()]),
                    ..Default::default()
                },
            ))
            .is_err()
        );
    }

    if let Ok(tree) = arb_malformed_merkle_outboard_product(target_form.merkle_outboard_form())
        .new_tree(&mut runner)
    {
        assert!(
            RootToLocatorTranslationEnvelope::try_new(
                build_root_to_locator_translation_envelope_constructor_params(
                    RootToLocatorTranslationEnvelopeConstructorParamsOverrides {
                        target: Some(valid_target.clone()),
                        outboard: Some(tree.current()),
                        ..Default::default()
                    },
                ),
            )
            .is_err()
        );
    }

    let translation_form = select_from_slice(
        &TransportLocatorTranslationForm::ALL,
        b1,
        TransportLocatorTranslationForm::ALL[0],
    );
    if let Ok(tree) =
        arb_malformed_swarm_locator_product_for_form(translation_form.swarm_locator_form())
            .new_tree(&mut runner)
    {
        let bad_loc = tree.current();
        assert!(
            TransportLocatorTranslationProduct::try_new(
                build_transport_locator_translation_constructor_params(
                    TransportLocatorTranslationConstructorParamsOverrides {
                        form: Some(translation_form),
                        locator: Some(bad_loc.clone()),
                        ..Default::default()
                    },
                ),
            )
            .is_err()
        );
        let acq_form = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form: translation_form.target_form,
            accepted_locator_kind: translation_form.locator_kind,
            swarm_codec_kind: translation_form.swarm_codec_kind,
            candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        };
        assert!(
            PieceAcquisitionTransferEnvelope::try_new(
                build_piece_acquisition_envelope_constructor_params(
                    PieceAcquisitionEnvelopeConstructorParamsOverrides {
                        form: Some(acq_form),
                        locators: Some(vec![bad_loc.clone()]),
                        ..Default::default()
                    },
                ),
            )
            .is_err()
        );
        let out_form = TransportVerifiedOutputForm::VerifiedPieceBatch {
            target_form: translation_form.target_form,
            locator_kind: translation_form.locator_kind,
            swarm_codec_kind: translation_form.swarm_codec_kind,
        };
        assert!(
            VerifiedPieceAcquisitionOutput::try_new(
                build_verified_piece_acquisition_output_constructor_params(
                    VerifiedPieceAcquisitionOutputConstructorParamsOverrides {
                        form: Some(out_form),
                        active_locator: Some(bad_loc),
                        ..Default::default()
                    },
                ),
            )
            .is_err()
        );
    }

    let seed_env = build_object_seeding_transfer_envelope(Default::default());
    if let Some(peer_form) = seed_env.form().candidate_peer_form()
        && let Ok(tree) =
            arb_malformed_candidate_peer_product_for_form(peer_form).new_tree(&mut runner)
    {
        assert!(
            ObjectSeedingTransferEnvelope::try_new(
                build_object_seeding_envelope_constructor_params(
                    ObjectSeedingEnvelopeConstructorParamsOverrides {
                        candidate_peers: Some(vec![tree.current()]),
                        ..Default::default()
                    },
                ),
            )
            .is_err()
        );
    }

    if let Ok(raw_idx) = PieceIndex::try_new(build_piece_index_constructor_params(
        PieceIndexConstructorParamsOverrides {
            index: Some(u64::from(b0)),
        },
    )) {
        let _ = PieceAcquisitionTransferEnvelope::try_new(
            build_piece_acquisition_envelope_constructor_params(
                PieceAcquisitionEnvelopeConstructorParamsOverrides {
                    selection: Some(PieceAcquisitionSelection::MissingPieces {
                        piece_indices: vec![raw_idx],
                    }),
                    ..Default::default()
                },
            ),
        );
    }

    let _ =
        VerifiedSeedStagingOutput::try_new(build_verified_seed_staging_output_constructor_params(
            VerifiedSeedStagingOutputConstructorParamsOverrides {
                staged_piece_count: Some(u64::from(b1)),
                complete_object_staged: Some((b0 & 1) == 0),
                ..Default::default()
            },
        ));

    let unified_env = TransportTransferEnvelope::TranslateRootToLocator(
        build_root_to_locator_translation_envelope(Default::default()),
    );
    assert!(
        unified_env
            .validate_receipt(build_validate_transport_transfer_envelope_params(
                ValidateTransportTransferEnvelopeParamsOverrides {
                    accepted_form: Some(unified_env.form()),
                },
            ))
            .is_ok()
    );
    let _ = unified_env.compute_envelope_fingerprint(build_transport_fingerprint_params(
        data,
        None,
        TransportFingerprintParamsOverrides,
    ));

    let unified_out = TransportFamilyOutput::LocatorTranslated(
        build_transport_locator_translation_product(Default::default()),
    );
    assert!(
        unified_out
            .validate_receipt(build_validate_transport_family_output_params(
                ValidateTransportFamilyOutputParamsOverrides {
                    accepted_form: Some(unified_out.form()),
                },
            ))
            .is_ok()
    );
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_identifiers_and_declarations(data);
    exercise_receipt_decoders(data, &seed);
});
