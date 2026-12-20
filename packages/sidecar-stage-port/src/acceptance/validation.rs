//! Plan-context extraction and parameter-set liveness roster validation for [`super::accept_sidecar_stage_forms`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    MAX_HASH_CARD_LIVE_PARAMETER_SETS, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryWireEncoding,
};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarBuildSourceMode, SidecarLocatorSetKind,
    SidecarReleaseAdmissionPolicy, SidecarStageInputForm, SidecarStageOperationKind,
    SidecarStagePlanParams, SidecarValidationTargetScope,
};

use super::interface::{
    SidecarAssetParameterSetSlot, SidecarParameterSetLifecycleState,
    SidecarParameterSetLivenessPolicy, SidecarStageCompositionRefusal,
};

pub(super) struct PlanContext {
    pub(super) operation_kind: SidecarStageOperationKind,
    pub(super) authority_posture: DeploymentAuthorityPosture,
    pub(super) credential_form: CredentialForm,
    pub(super) wrap_suite: SidecarWrapSuiteIdentifier,
    pub(super) counter_layout: CounterLayout,
    pub(super) deployment_commitment_scheme: CommitmentSchemeId,
    pub(super) plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    pub(super) hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    pub(super) release_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    pub(super) merkle_codec_kind: Option<MerkleCodecKind>,
    pub(super) geometry_wire_encodings: BTreeSet<PieceGeometryWireEncoding>,
    pub(super) extent_wire_width: Option<ExtentWireWidth>,
    pub(super) locator_set_kind: Option<SidecarLocatorSetKind>,
    pub(super) target_scope: Option<SidecarValidationTargetScope>,
    pub(super) build_source_mode: Option<SidecarBuildSourceMode>,
    pub(super) uses_single_use_slot: bool,
}

pub(super) struct ValidatedLivenessRoster {
    pub(super) live_slots: Vec<SidecarAssetParameterSetSlot>,
    pub(super) admitted_live_set_count: Option<usize>,
    pub(super) uses_asset_roster: bool,
}

const fn is_single_use_custody(mode: KeyCustodyLifecycleMode) -> bool {
    match mode {
        KeyCustodyLifecycleMode::MultiUseInMemory => false,
        KeyCustodyLifecycleMode::SingleUseMoveOnly => true,
    }
}

pub(super) fn extract_plan_context(
    plan: SidecarStagePlanParams,
    input_form: SidecarStageInputForm,
) -> PlanContext {
    match (plan, input_form) {
        (
            SidecarStagePlanParams::WrapPieceGroupKey(p),
            SidecarStageInputForm::WrapPieceGroupKey(inp),
        ) => PlanContext {
            operation_kind: SidecarStageOperationKind::WrapPieceGroupKey,
            authority_posture: p.authority_posture,
            credential_form: p.credential_form,
            wrap_suite: p.wrap_suite,
            counter_layout: p.counter_layout,
            deployment_commitment_scheme: p.deployment_commitment_scheme,
            plaintext_disclosure_mode: p.plaintext_disclosure_mode,
            hash_card_form: None,
            release_set_form: None,
            merkle_codec_kind: None,
            geometry_wire_encodings: BTreeSet::from([inp.group_index_form.wire_encoding()]),
            extent_wire_width: None,
            locator_set_kind: None,
            target_scope: None,
            build_source_mode: None,
            uses_single_use_slot: is_single_use_custody(p.encapsulated_key_custody)
                || is_single_use_custody(p.piece_group_key_custody),
        },
        (
            SidecarStagePlanParams::UnwrapPieceGroupKey(p),
            SidecarStageInputForm::UnwrapPieceGroupKey(inp),
        ) => PlanContext {
            operation_kind: SidecarStageOperationKind::UnwrapPieceGroupKey,
            authority_posture: p.authority_posture,
            credential_form: p.credential_form,
            wrap_suite: p.wrap_suite,
            counter_layout: p.counter_layout,
            deployment_commitment_scheme: p.deployment_commitment_scheme,
            plaintext_disclosure_mode: p.plaintext_disclosure_mode,
            hash_card_form: None,
            release_set_form: None,
            merkle_codec_kind: None,
            geometry_wire_encodings: BTreeSet::from([inp.group_index_form.wire_encoding()]),
            extent_wire_width: None,
            locator_set_kind: None,
            target_scope: None,
            build_source_mode: None,
            uses_single_use_slot: is_single_use_custody(p.encapsulated_key_custody)
                || is_single_use_custody(p.emitted_piece_group_key_custody),
        },
        (
            SidecarStagePlanParams::BuildHeaderSidecar(p),
            SidecarStageInputForm::BuildHeaderSidecar(inp),
        ) => {
            let pgk_single_use = match p.build_source_mode {
                SidecarBuildSourceMode::EncapsulateAndWrap => {
                    is_single_use_custody(p.piece_group_key_custody)
                }
                SidecarBuildSourceMode::PreWrappedEntries => false,
            };
            PlanContext {
                operation_kind: SidecarStageOperationKind::BuildHeaderSidecar,
                authority_posture: p.authority_posture,
                credential_form: p.credential_form,
                wrap_suite: p.wrap_suite,
                counter_layout: p.counter_layout,
                deployment_commitment_scheme: p.deployment_commitment_scheme,
                plaintext_disclosure_mode: p.plaintext_disclosure_mode,
                hash_card_form: None,
                release_set_form: None,
                merkle_codec_kind: Some(p.merkle_codec_kind),
                geometry_wire_encodings: BTreeSet::from([
                    p.geometry_wire_encoding,
                    inp.group_index_form.wire_encoding(),
                ]),
                extent_wire_width: Some(p.extent_wire_width),
                locator_set_kind: None,
                target_scope: None,
                build_source_mode: Some(p.build_source_mode),
                uses_single_use_slot: is_single_use_custody(inp.deployment_id_custody)
                    || pgk_single_use,
            }
        }
        (
            SidecarStagePlanParams::ValidateManifestAndSidecar(p),
            SidecarStageInputForm::ValidateManifestAndSidecar(inp),
        ) => {
            let mut encodings = BTreeSet::from([p.geometry_wire_encoding]);
            if let Some(group_form) = inp.group_index_form {
                encodings.insert(group_form.wire_encoding());
            }
            let release_set_form = match p.release_admission_policy {
                SidecarReleaseAdmissionPolicy::EnforceReleaseSet(rf) => Some(rf),
                SidecarReleaseAdmissionPolicy::StandaloneStatement => None,
            };
            PlanContext {
                operation_kind: SidecarStageOperationKind::ValidateManifestAndSidecar,
                authority_posture: p.hash_card_form.authority_posture(),
                credential_form: p.credential_form,
                wrap_suite: p.wrap_suite,
                counter_layout: p.counter_layout,
                deployment_commitment_scheme: p.deployment_commitment_scheme,
                plaintext_disclosure_mode: p.plaintext_disclosure_mode,
                hash_card_form: Some(p.hash_card_form),
                release_set_form,
                merkle_codec_kind: Some(p.merkle_codec_kind),
                geometry_wire_encodings: encodings,
                extent_wire_width: Some(p.extent_wire_width),
                locator_set_kind: Some(p.locator_set_kind),
                target_scope: Some(p.target_scope),
                build_source_mode: None,
                uses_single_use_slot: false,
            }
        }
        (
            SidecarStagePlanParams::WrapPieceGroupKey(_),
            SidecarStageInputForm::UnwrapPieceGroupKey(_)
            | SidecarStageInputForm::BuildHeaderSidecar(_)
            | SidecarStageInputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStagePlanParams::UnwrapPieceGroupKey(_),
            SidecarStageInputForm::WrapPieceGroupKey(_)
            | SidecarStageInputForm::BuildHeaderSidecar(_)
            | SidecarStageInputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStagePlanParams::BuildHeaderSidecar(_),
            SidecarStageInputForm::WrapPieceGroupKey(_)
            | SidecarStageInputForm::UnwrapPieceGroupKey(_)
            | SidecarStageInputForm::ValidateManifestAndSidecar(_),
        )
        | (
            SidecarStagePlanParams::ValidateManifestAndSidecar(_),
            SidecarStageInputForm::WrapPieceGroupKey(_)
            | SidecarStageInputForm::UnwrapPieceGroupKey(_)
            | SidecarStageInputForm::BuildHeaderSidecar(_),
        ) => {
            // Unreachable after `SidecarStagePlanParams::resolve_output_form` enforces matching operations.
            PlanContext {
                operation_kind: plan.operation_kind(),
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
                hash_card_form: None,
                release_set_form: None,
                merkle_codec_kind: None,
                geometry_wire_encodings: BTreeSet::new(),
                extent_wire_width: None,
                locator_set_kind: None,
                target_scope: None,
                build_source_mode: None,
                uses_single_use_slot: false,
            }
        }
    }
}

pub(super) fn validate_liveness_policy(
    policy: &SidecarParameterSetLivenessPolicy,
    ctx: &PlanContext,
) -> Result<ValidatedLivenessRoster, SidecarStageCompositionRefusal> {
    match policy {
        SidecarParameterSetLivenessPolicy::SingleTargetActiveSet => Ok(ValidatedLivenessRoster {
            live_slots: Vec::new(),
            admitted_live_set_count: None,
            uses_asset_roster: false,
        }),
        SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
            registered_sets,
            covered_live_set_ordinals,
            target_slot_ordinal,
        } => {
            if registered_sets.is_empty()
                || registered_sets.len() > MAX_HASH_CARD_LIVE_PARAMETER_SETS
            {
                return Err(
                    SidecarStageCompositionRefusal::ParameterSetRosterCountOutOfBounds {
                        actual_sets: registered_sets.len(),
                        max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
                    },
                );
            }
            let max_sets_u8 = u8::try_from(MAX_HASH_CARD_LIVE_PARAMETER_SETS).unwrap_or(u8::MAX);
            if *target_slot_ordinal >= max_sets_u8 {
                return Err(
                    SidecarStageCompositionRefusal::ParameterSetSlotOrdinalOutOfRange {
                        slot_ordinal: *target_slot_ordinal,
                        max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
                    },
                );
            }
            for &ord in covered_live_set_ordinals {
                if ord >= max_sets_u8 {
                    return Err(
                        SidecarStageCompositionRefusal::ParameterSetSlotOrdinalOutOfRange {
                            slot_ordinal: ord,
                            max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
                        },
                    );
                }
            }

            let mut seen_ordinals = BTreeSet::new();
            let mut live_ordinals = BTreeSet::new();
            let mut live_slots = Vec::new();
            for &slot in registered_sets {
                if slot.slot_ordinal >= max_sets_u8 {
                    return Err(
                        SidecarStageCompositionRefusal::ParameterSetSlotOrdinalOutOfRange {
                            slot_ordinal: slot.slot_ordinal,
                            max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
                        },
                    );
                }
                if !seen_ordinals.insert(slot.slot_ordinal) {
                    return Err(
                        SidecarStageCompositionRefusal::DuplicateParameterSetSlotOrdinal {
                            slot_ordinal: slot.slot_ordinal,
                        },
                    );
                }
                match slot.lifecycle_state {
                    SidecarParameterSetLifecycleState::Unregistered => {
                        return Err(
                            SidecarStageCompositionRefusal::UnregisteredParameterSetInRoster {
                                slot_ordinal: slot.slot_ordinal,
                            },
                        );
                    }
                    SidecarParameterSetLifecycleState::RetiredZeroLiveEntitlements => {
                        if slot.has_live_entitlements {
                            return Err(
                                SidecarStageCompositionRefusal::RetiredParameterSetRetainsLiveEntitlements {
                                    slot_ordinal: slot.slot_ordinal,
                                },
                            );
                        }
                        if !slot.wrap_suite.admits_credential_form(slot.credential_form) {
                            return Err(
                                SidecarStageCompositionRefusal::DisallowedLiveSlotOptionH1Suite {
                                    slot_ordinal: slot.slot_ordinal,
                                    credential_form: slot.credential_form,
                                    wrap_suite: slot.wrap_suite,
                                },
                            );
                        }
                    }
                    SidecarParameterSetLifecycleState::Live => {
                        if !slot.wrap_suite.admits_credential_form(slot.credential_form) {
                            return Err(
                                SidecarStageCompositionRefusal::DisallowedLiveSlotOptionH1Suite {
                                    slot_ordinal: slot.slot_ordinal,
                                    credential_form: slot.credential_form,
                                    wrap_suite: slot.wrap_suite,
                                },
                            );
                        }
                        match ctx.deployment_commitment_scheme {
                            CommitmentSchemeId::CtMerkle512_4kV1 => {}
                            CommitmentSchemeId::Blake3Bao1k => {
                                if slot
                                    .credential_form
                                    .capability_choice()
                                    .uses_lattice_algebra()
                                {
                                    return Err(
                                        SidecarStageCompositionRefusal::LiveSlotIncompatibleWithDeploymentCommitment {
                                            slot_ordinal: slot.slot_ordinal,
                                            credential_form: slot.credential_form,
                                            deployment_commitment_scheme: ctx
                                                .deployment_commitment_scheme,
                                        },
                                    );
                                }
                            }
                        }
                        live_ordinals.insert(slot.slot_ordinal);
                        live_slots.push(slot);
                    }
                }
            }

            if live_ordinals.is_empty() {
                return Err(SidecarStageCompositionRefusal::ZeroLiveParameterSetsInRoster);
            }
            for &live_ord in &live_ordinals {
                if !covered_live_set_ordinals.contains(&live_ord) {
                    return Err(
                        SidecarStageCompositionRefusal::MissingLiveParameterSetSidecarCoverage {
                            uncovered_live_slot_ordinal: live_ord,
                        },
                    );
                }
            }
            for &covered_ord in covered_live_set_ordinals {
                if !live_ordinals.contains(&covered_ord) {
                    return Err(
                        SidecarStageCompositionRefusal::NonLiveOrUnknownCoveredParameterSetSlot {
                            slot_ordinal: covered_ord,
                        },
                    );
                }
            }
            let target_matches = live_slots.iter().any(|slot| {
                slot.slot_ordinal == *target_slot_ordinal
                    && slot.credential_form == ctx.credential_form
                    && slot.wrap_suite == ctx.wrap_suite
            });
            if !target_matches {
                return Err(
                    SidecarStageCompositionRefusal::TargetParameterSetNotLiveOrMismatched {
                        target_slot_ordinal: *target_slot_ordinal,
                    },
                );
            }

            Ok(ValidatedLivenessRoster {
                admitted_live_set_count: Some(live_ordinals.len()),
                live_slots,
                uses_asset_roster: true,
            })
        }
    }
}
