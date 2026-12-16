//! Implementation of [`super::SeedHostInputForm::compute_output_form`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleObjectRole,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorScope,
};

use super::input_form::expected_mutation_locator_scope;
use super::interface::{
    InternalUnitReturn, SeedHostComputedOutputFormReturn, SeedHostDeclarationError,
    SeedHostFinalityMode, SeedHostInputForm, SeedHostInputSlot, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOutputForm, SeedHostOutputFormConstructorParams,
    SeedHostOutputSlot, SeedHostPlanParams, SeedHostSlotInheritance,
};

const fn build_swarm_locator_form(
    locator_kind: SwarmLocatorKind,
    scope: SwarmLocatorScope,
    scheme_id: CommitmentSchemeId,
    codec_kind: SwarmCodecKind,
) -> SwarmLocatorForm {
    match (locator_kind, scope) {
        (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::RootOnly) => {
            SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentCiphertext) => {
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentSidecar) => {
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::RootOnly) => {
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentCiphertext) => {
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentSidecar) => {
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            }
        }
    }
}

fn check_merkle_slot_alignment(
    role: MerkleObjectRole,
    scheme_id: Option<CommitmentSchemeId>,
    codec_kind: MerkleCodecKind,
    plan_params: &SeedHostPlanParams,
) -> InternalUnitReturn {
    let actual_role = SeedHostObjectRole::try_from_merkle_object_role(role)?;
    if let Some(expected_role) = plan_params.object_role()
        && actual_role != expected_role
    {
        return Err(SeedHostDeclarationError::ObjectRoleMismatch {
            expected_role,
            actual_role,
        });
    }
    if let Some(actual_scheme_id) = scheme_id
        && actual_scheme_id != plan_params.commitment_scheme_id()
    {
        return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
            expected_scheme_id: plan_params.commitment_scheme_id(),
            actual_scheme_id,
        });
    }
    if codec_kind != plan_params.merkle_codec_kind() {
        return Err(SeedHostDeclarationError::MerkleCodecMismatch {
            expected_codec: plan_params.merkle_codec_kind(),
            actual_codec: codec_kind,
        });
    }
    Ok(())
}

impl SeedHostInputForm {
    /// Validates per-operation slot presence and cross-slot descriptor alignment, computing the resulting [`SeedHostOutputForm`].
    pub fn compute_output_form(
        &self,
        plan_params: &SeedHostPlanParams,
    ) -> SeedHostComputedOutputFormReturn {
        self.check_slot_presence(plan_params)?;
        if let Some(form) = self.target_root_form {
            check_merkle_slot_alignment(
                form.role(),
                form.scheme_id(),
                form.codec_kind(),
                plan_params,
            )?;
        }
        if let Some(form) = self.outboard_form {
            check_merkle_slot_alignment(
                form.role(),
                Some(form.scheme_id()),
                form.codec_kind(),
                plan_params,
            )?;
        }
        if let Some(form) = self.verified_slice_form {
            check_merkle_slot_alignment(
                form.role(),
                Some(form.scheme_id()),
                form.codec_kind(),
                plan_params,
            )?;
        }
        if let Some(form) = self.challenge_request_form {
            if form.scheme_id() != plan_params.commitment_scheme_id() {
                return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
                    expected_scheme_id: plan_params.commitment_scheme_id(),
                    actual_scheme_id: form.scheme_id(),
                });
            }
            if form.codec_kind() != plan_params.merkle_codec_kind() {
                return Err(SeedHostDeclarationError::MerkleCodecMismatch {
                    expected_codec: plan_params.merkle_codec_kind(),
                    actual_codec: form.codec_kind(),
                });
            }
        }

        let operation = plan_params.operation();
        let has_dep = self.deployment_id_form.is_some() || self.has_deployment_allocation_ticket();
        if let Some(loc_form) = self.locator_form {
            if loc_form.scheme_id() != plan_params.commitment_scheme_id() {
                return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
                    expected_scheme_id: plan_params.commitment_scheme_id(),
                    actual_scheme_id: loc_form.scheme_id(),
                });
            }
            if loc_form.codec_kind() != plan_params.swarm_codec_kind() {
                return Err(SeedHostDeclarationError::SwarmCodecMismatch {
                    expected_codec: plan_params.swarm_codec_kind(),
                    actual_codec: loc_form.codec_kind(),
                });
            }
            match operation {
                SeedHostOperationKind::PinCustody | SeedHostOperationKind::UpdateHoldingPolicy => {
                    let Some(role) = plan_params.object_role() else {
                        return Err(SeedHostDeclarationError::MissingObjectRoleForOperation {
                            operation,
                        });
                    };
                    let expected_scope = expected_mutation_locator_scope(
                        role,
                        has_dep,
                        self.parameter_set_digest_form.is_some(),
                        operation,
                    )?;
                    if loc_form.scope() != expected_scope {
                        return Err(SeedHostDeclarationError::LocatorScopeMismatch {
                            expected_scope,
                            actual_scope: loc_form.scope(),
                        });
                    }
                }
                SeedHostOperationKind::ChallengeCustody => {
                    if let Some(role) = plan_params.object_role() {
                        match (role, loc_form.scope()) {
                            (
                                SeedHostObjectRole::Ciphertext,
                                SwarmLocatorScope::DeploymentSidecar,
                            ) => {
                                return Err(SeedHostDeclarationError::LocatorScopeMismatch {
                                    expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                                    actual_scope: SwarmLocatorScope::DeploymentSidecar,
                                });
                            }
                            (
                                SeedHostObjectRole::Sidecar,
                                SwarmLocatorScope::DeploymentCiphertext,
                            ) => {
                                return Err(SeedHostDeclarationError::LocatorScopeMismatch {
                                    expected_scope: SwarmLocatorScope::DeploymentSidecar,
                                    actual_scope: SwarmLocatorScope::DeploymentCiphertext,
                                });
                            }
                            (
                                SeedHostObjectRole::Ciphertext,
                                SwarmLocatorScope::RootOnly
                                | SwarmLocatorScope::DeploymentCiphertext,
                            )
                            | (
                                SeedHostObjectRole::Sidecar,
                                SwarmLocatorScope::RootOnly | SwarmLocatorScope::DeploymentSidecar,
                            ) => {}
                        }
                    }
                }
                SeedHostOperationKind::FinalizeCustody
                | SeedHostOperationKind::CompensateCustody
                | SeedHostOperationKind::EvictVoluntary
                | SeedHostOperationKind::InspectArchive => {}
            }
        }

        let mut inherited_slots = BTreeSet::new();
        let emitted_root_form = self.target_root_form;
        if emitted_root_form.is_some() {
            inherited_slots.insert(SeedHostSlotInheritance {
                output_slot: SeedHostOutputSlot::Root,
                inherited_from: SeedHostInputSlot::TargetRoot,
            });
        }
        let emitted_deployment_id_form = if let Some(dep_form) = self.deployment_id_form {
            inherited_slots.insert(SeedHostSlotInheritance {
                output_slot: SeedHostOutputSlot::DeploymentId,
                inherited_from: SeedHostInputSlot::DeploymentId,
            });
            Some(dep_form)
        } else if self.has_deployment_allocation_ticket() {
            inherited_slots.insert(SeedHostSlotInheritance {
                output_slot: SeedHostOutputSlot::DeploymentId,
                inherited_from: SeedHostInputSlot::SingleUseTicket,
            });
            Some(DeploymentIdFormDescriptor::CanonicalBytes64)
        } else {
            None
        };
        let emitted_locator_form = match operation {
            SeedHostOperationKind::PinCustody | SeedHostOperationKind::UpdateHoldingPolicy => {
                let Some(role) = plan_params.object_role() else {
                    return Err(SeedHostDeclarationError::MissingObjectRoleForOperation {
                        operation,
                    });
                };
                let scope = expected_mutation_locator_scope(
                    role,
                    has_dep,
                    self.parameter_set_digest_form.is_some(),
                    operation,
                )?;
                inherited_slots.insert(SeedHostSlotInheritance {
                    output_slot: SeedHostOutputSlot::Locator,
                    inherited_from: if self.locator_form.is_some() {
                        SeedHostInputSlot::Locator
                    } else {
                        SeedHostInputSlot::TargetRoot
                    },
                });
                Some(build_swarm_locator_form(
                    plan_params.emitted_locator_kind(),
                    scope,
                    plan_params.commitment_scheme_id(),
                    plan_params.swarm_codec_kind(),
                ))
            }
            SeedHostOperationKind::ChallengeCustody => self.locator_form.map(|lf| {
                inherited_slots.insert(SeedHostSlotInheritance {
                    output_slot: SeedHostOutputSlot::Locator,
                    inherited_from: SeedHostInputSlot::Locator,
                });
                build_swarm_locator_form(
                    plan_params.emitted_locator_kind(),
                    lf.scope(),
                    plan_params.commitment_scheme_id(),
                    plan_params.swarm_codec_kind(),
                )
            }),
            SeedHostOperationKind::FinalizeCustody
            | SeedHostOperationKind::CompensateCustody
            | SeedHostOperationKind::EvictVoluntary
            | SeedHostOperationKind::InspectArchive => None,
        };
        let emitted_audit_packet_form = match operation {
            SeedHostOperationKind::ChallengeCustody => {
                inherited_slots.insert(SeedHostSlotInheritance {
                    output_slot: SeedHostOutputSlot::AuditPacket,
                    inherited_from: SeedHostInputSlot::ChallengeRequest,
                });
                Some(MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id: plan_params.commitment_scheme_id(),
                    codec_kind: plan_params.merkle_codec_kind(),
                })
            }
            SeedHostOperationKind::PinCustody
            | SeedHostOperationKind::FinalizeCustody
            | SeedHostOperationKind::CompensateCustody
            | SeedHostOperationKind::UpdateHoldingPolicy
            | SeedHostOperationKind::EvictVoluntary
            | SeedHostOperationKind::InspectArchive => None,
        };

        let effective_finality = plan_params.requested_finality();
        let provisional_on_return = match operation {
            SeedHostOperationKind::PinCustody
            | SeedHostOperationKind::UpdateHoldingPolicy
            | SeedHostOperationKind::EvictVoluntary => {
                effective_finality == Some(SeedHostFinalityMode::Compensable)
            }
            SeedHostOperationKind::FinalizeCustody
            | SeedHostOperationKind::CompensateCustody
            | SeedHostOperationKind::ChallengeCustody
            | SeedHostOperationKind::InspectArchive => false,
        };

        SeedHostOutputForm::try_new(SeedHostOutputFormConstructorParams {
            operation,
            emitted_root_form,
            emitted_deployment_id_form,
            emitted_locator_form,
            emitted_audit_packet_form,
            effective_holding_kind: plan_params.holding_kind(),
            effective_finality,
            provisional_on_return,
            inherited_slots,
        })
    }
}
