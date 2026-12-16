//! Implementation of [`super::SeedHostInputForm::try_new`], slot accessors, and [`super::SeedHostInputForm::compute_output_form`].

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    MerkleCustodyChallengeForm, MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorScope};

use super::forms::validate_public_single_use_ticket_form;
use super::interface::{
    InternalLocatorScopeReturn, InternalUnitReturn, SeedHostDeclarationError, SeedHostInputForm,
    SeedHostInputFormConstructorParams, SeedHostInputFormTryNewReturn, SeedHostInputSlot,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostPlanParams,
};

pub(super) fn expected_mutation_locator_scope(
    role: SeedHostObjectRole,
    has_deployment_id: bool,
    has_parameter_set_digest: bool,
    operation: SeedHostOperationKind,
) -> InternalLocatorScopeReturn {
    match role {
        SeedHostObjectRole::Ciphertext => {
            if has_deployment_id {
                Ok(SwarmLocatorScope::DeploymentCiphertext)
            } else {
                Ok(SwarmLocatorScope::RootOnly)
            }
        }
        SeedHostObjectRole::Sidecar => match (has_deployment_id, has_parameter_set_digest) {
            (true, true) => Ok(SwarmLocatorScope::DeploymentSidecar),
            (false, false) => Ok(SwarmLocatorScope::RootOnly),
            (false, true) => Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                operation,
                slot: SeedHostInputSlot::DeploymentId,
            }),
            (true, false) => Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                operation,
                slot: SeedHostInputSlot::ParameterSetDigest,
            }),
        },
    }
}

fn ensure_slots_absent(
    operation: SeedHostOperationKind,
    form: &SeedHostInputForm,
    forbidden_slots: &[SeedHostInputSlot],
) -> InternalUnitReturn {
    for &slot in forbidden_slots {
        if form.slot_is_populated(slot) {
            return Err(SeedHostDeclarationError::UnexpectedInputSlotForOperation {
                operation,
                slot,
            });
        }
    }
    Ok(())
}

impl SeedHostInputForm {
    /// Validates Merkle object-role exclusions, challenge-request form phase, and public single-use ticket slot rules.
    pub fn try_new(params: SeedHostInputFormConstructorParams) -> SeedHostInputFormTryNewReturn {
        if let Some(form) = params.target_root_form {
            let _ = SeedHostObjectRole::try_from_merkle_object_role(form.role())?;
        }
        if let Some(form) = params.outboard_form {
            let _ = SeedHostObjectRole::try_from_merkle_object_role(form.role())?;
        }
        if let Some(form) = params.verified_slice_form {
            let _ = SeedHostObjectRole::try_from_merkle_object_role(form.role())?;
        }
        if let Some(form) = params.challenge_request_form
            && form.is_audit_packet()
        {
            return Err(SeedHostDeclarationError::ChallengeRequestSlotCarriesAuditPacketForm);
        }
        if let Some(ticket_form) = params.single_use_ticket_form {
            let material_kind = validate_public_single_use_ticket_form(ticket_form)?;
            if material_kind == PublicSingleUseMaterialKind::DeploymentId
                && params.deployment_id_form.is_some()
            {
                return Err(
                    SeedHostDeclarationError::ConflictingDeploymentIdAndSingleUseAllocationSlots,
                );
            }
        }
        Ok(Self {
            target_root_form: params.target_root_form,
            deployment_id_form: params.deployment_id_form,
            parameter_set_digest_form: params.parameter_set_digest_form,
            piece_geometry_form: params.piece_geometry_form,
            outboard_form: params.outboard_form,
            verified_slice_form: params.verified_slice_form,
            locator_form: params.locator_form,
            challenge_request_form: params.challenge_request_form,
            single_use_ticket_form: params.single_use_ticket_form,
        })
    }

    /// Returns the form descriptor occupying `TargetRoot`.
    #[must_use]
    pub const fn target_root_form(&self) -> Option<MerkleRootForm> {
        self.target_root_form
    }

    /// Returns the form descriptor occupying `DeploymentId`.
    #[must_use]
    pub const fn deployment_id_form(&self) -> Option<DeploymentIdFormDescriptor> {
        self.deployment_id_form
    }

    /// Returns the form descriptor occupying `ParameterSetDigest`.
    #[must_use]
    pub const fn parameter_set_digest_form(&self) -> Option<ParameterSetDigestFormDescriptor> {
        self.parameter_set_digest_form
    }

    /// Returns the form descriptor occupying `PieceGeometry`.
    #[must_use]
    pub const fn piece_geometry_form(&self) -> Option<PieceGeometryForm> {
        self.piece_geometry_form
    }

    /// Returns the form descriptor occupying `Outboard`.
    #[must_use]
    pub const fn outboard_form(&self) -> Option<MerkleOutboardForm> {
        self.outboard_form
    }

    /// Returns the form descriptor occupying `VerifiedSlice`.
    #[must_use]
    pub const fn verified_slice_form(&self) -> Option<MerkleVerifiedSliceForm> {
        self.verified_slice_form
    }

    /// Returns the form descriptor occupying `Locator`.
    #[must_use]
    pub const fn locator_form(&self) -> Option<SwarmLocatorForm> {
        self.locator_form
    }

    /// Returns the form descriptor occupying `ChallengeRequest`.
    #[must_use]
    pub const fn challenge_request_form(&self) -> Option<MerkleCustodyChallengeForm> {
        self.challenge_request_form
    }

    /// Returns the form descriptor occupying `SingleUseTicket`.
    #[must_use]
    pub const fn single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        self.single_use_ticket_form
    }

    pub(super) fn has_deployment_allocation_ticket(&self) -> bool {
        self.single_use_ticket_form.is_some_and(|form| {
            form.public_material_kind() == Some(PublicSingleUseMaterialKind::DeploymentId)
        })
    }

    const fn slot_is_populated(&self, slot: SeedHostInputSlot) -> bool {
        match slot {
            SeedHostInputSlot::TargetRoot => self.target_root_form.is_some(),
            SeedHostInputSlot::DeploymentId => self.deployment_id_form.is_some(),
            SeedHostInputSlot::ParameterSetDigest => self.parameter_set_digest_form.is_some(),
            SeedHostInputSlot::PieceGeometry => self.piece_geometry_form.is_some(),
            SeedHostInputSlot::Outboard => self.outboard_form.is_some(),
            SeedHostInputSlot::VerifiedSlice => self.verified_slice_form.is_some(),
            SeedHostInputSlot::Locator => self.locator_form.is_some(),
            SeedHostInputSlot::ChallengeRequest => self.challenge_request_form.is_some(),
            SeedHostInputSlot::SingleUseTicket => self.single_use_ticket_form.is_some(),
        }
    }

    pub(super) fn check_slot_presence(
        &self,
        plan_params: &SeedHostPlanParams,
    ) -> InternalUnitReturn {
        let operation = plan_params.operation();
        let has_dep = self.deployment_id_form.is_some() || self.has_deployment_allocation_ticket();
        match operation {
            SeedHostOperationKind::PinCustody => {
                if self.target_root_form.is_none() {
                    return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                        operation,
                        slot: SeedHostInputSlot::TargetRoot,
                    });
                }
                ensure_slots_absent(operation, self, &[SeedHostInputSlot::ChallengeRequest])?;
                let Some(role) = plan_params.object_role() else {
                    return Err(SeedHostDeclarationError::MissingObjectRoleForOperation {
                        operation,
                    });
                };
                match role {
                    SeedHostObjectRole::Ciphertext => {
                        ensure_slots_absent(
                            operation,
                            self,
                            &[SeedHostInputSlot::ParameterSetDigest],
                        )?;
                        if self.piece_geometry_form.is_none() {
                            return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                                operation,
                                slot: SeedHostInputSlot::PieceGeometry,
                            });
                        }
                    }
                    SeedHostObjectRole::Sidecar => {
                        ensure_slots_absent(operation, self, &[SeedHostInputSlot::PieceGeometry])?;
                        if !has_dep {
                            return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                                operation,
                                slot: SeedHostInputSlot::DeploymentId,
                            });
                        }
                        if self.parameter_set_digest_form.is_none() {
                            return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                                operation,
                                slot: SeedHostInputSlot::ParameterSetDigest,
                            });
                        }
                    }
                }
                if self.outboard_form.is_none() && self.verified_slice_form.is_none() {
                    return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                        operation,
                        slot: SeedHostInputSlot::Outboard,
                    });
                }
            }
            SeedHostOperationKind::UpdateHoldingPolicy => {
                if self.target_root_form.is_none() {
                    return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                        operation,
                        slot: SeedHostInputSlot::TargetRoot,
                    });
                }
                ensure_slots_absent(
                    operation,
                    self,
                    &[
                        SeedHostInputSlot::Outboard,
                        SeedHostInputSlot::VerifiedSlice,
                        SeedHostInputSlot::ChallengeRequest,
                    ],
                )?;
                let Some(role) = plan_params.object_role() else {
                    return Err(SeedHostDeclarationError::MissingObjectRoleForOperation {
                        operation,
                    });
                };
                match role {
                    SeedHostObjectRole::Ciphertext => ensure_slots_absent(
                        operation,
                        self,
                        &[SeedHostInputSlot::ParameterSetDigest],
                    )?,
                    SeedHostObjectRole::Sidecar => {
                        ensure_slots_absent(operation, self, &[SeedHostInputSlot::PieceGeometry])?;
                        let _ = expected_mutation_locator_scope(
                            role,
                            has_dep,
                            self.parameter_set_digest_form.is_some(),
                            operation,
                        )?;
                    }
                }
            }
            SeedHostOperationKind::FinalizeCustody | SeedHostOperationKind::CompensateCustody => {
                if self.target_root_form.is_none() {
                    return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                        operation,
                        slot: SeedHostInputSlot::TargetRoot,
                    });
                }
                ensure_slots_absent(
                    operation,
                    self,
                    &[
                        SeedHostInputSlot::DeploymentId,
                        SeedHostInputSlot::ParameterSetDigest,
                        SeedHostInputSlot::PieceGeometry,
                        SeedHostInputSlot::Outboard,
                        SeedHostInputSlot::VerifiedSlice,
                        SeedHostInputSlot::Locator,
                        SeedHostInputSlot::ChallengeRequest,
                        SeedHostInputSlot::SingleUseTicket,
                    ],
                )?;
            }
            SeedHostOperationKind::EvictVoluntary => ensure_slots_absent(
                operation,
                self,
                &[
                    SeedHostInputSlot::DeploymentId,
                    SeedHostInputSlot::ParameterSetDigest,
                    SeedHostInputSlot::PieceGeometry,
                    SeedHostInputSlot::Outboard,
                    SeedHostInputSlot::VerifiedSlice,
                    SeedHostInputSlot::Locator,
                    SeedHostInputSlot::ChallengeRequest,
                ],
            )?,
            SeedHostOperationKind::ChallengeCustody => {
                if self.target_root_form.is_none() {
                    return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                        operation,
                        slot: SeedHostInputSlot::TargetRoot,
                    });
                }
                if self.challenge_request_form.is_none() {
                    return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                        operation,
                        slot: SeedHostInputSlot::ChallengeRequest,
                    });
                }
                ensure_slots_absent(
                    operation,
                    self,
                    &[
                        SeedHostInputSlot::DeploymentId,
                        SeedHostInputSlot::ParameterSetDigest,
                        SeedHostInputSlot::PieceGeometry,
                        SeedHostInputSlot::Outboard,
                        SeedHostInputSlot::VerifiedSlice,
                        SeedHostInputSlot::SingleUseTicket,
                    ],
                )?;
            }
            SeedHostOperationKind::InspectArchive => ensure_slots_absent(
                operation,
                self,
                &[
                    SeedHostInputSlot::ParameterSetDigest,
                    SeedHostInputSlot::PieceGeometry,
                    SeedHostInputSlot::Outboard,
                    SeedHostInputSlot::VerifiedSlice,
                    SeedHostInputSlot::Locator,
                    SeedHostInputSlot::ChallengeRequest,
                    SeedHostInputSlot::SingleUseTicket,
                ],
            )?,
        }
        Ok(())
    }
}
