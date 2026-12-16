//! Implementations for [`super::SeedHostPinCustodyRequest`], [`super::SeedHostSettlementRequest`], [`super::SeedHostUpdatePolicyRequest`], [`super::SeedHostEvictVoluntaryRequest`], [`super::SeedHostChallengeCustodyRequest`], and [`super::SeedHostInspectArchiveRequest`].

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleOutboardParams, DecodeMerkleVerifiedSliceParams,
    MerkleOutboardProduct, MerkleRootProduct, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::{DecodePieceGeometryReceiptParams, PieceGeometryProduct};
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};

use super::input_form::expected_mutation_locator_scope;
use super::interface::{
    InternalUnitReturn, MAX_OBJECT_SWARM_LOCATORS, MAX_PIN_VERIFIED_SLICES, ObjectSeedingDirective,
    SeedHostDeclarationError, SeedHostEvictVoluntaryRequest,
    SeedHostEvictVoluntaryRequestConstructorParams, SeedHostEvictVoluntaryRequestTryNewReturn,
    SeedHostHoldingKind, SeedHostInputSlot, SeedHostMoveRecoveryError, SeedHostMoveRecoveryParts,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostPinCustodyRequest,
    SeedHostPinCustodyRequestConstructorParams, SeedHostPinCustodyRequestTryNewReturn,
    SeedHostSingleUseTicket, SeedHostUpdatePolicyRequest,
    SeedHostUpdatePolicyRequestConstructorParams, SeedHostUpdatePolicyRequestTryNewReturn,
};
use super::tickets_and_records::extract_verified_root_scheme;

fn validate_locator_slice(
    locators: &[SwarmLocatorProduct],
    expected_scheme_id: CommitmentSchemeId,
    expected_scope: SwarmLocatorScope,
) -> InternalUnitReturn {
    if locators.len() > MAX_OBJECT_SWARM_LOCATORS {
        return Err(SeedHostDeclarationError::LocatorCountExceedsMaximum {
            actual_count: locators.len(),
            max_count: MAX_OBJECT_SWARM_LOCATORS,
        });
    }
    let mut first_codec = None;
    for locator in locators {
        let loc_form = locator.form();
        if loc_form.scheme_id() != expected_scheme_id {
            return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
                expected_scheme_id,
                actual_scheme_id: loc_form.scheme_id(),
            });
        }
        if loc_form.scope() != expected_scope {
            return Err(SeedHostDeclarationError::LocatorScopeMismatch {
                expected_scope,
                actual_scope: loc_form.scope(),
            });
        }
        if let Some(expected_codec) = first_codec {
            if loc_form.codec_kind() != expected_codec {
                return Err(SeedHostDeclarationError::SwarmCodecMismatch {
                    expected_codec,
                    actual_codec: loc_form.codec_kind(),
                });
            }
        } else {
            first_codec = Some(loc_form.codec_kind());
        }
    }
    Ok(())
}

fn validate_pin_custody_fields(
    params: &SeedHostPinCustodyRequestConstructorParams,
) -> InternalUnitReturn {
    let object_role = params.object_role;
    let target_root = &params.target_root;
    let deployment_id = params.deployment_id.as_ref();
    let parameter_set_digest = params.parameter_set_digest.as_ref();
    let piece_geometry = params.piece_geometry.as_ref();
    let outboard = params.outboard.as_ref();
    let verified_slices = &params.verified_slices;
    let locators = &params.locators;
    let single_use_ticket = params.single_use_ticket.as_ref();
    let actual_role = SeedHostObjectRole::try_from_merkle_object_role(target_root.form().role())?;
    if actual_role != object_role {
        return Err(SeedHostDeclarationError::ObjectRoleMismatch {
            expected_role: object_role,
            actual_role,
        });
    }
    let expected_scheme_id = extract_verified_root_scheme(target_root.form())?;
    let ticket_has_dep = single_use_ticket.is_some_and(|ticket| {
        ticket.single_use_form_descriptor().public_material_kind()
            == Some(PublicSingleUseMaterialKind::DeploymentId)
    });
    if ticket_has_dep && deployment_id.is_some() {
        return Err(SeedHostDeclarationError::ConflictingDeploymentIdAndSingleUseAllocationSlots);
    }
    let has_dep = deployment_id.is_some() || ticket_has_dep;

    match object_role {
        SeedHostObjectRole::Ciphertext => {
            if parameter_set_digest.is_some() {
                return Err(SeedHostDeclarationError::UnexpectedInputSlotForOperation {
                    operation: SeedHostOperationKind::PinCustody,
                    slot: SeedHostInputSlot::ParameterSetDigest,
                });
            }
            if piece_geometry.is_none() {
                return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                    operation: SeedHostOperationKind::PinCustody,
                    slot: SeedHostInputSlot::PieceGeometry,
                });
            }
        }
        SeedHostObjectRole::Sidecar => {
            if piece_geometry.is_some() {
                return Err(SeedHostDeclarationError::UnexpectedInputSlotForOperation {
                    operation: SeedHostOperationKind::PinCustody,
                    slot: SeedHostInputSlot::PieceGeometry,
                });
            }
            if !has_dep {
                return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                    operation: SeedHostOperationKind::PinCustody,
                    slot: SeedHostInputSlot::DeploymentId,
                });
            }
            if parameter_set_digest.is_none() {
                return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                    operation: SeedHostOperationKind::PinCustody,
                    slot: SeedHostInputSlot::ParameterSetDigest,
                });
            }
        }
    }

    if outboard.is_none() && verified_slices.is_empty() {
        return Err(SeedHostDeclarationError::MissingOutboardAndVerifiedSlices);
    }
    if verified_slices.len() > MAX_PIN_VERIFIED_SLICES {
        return Err(SeedHostDeclarationError::VerifiedSliceCountExceedsMaximum {
            actual_count: verified_slices.len(),
            max_count: MAX_PIN_VERIFIED_SLICES,
        });
    }

    let expected_scope = expected_mutation_locator_scope(
        object_role,
        has_dep,
        parameter_set_digest.is_some(),
        SeedHostOperationKind::PinCustody,
    )?;
    validate_locator_slice(locators, expected_scheme_id, expected_scope)?;

    let mut merkle_total_bytes: Option<u64> = None;
    if let Some(ob) = outboard {
        let ob_role = SeedHostObjectRole::try_from_merkle_object_role(ob.form().role())?;
        if ob_role != object_role {
            return Err(SeedHostDeclarationError::ObjectRoleMismatch {
                expected_role: object_role,
                actual_role: ob_role,
            });
        }
        if ob.form().scheme_id() != expected_scheme_id {
            return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
                expected_scheme_id,
                actual_scheme_id: ob.form().scheme_id(),
            });
        }
        let decoded_ob = ob
            .decode_receipt(DecodeMerkleOutboardParams {
                accepted_form: ob.form(),
            })
            .map_err(SeedHostDeclarationError::MerkleCommitment)?;
        merkle_total_bytes = Some(decoded_ob.view.total_byte_length);
    }

    let mut first_slice_codec = None;
    for slice in verified_slices {
        let sl_role = SeedHostObjectRole::try_from_merkle_object_role(slice.form().role())?;
        if sl_role != object_role {
            return Err(SeedHostDeclarationError::ObjectRoleMismatch {
                expected_role: object_role,
                actual_role: sl_role,
            });
        }
        if slice.form().scheme_id() != expected_scheme_id {
            return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
                expected_scheme_id,
                actual_scheme_id: slice.form().scheme_id(),
            });
        }
        if let Some(expected_codec) = first_slice_codec {
            if slice.form().codec_kind() != expected_codec {
                return Err(SeedHostDeclarationError::MerkleCodecMismatch {
                    expected_codec,
                    actual_codec: slice.form().codec_kind(),
                });
            }
        } else {
            first_slice_codec = Some(slice.form().codec_kind());
        }
        let decoded_sl = slice
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: slice.form(),
            })
            .map_err(SeedHostDeclarationError::MerkleCommitment)?;
        if let Some(existing_total) = merkle_total_bytes {
            if decoded_sl.view.total_byte_length != existing_total {
                return Err(
                    SeedHostDeclarationError::CiphertextGeometryTotalBytesMismatch {
                        geometry_total_bytes: u128::from(existing_total),
                        merkle_total_bytes: decoded_sl.view.total_byte_length,
                    },
                );
            }
        } else {
            merkle_total_bytes = Some(decoded_sl.view.total_byte_length);
        }
    }

    if let Some(geom) = piece_geometry {
        let decoded_geom = geom
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: geom.form(),
            })
            .map_err(SeedHostDeclarationError::PieceGeometry)?;
        let geometry_total_bytes = decoded_geom.geometry.addressable_extent().total_bytes();
        if let Some(merkle_total) = merkle_total_bytes
            && geometry_total_bytes != u128::from(merkle_total)
        {
            return Err(
                SeedHostDeclarationError::CiphertextGeometryTotalBytesMismatch {
                    geometry_total_bytes,
                    merkle_total_bytes: merkle_total,
                },
            );
        }
    }
    Ok(())
}

impl SeedHostPinCustodyRequest {
    /// Validates `PinCustody` role, proof/slice/locator bounds, geometry parity, and scheme/scope alignment, preserving any single-use ticket on refusal.
    pub fn try_new(
        params: SeedHostPinCustodyRequestConstructorParams,
    ) -> SeedHostPinCustodyRequestTryNewReturn {
        if let Err(reason) = validate_pin_custody_fields(&params) {
            return Err(SeedHostMoveRecoveryError::new(SeedHostMoveRecoveryParts {
                reason,
                unconsumed_ticket: params.single_use_ticket,
            }));
        }
        Ok(Self {
            object_role: params.object_role,
            target_root: params.target_root,
            deployment_id: params.deployment_id,
            parameter_set_digest: params.parameter_set_digest,
            piece_geometry: params.piece_geometry,
            outboard: params.outboard,
            verified_slices: params.verified_slices,
            holding_kind: params.holding_kind,
            seeding_directive: params.seeding_directive,
            locators: params.locators,
            single_use_ticket: params.single_use_ticket,
        })
    }

    /// Returns the pinned object role (`Ciphertext` or `Sidecar`).
    #[must_use]
    pub const fn object_role(&self) -> SeedHostObjectRole {
        self.object_role
    }

    /// Borrows the target Merkle root product.
    #[must_use]
    pub const fn target_root(&self) -> &MerkleRootProduct {
        &self.target_root
    }

    /// Borrows any multi-use `DeploymentId`.
    #[must_use]
    pub const fn deployment_id(&self) -> Option<&DeploymentId> {
        self.deployment_id.as_ref()
    }

    /// Borrows any `ParameterSetDigest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> Option<&ParameterSetDigest> {
        self.parameter_set_digest.as_ref()
    }

    /// Borrows any `PieceGeometryProduct`.
    #[must_use]
    pub const fn piece_geometry(&self) -> Option<&PieceGeometryProduct> {
        self.piece_geometry.as_ref()
    }

    /// Borrows any `MerkleOutboardProduct`.
    #[must_use]
    pub const fn outboard(&self) -> Option<&MerkleOutboardProduct> {
        self.outboard.as_ref()
    }

    /// Borrows the verified-streaming Merkle slice products.
    #[must_use]
    pub fn verified_slices(&self) -> &[MerkleVerifiedSliceProduct] {
        &self.verified_slices
    }

    /// Returns the requested holding retention reason.
    #[must_use]
    pub const fn holding_kind(&self) -> SeedHostHoldingKind {
        self.holding_kind
    }

    /// Returns the initial swarm seeding directive.
    #[must_use]
    pub const fn seeding_directive(&self) -> ObjectSeedingDirective {
        self.seeding_directive
    }

    /// Borrows the attached swarm locators.
    #[must_use]
    pub fn locators(&self) -> &[SwarmLocatorProduct] {
        &self.locators
    }

    /// Borrows any move-only public single-use stage ticket.
    #[must_use]
    pub const fn single_use_ticket(&self) -> Option<&SeedHostSingleUseTicket> {
        self.single_use_ticket.as_ref()
    }

    /// Extracts any move-only public single-use stage ticket by value.
    #[must_use]
    pub fn into_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        self.single_use_ticket
    }
}

fn validate_update_policy_fields(
    params: &SeedHostUpdatePolicyRequestConstructorParams,
) -> InternalUnitReturn {
    let object_role = params.object_role;
    let target_root = &params.target_root;
    let deployment_id = params.deployment_id.as_ref();
    let parameter_set_digest = params.parameter_set_digest.as_ref();
    let piece_geometry = params.piece_geometry.as_ref();
    let locators = &params.locators;
    let single_use_ticket = params.single_use_ticket.as_ref();
    let actual_role = SeedHostObjectRole::try_from_merkle_object_role(target_root.form().role())?;
    if actual_role != object_role {
        return Err(SeedHostDeclarationError::ObjectRoleMismatch {
            expected_role: object_role,
            actual_role,
        });
    }
    let expected_scheme_id = extract_verified_root_scheme(target_root.form())?;
    let ticket_has_dep = single_use_ticket.is_some_and(|ticket| {
        ticket.single_use_form_descriptor().public_material_kind()
            == Some(PublicSingleUseMaterialKind::DeploymentId)
    });
    if ticket_has_dep && deployment_id.is_some() {
        return Err(SeedHostDeclarationError::ConflictingDeploymentIdAndSingleUseAllocationSlots);
    }
    let has_dep = deployment_id.is_some() || ticket_has_dep;

    match object_role {
        SeedHostObjectRole::Ciphertext => {
            if parameter_set_digest.is_some() {
                return Err(SeedHostDeclarationError::UnexpectedInputSlotForOperation {
                    operation: SeedHostOperationKind::UpdateHoldingPolicy,
                    slot: SeedHostInputSlot::ParameterSetDigest,
                });
            }
            if let Some(geom) = piece_geometry {
                let _ = geom
                    .decode_receipt(DecodePieceGeometryReceiptParams {
                        accepted_form: geom.form(),
                    })
                    .map_err(SeedHostDeclarationError::PieceGeometry)?;
            }
        }
        SeedHostObjectRole::Sidecar => {
            if piece_geometry.is_some() {
                return Err(SeedHostDeclarationError::UnexpectedInputSlotForOperation {
                    operation: SeedHostOperationKind::UpdateHoldingPolicy,
                    slot: SeedHostInputSlot::PieceGeometry,
                });
            }
        }
    }

    let expected_scope = expected_mutation_locator_scope(
        object_role,
        has_dep,
        parameter_set_digest.is_some(),
        SeedHostOperationKind::UpdateHoldingPolicy,
    )?;
    validate_locator_slice(locators, expected_scheme_id, expected_scope)
}

impl SeedHostUpdatePolicyRequest {
    /// Validates `UpdateHoldingPolicy` role, deployment exclusivity, geometry receipt, and locator alignment, preserving any single-use ticket on refusal.
    pub fn try_new(
        params: SeedHostUpdatePolicyRequestConstructorParams,
    ) -> SeedHostUpdatePolicyRequestTryNewReturn {
        if let Err(reason) = validate_update_policy_fields(&params) {
            return Err(SeedHostMoveRecoveryError::new(SeedHostMoveRecoveryParts {
                reason,
                unconsumed_ticket: params.single_use_ticket,
            }));
        }
        Ok(Self {
            object_role: params.object_role,
            target_root: params.target_root,
            deployment_id: params.deployment_id,
            parameter_set_digest: params.parameter_set_digest,
            piece_geometry: params.piece_geometry,
            holding_kind: params.holding_kind,
            seeding_directive: params.seeding_directive,
            locators: params.locators,
            single_use_ticket: params.single_use_ticket,
        })
    }

    /// Returns the target object role (`Ciphertext` or `Sidecar`).
    #[must_use]
    pub const fn object_role(&self) -> SeedHostObjectRole {
        self.object_role
    }

    /// Borrows the target Merkle root product.
    #[must_use]
    pub const fn target_root(&self) -> &MerkleRootProduct {
        &self.target_root
    }

    /// Borrows any multi-use `DeploymentId`.
    #[must_use]
    pub const fn deployment_id(&self) -> Option<&DeploymentId> {
        self.deployment_id.as_ref()
    }

    /// Borrows any `ParameterSetDigest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> Option<&ParameterSetDigest> {
        self.parameter_set_digest.as_ref()
    }

    /// Borrows any `PieceGeometryProduct`.
    #[must_use]
    pub const fn piece_geometry(&self) -> Option<&PieceGeometryProduct> {
        self.piece_geometry.as_ref()
    }

    /// Returns the updated holding retention reason.
    #[must_use]
    pub const fn holding_kind(&self) -> SeedHostHoldingKind {
        self.holding_kind
    }

    /// Returns the updated swarm seeding directive.
    #[must_use]
    pub const fn seeding_directive(&self) -> ObjectSeedingDirective {
        self.seeding_directive
    }

    /// Borrows the attached swarm locators.
    #[must_use]
    pub fn locators(&self) -> &[SwarmLocatorProduct] {
        &self.locators
    }

    /// Borrows any move-only public single-use stage ticket.
    #[must_use]
    pub const fn single_use_ticket(&self) -> Option<&SeedHostSingleUseTicket> {
        self.single_use_ticket.as_ref()
    }

    /// Extracts any move-only public single-use stage ticket by value.
    #[must_use]
    pub fn into_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        self.single_use_ticket
    }
}

impl SeedHostEvictVoluntaryRequest {
    /// Refuses `Plaintext` or `ClaimSet` forms in `target_root` (preserving `single_use_ticket` on refusal) and admits voluntary eviction requests.
    pub fn try_new(
        params: SeedHostEvictVoluntaryRequestConstructorParams,
    ) -> SeedHostEvictVoluntaryRequestTryNewReturn {
        if let Some(ref root) = params.target_root
            && let Err(reason) = SeedHostObjectRole::try_from_merkle_object_role(root.form().role())
        {
            return Err(SeedHostMoveRecoveryError::new(SeedHostMoveRecoveryParts {
                reason,
                unconsumed_ticket: params.single_use_ticket,
            }));
        }
        Ok(Self {
            target_root: params.target_root,
            single_use_ticket: params.single_use_ticket,
        })
    }

    /// Borrows any specific target voluntary holding root.
    #[must_use]
    pub const fn target_root(&self) -> Option<&MerkleRootProduct> {
        self.target_root.as_ref()
    }

    /// Borrows any move-only public single-use stage ticket.
    #[must_use]
    pub const fn single_use_ticket(&self) -> Option<&SeedHostSingleUseTicket> {
        self.single_use_ticket.as_ref()
    }

    /// Extracts any move-only public single-use stage ticket by value.
    #[must_use]
    pub fn into_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        self.single_use_ticket
    }
}
