//! Post-invoke [`crate::declaration::SeedHostOutput`] form, custody-state, monotonic-retention, scope, and `protocol-products` receipt conformance verifier for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::DecodeMerkleRootParams;
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::declaration::{
    SeedHostAuthorityScope, SeedHostCustodyState, SeedHostHoldingRecord, SeedHostIdentifier,
    SeedHostObjectRole, SeedHostOutput, SeedHostOutputForm, SeedHostOutputPayload,
    SeedHostOutputSlot, SeedHostPlanParams,
};
use crate::error::SeedHostBoundaryError;
use crate::port::SeedHostLeaseContext;

use super::interface::{SeedHostReconcileOutputViolation, SeedHostReconcileOutputViolationKind};

pub(super) struct OutputConformanceParams<'a> {
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) member_id: SeedHostIdentifier,
    pub(super) lease_context: SeedHostLeaseContext,
    pub(super) authority_scope: &'a SeedHostAuthorityScope,
    pub(super) plan_params: &'a SeedHostPlanParams,
    pub(super) expected_output_form: &'a SeedHostOutputForm,
}

pub(super) type OutputConformanceReturn = Result<(), Box<SeedHostReconcileOutputViolation>>;

fn violation(
    params: &OutputConformanceParams<'_>,
    violation_kind: SeedHostReconcileOutputViolationKind,
    slot: Option<SeedHostOutputSlot>,
    boundary_source: Option<SeedHostBoundaryError>,
) -> Box<SeedHostReconcileOutputViolation> {
    Box::new(SeedHostReconcileOutputViolation {
        stage_key: params.stage_key,
        member_id: params.member_id,
        lease_context: params.lease_context,
        expected_output_form: params.expected_output_form.clone(),
        violation_kind,
        slot,
        boundary_source,
    })
}

fn verify_holding_common(
    params: &OutputConformanceParams<'_>,
    holding: &SeedHostHoldingRecord,
    strict_optional_slots: bool,
) -> OutputConformanceReturn {
    let expected = params.expected_output_form;

    let is_provisional = holding.custody_state() == SeedHostCustodyState::Provisional;
    if is_provisional != expected.provisional_on_return() {
        return Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::ProvisionalCustodyStateMismatch,
            None,
            None,
        ));
    }

    if let Some(expected_holding_kind) = expected.effective_holding_kind()
        && holding.holding_kind() != expected_holding_kind.merge_retention(holding.holding_kind())
    {
        return Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::EffectiveHoldingKindMismatch,
            None,
            None,
        ));
    }

    let Some(expected_root_form) = expected.emitted_root_form() else {
        return Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::UnexpectedPopulatedOutputSlot,
            Some(SeedHostOutputSlot::Root),
            None,
        ));
    };
    if holding.object_root().form() != expected_root_form {
        return Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::OutputFormDescriptorMismatch,
            Some(SeedHostOutputSlot::Root),
            None,
        ));
    }
    if let Err(err) = holding
        .object_root()
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: expected_root_form,
        })
    {
        return Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
            Some(SeedHostOutputSlot::Root),
            Some(SeedHostBoundaryError::MerkleCommitment(err)),
        ));
    }

    match (
        expected.emitted_deployment_id_form(),
        holding.deployment_id(),
    ) {
        (Some(_), None) => {
            return Err(violation(
                params,
                SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot,
                Some(SeedHostOutputSlot::DeploymentId),
                None,
            ));
        }
        (None, Some(_)) if strict_optional_slots => {
            return Err(violation(
                params,
                SeedHostReconcileOutputViolationKind::UnexpectedPopulatedOutputSlot,
                Some(SeedHostOutputSlot::DeploymentId),
                None,
            ));
        }
        (None, Some(dep)) => {
            if let Err(err) = dep.decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep.form_descriptor(),
            }) {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
                    Some(SeedHostOutputSlot::DeploymentId),
                    Some(SeedHostBoundaryError::DeploymentIdentity(err)),
                ));
            }
        }
        (Some(expected_dep_form), Some(dep)) => {
            if dep.form_descriptor() != expected_dep_form {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::OutputFormDescriptorMismatch,
                    Some(SeedHostOutputSlot::DeploymentId),
                    None,
                ));
            }
            if let Err(err) = dep.decode_receipt(DeploymentIdReceiptParams {
                accepted_form: expected_dep_form,
            }) {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
                    Some(SeedHostOutputSlot::DeploymentId),
                    Some(SeedHostBoundaryError::DeploymentIdentity(err)),
                ));
            }
        }
        (None, None) => {}
    }

    if let Some(psd) = holding.parameter_set_digest()
        && let Err(err) = psd.decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: psd.form_descriptor(),
        })
    {
        return Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
            None,
            Some(SeedHostBoundaryError::DeploymentIdentity(err)),
        ));
    }

    if let Some(geom) = holding.piece_geometry()
        && let Err(err) = geom.decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: geom.form(),
        })
    {
        return Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
            None,
            Some(SeedHostBoundaryError::PieceGeometry(err)),
        ));
    }

    match (expected.emitted_locator_form(), holding.locators()) {
        (Some(expected_loc_form), locators) => {
            if locators.is_empty() {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot,
                    Some(SeedHostOutputSlot::Locator),
                    None,
                ));
            }
            for loc in locators {
                if loc.form() != expected_loc_form {
                    return Err(violation(
                        params,
                        SeedHostReconcileOutputViolationKind::OutputFormDescriptorMismatch,
                        Some(SeedHostOutputSlot::Locator),
                        None,
                    ));
                }
                if let Err(err) = loc.decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: expected_loc_form,
                }) {
                    return Err(violation(
                        params,
                        SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
                        Some(SeedHostOutputSlot::Locator),
                        Some(SeedHostBoundaryError::SwarmLocators(err)),
                    ));
                }
            }
        }
        (None, locators) if strict_optional_slots => {
            if !locators.is_empty() {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::UnexpectedPopulatedOutputSlot,
                    Some(SeedHostOutputSlot::Locator),
                    None,
                ));
            }
        }
        (None, locators) => {
            for loc in locators {
                if let Err(err) = loc.decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: loc.form(),
                }) {
                    return Err(violation(
                        params,
                        SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
                        Some(SeedHostOutputSlot::Locator),
                        Some(SeedHostBoundaryError::SwarmLocators(err)),
                    ));
                }
            }
        }
    }

    Ok(())
}

pub(super) fn verify_reconciled_output_conformance(
    params: &OutputConformanceParams<'_>,
    output: &SeedHostOutput,
) -> OutputConformanceReturn {
    let expected = params.expected_output_form;
    if output.operation_kind() != expected.operation() {
        return Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::OperationMismatch,
            None,
            None,
        ));
    }
    if expected.emitted_audit_packet_form().is_some() {
        return Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot,
            Some(SeedHostOutputSlot::AuditPacket),
            None,
        ));
    }

    match output.payload() {
        SeedHostOutputPayload::CustodyPinned { holding, .. }
        | SeedHostOutputPayload::HoldingPolicyUpdated { holding, .. } => {
            verify_holding_common(params, holding, true)
        }
        SeedHostOutputPayload::CustodyFinalized { holding } => {
            verify_holding_common(params, holding, false)
        }
        SeedHostOutputPayload::CustodyCompensated {
            compensated_root, ..
        } => {
            let Some(expected_root_form) = expected.emitted_root_form() else {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::UnexpectedPopulatedOutputSlot,
                    Some(SeedHostOutputSlot::Root),
                    None,
                ));
            };
            if compensated_root.form() != expected_root_form {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::OutputFormDescriptorMismatch,
                    Some(SeedHostOutputSlot::Root),
                    None,
                ));
            }
            if let Err(err) = compensated_root.decode_receipt(DecodeMerkleRootParams {
                accepted_form: expected_root_form,
            }) {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
                    Some(SeedHostOutputSlot::Root),
                    Some(SeedHostBoundaryError::MerkleCommitment(err)),
                ));
            }
            if expected.emitted_deployment_id_form().is_some() {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot,
                    Some(SeedHostOutputSlot::DeploymentId),
                    None,
                ));
            }
            if expected.emitted_locator_form().is_some() {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot,
                    Some(SeedHostOutputSlot::Locator),
                    None,
                ));
            }
            Ok(())
        }
        SeedHostOutputPayload::VoluntaryEvicted {
            evicted_voluntary_roots,
            ..
        } => {
            if expected.emitted_deployment_id_form().is_some() {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot,
                    Some(SeedHostOutputSlot::DeploymentId),
                    None,
                ));
            }
            if expected.emitted_locator_form().is_some() {
                return Err(violation(
                    params,
                    SeedHostReconcileOutputViolationKind::MissingExpectedOutputSlot,
                    Some(SeedHostOutputSlot::Locator),
                    None,
                ));
            }
            for root in evicted_voluntary_roots {
                let Ok(root_role) =
                    SeedHostObjectRole::try_from_merkle_object_role(root.form().role())
                else {
                    return Err(violation(
                        params,
                        SeedHostReconcileOutputViolationKind::EvictedRootRoleOutsideScope,
                        Some(SeedHostOutputSlot::Root),
                        None,
                    ));
                };
                if !params
                    .authority_scope
                    .admitted_object_roles()
                    .contains(&root_role)
                    || params
                        .plan_params
                        .object_role()
                        .is_some_and(|expected_role| root_role != expected_role)
                {
                    return Err(violation(
                        params,
                        SeedHostReconcileOutputViolationKind::EvictedRootRoleOutsideScope,
                        Some(SeedHostOutputSlot::Root),
                        None,
                    ));
                }
                let accepted_form = match expected.emitted_root_form() {
                    Some(expected_root_form) => {
                        if root.form() != expected_root_form {
                            return Err(violation(
                                params,
                                SeedHostReconcileOutputViolationKind::OutputFormDescriptorMismatch,
                                Some(SeedHostOutputSlot::Root),
                                None,
                            ));
                        }
                        expected_root_form
                    }
                    None => {
                        if root.form().scheme_id()
                            != Some(params.plan_params.commitment_scheme_id())
                            || root.form().codec_kind() != params.plan_params.merkle_codec_kind()
                        {
                            return Err(violation(
                                params,
                                SeedHostReconcileOutputViolationKind::OutputFormDescriptorMismatch,
                                Some(SeedHostOutputSlot::Root),
                                None,
                            ));
                        }
                        root.form()
                    }
                };
                if let Err(err) = root.decode_receipt(DecodeMerkleRootParams { accepted_form }) {
                    return Err(violation(
                        params,
                        SeedHostReconcileOutputViolationKind::ProductReceiptDecodeFailed,
                        Some(SeedHostOutputSlot::Root),
                        Some(SeedHostBoundaryError::MerkleCommitment(err)),
                    ));
                }
            }
            Ok(())
        }
        SeedHostOutputPayload::CustodyChallengeVerified { .. }
        | SeedHostOutputPayload::ArchiveSnapshot { .. } => Err(violation(
            params,
            SeedHostReconcileOutputViolationKind::OperationMismatch,
            None,
            None,
        )),
    }
}
