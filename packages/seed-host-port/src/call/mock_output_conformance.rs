//! Receipt-decoder output conformance verifier against `accept_seed_host` from [`crate::acceptance`] and `SeedHostOutputForm` from [`crate::declaration`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleRootParams, MerkleCustodyChallengeProduct,
    MerkleRootForm,
};
use protocol_products::piece_geometry::DecodePieceGeometryReceiptParams;
use protocol_products::swarm_locators::{DecodeSwarmLocatorParams, SwarmLocatorForm};

use crate::declaration::{
    MAX_ARCHIVE_HOLDING_RECORDS, MAX_EVICTED_ROOTS_PER_CALL, MAX_OBJECT_SWARM_LOCATORS,
    SeedHostCustodyState, SeedHostHoldingRecord, SeedHostOperationKind, SeedHostOutput,
    SeedHostOutputForm, SeedHostOutputPayload, SeedHostOutputSlot, SeedHostQuotaMode,
};

use super::interface::{
    SeedHostContractCheckKind, SeedHostContractEntryMode, SeedHostContractError,
};

fn verify_holding_record_decoders(
    entry_mode: SeedHostContractEntryMode,
    check_kind: SeedHostContractCheckKind,
    operation: SeedHostOperationKind,
    holding: &SeedHostHoldingRecord,
    expected_root_form: Option<MerkleRootForm>,
    expected_locator_form: Option<SwarmLocatorForm>,
) -> Result<(), SeedHostContractError> {
    let mismatch = |detail: &str| SeedHostContractError::OutputConformanceMismatch {
        entry_mode,
        check_kind,
        operation,
        detail: String::from(detail),
    };
    let root_form = expected_root_form.unwrap_or_else(|| holding.object_root().form());
    if holding.object_root().form() != root_form {
        return Err(mismatch(
            "holding object_root form disagreed with emitted_root_form",
        ));
    }
    let _ = holding
        .object_root()
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: root_form,
        })
        .map_err(|_| mismatch("holding object_root failed MerkleRootProduct::decode_receipt"))?;

    if let Some(dep) = holding.deployment_id() {
        let _ = dep
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep.form_descriptor(),
            })
            .map_err(|_| mismatch("holding deployment_id failed DeploymentId::decode_receipt"))?;
    }
    if let Some(psd) = holding.parameter_set_digest() {
        let _ = psd
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: psd.form_descriptor(),
            })
            .map_err(|_| {
                mismatch("holding parameter_set_digest failed ParameterSetDigest::decode_receipt")
            })?;
    }
    if let Some(geom) = holding.piece_geometry() {
        let decoded_geom = geom
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: geom.form(),
            })
            .map_err(|_| {
                mismatch("holding piece_geometry failed PieceGeometryProduct::decode_receipt")
            })?;
        if decoded_geom.geometry.addressable_extent().total_bytes()
            != u128::from(holding.total_byte_length())
        {
            return Err(mismatch(
                "holding piece_geometry total_bytes disagreed with holding total_byte_length",
            ));
        }
    }
    if holding.locators().len() > MAX_OBJECT_SWARM_LOCATORS {
        return Err(mismatch(
            "holding locators exceeded MAX_OBJECT_SWARM_LOCATORS",
        ));
    }
    for loc in holding.locators() {
        let accepted_loc_form = expected_locator_form.unwrap_or_else(|| loc.form());
        if loc.form() != accepted_loc_form {
            return Err(mismatch(
                "holding locator form disagreed with emitted_locator_form",
            ));
        }
        let _ = loc
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: accepted_loc_form,
            })
            .map_err(|_| mismatch("holding locator failed SwarmLocatorProduct::decode_receipt"))?;
    }
    Ok(())
}

pub(super) struct OutputConformanceCheckParams<'a> {
    pub(super) entry_mode: SeedHostContractEntryMode,
    pub(super) check_kind: SeedHostContractCheckKind,
    pub(super) output_form: &'a SeedHostOutputForm,
    pub(super) output: &'a SeedHostOutput,
    pub(super) expected_challenge_request: Option<&'a MerkleCustodyChallengeProduct>,
    pub(super) expected_ticket_form: Option<SingleUseFormDescriptor>,
}

pub(super) fn verify_output_conformance(
    params: OutputConformanceCheckParams<'_>,
) -> Result<(), SeedHostContractError> {
    let entry_mode = params.entry_mode;
    let check_kind = params.check_kind;
    let output_form = params.output_form;
    let output = params.output;
    let operation = output_form.operation();
    let mismatch = |detail: &str| SeedHostContractError::OutputConformanceMismatch {
        entry_mode,
        check_kind,
        operation,
        detail: String::from(detail),
    };

    if output.operation_kind() != operation {
        return Err(mismatch(
            "output operation_kind disagreed with computed SeedHostOutputForm",
        ));
    }

    let cap = output.capacity_snapshot();
    if cap.obligated_bytes().checked_add(cap.voluntary_bytes()) != Some(cap.total_held_bytes()) {
        return Err(mismatch(
            "capacity_snapshot obligated_bytes + voluntary_bytes disagreed with total_held_bytes",
        ));
    }
    if cap.capacity_quota().mode() == SeedHostQuotaMode::BoundedBytes
        && let Some(limit) = cap.capacity_quota().max_bytes()
        && cap.total_held_bytes() > limit
    {
        return Err(mismatch(
            "capacity_snapshot total_held_bytes exceeded BoundedBytes quota ceiling",
        ));
    }

    for edge in output_form.inherited_slots() {
        let populated = match edge.output_slot {
            SeedHostOutputSlot::Root => output_form.emitted_root_form().is_some(),
            SeedHostOutputSlot::DeploymentId => output_form.emitted_deployment_id_form().is_some(),
            SeedHostOutputSlot::Locator => output_form.emitted_locator_form().is_some(),
            SeedHostOutputSlot::AuditPacket => output_form.emitted_audit_packet_form().is_some(),
        };
        if !populated {
            return Err(mismatch(
                "inherited_slots referenced unpopulated output slot",
            ));
        }
    }

    match output.payload() {
        SeedHostOutputPayload::CustodyPinned {
            holding,
            commit_receipt,
        } => {
            let is_prov = holding.custody_state() == SeedHostCustodyState::Provisional;
            if is_prov != output_form.provisional_on_return() {
                return Err(mismatch(
                    "CustodyPinned custody_state disagreed with provisional_on_return",
                ));
            }
            if let Some(expected_tf) = params.expected_ticket_form
                && commit_receipt.map(|r| r.form_descriptor) != Some(expected_tf)
            {
                return Err(mismatch(
                    "CustodyPinned commit_receipt form_descriptor disagreed with handed ticket",
                ));
            }
            verify_holding_record_decoders(
                entry_mode,
                check_kind,
                operation,
                holding,
                output_form.emitted_root_form(),
                output_form.emitted_locator_form(),
            )
        }
        SeedHostOutputPayload::CustodyFinalized { holding } => {
            if holding.custody_state() == SeedHostCustodyState::Provisional {
                return Err(mismatch("CustodyFinalized remained in Provisional state"));
            }
            verify_holding_record_decoders(
                entry_mode,
                check_kind,
                operation,
                holding,
                output_form.emitted_root_form(),
                output_form.emitted_locator_form(),
            )
        }
        SeedHostOutputPayload::CustodyCompensated {
            compensated_root, ..
        } => {
            let accepted = output_form
                .emitted_root_form()
                .unwrap_or_else(|| compensated_root.form());
            let _ = compensated_root
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: accepted,
                })
                .map_err(|_| {
                    mismatch("CustodyCompensated root failed MerkleRootProduct::decode_receipt")
                })?;
            Ok(())
        }
        SeedHostOutputPayload::HoldingPolicyUpdated {
            holding,
            commit_receipt,
        } => {
            let is_prov = holding.custody_state() == SeedHostCustodyState::Provisional;
            if is_prov != output_form.provisional_on_return() {
                return Err(mismatch(
                    "HoldingPolicyUpdated custody_state disagreed with provisional_on_return",
                ));
            }
            if let Some(expected_tf) = params.expected_ticket_form
                && commit_receipt.map(|r| r.form_descriptor) != Some(expected_tf)
            {
                return Err(mismatch(
                    "HoldingPolicyUpdated commit_receipt disagreed with handed ticket",
                ));
            }
            verify_holding_record_decoders(
                entry_mode,
                check_kind,
                operation,
                holding,
                output_form.emitted_root_form(),
                output_form.emitted_locator_form(),
            )
        }
        SeedHostOutputPayload::VoluntaryEvicted {
            evicted_voluntary_roots,
            ..
        } => {
            if evicted_voluntary_roots.len() > MAX_EVICTED_ROOTS_PER_CALL {
                return Err(mismatch(
                    "VoluntaryEvicted exceeded MAX_EVICTED_ROOTS_PER_CALL",
                ));
            }
            for root in evicted_voluntary_roots {
                let _ = root
                    .decode_receipt(DecodeMerkleRootParams {
                        accepted_form: root.form(),
                    })
                    .map_err(|_| {
                        mismatch("evicted root failed MerkleRootProduct::decode_receipt")
                    })?;
            }
            Ok(())
        }
        SeedHostOutputPayload::CustodyChallengeVerified {
            holding,
            audit_packet,
        } => {
            if holding.audit_status().is_none() {
                return Err(mismatch("CustodyChallengeVerified omitted audit_status"));
            }
            verify_holding_record_decoders(
                entry_mode,
                check_kind,
                operation,
                holding,
                output_form.emitted_root_form(),
                output_form.emitted_locator_form(),
            )?;
            let Some(expected_audit_form) = output_form.emitted_audit_packet_form() else {
                return Err(mismatch(
                    "SeedHostOutputForm omitted emitted_audit_packet_form",
                ));
            };
            let _ = audit_packet
                .decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form: expected_audit_form,
                    expected_request: params.expected_challenge_request,
                })
                .map_err(|_| {
                    mismatch(
                        "audit_packet failed relational MerkleCustodyChallengeProduct::decode_receipt",
                    )
                })?;
            Ok(())
        }
        SeedHostOutputPayload::ArchiveSnapshot { holdings } => {
            if holdings.len() > MAX_ARCHIVE_HOLDING_RECORDS {
                return Err(mismatch(
                    "ArchiveSnapshot exceeded MAX_ARCHIVE_HOLDING_RECORDS",
                ));
            }
            for holding in holdings {
                if !holding.custody_state().is_visible_in_archive() {
                    return Err(mismatch("ArchiveSnapshot exposed hidden holding state"));
                }
                verify_holding_record_decoders(
                    entry_mode, check_kind, operation, holding, None, None,
                )?;
            }
            Ok(())
        }
    }
}
