//! `#[cfg(any(test, feature = "test-support"))]` claim-lineage output receipt-decoder and handover secret-hygiene verification for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseScope,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductReceiptParams,
    ParameterSetProductReceiptParams,
};
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::merkle_commitment::{DecodeMerkleRootParams, MerkleObjectRole};

use crate::acceptance::{DeliveryStageOutputForms, DeliveryStageOutputSlotForm};
use crate::declaration::{ClaimLineageForm, ClaimLineageMode, DeliveryStageOutputSlot};
use crate::port::{ClaimLineageOutput, DeliveryStageOutput};

use super::contract_output_check::{
    DeliveryBundleCheck, ExpectedReceiptSlot, check_commit_receipts, check_outcome_envelope,
    check_verified_delivery_bundle,
};
use super::contract_recovery::{build_secret_leak_needles, text_contains_secret_leak};
use super::interface_contract::DeliveryStageOutputDefect;

pub(super) fn verify_claim_lineage_output(
    claim_form: ClaimLineageForm,
    expected_record_version: SettlementOutcomeRecordVersion,
    admitted_output_forms: Option<&DeliveryStageOutputForms>,
    full_output: &DeliveryStageOutput,
    claim_out: &ClaimLineageOutput,
) -> Result<(), DeliveryStageOutputDefect> {
    match (claim_form.lineage_mode(), claim_out) {
        (ClaimLineageMode::SidecarAddition, ClaimLineageOutput::SidecarAddition(out)) => {
            let expected_root_form = match admitted_output_forms.and_then(|forms| {
                forms
                    .output_slots
                    .get(&DeliveryStageOutputSlot::ClaimSidecarRoot)
            }) {
                Some(DeliveryStageOutputSlotForm::ClaimSidecarRoot(form)) => *form,
                Some(
                    DeliveryStageOutputSlotForm::DeliveredEnvelope(_)
                    | DeliveryStageOutputSlotForm::DeliveryStatement(_)
                    | DeliveryStageOutputSlotForm::DeliveryProof(_)
                    | DeliveryStageOutputSlotForm::SettledInterval(_)
                    | DeliveryStageOutputSlotForm::SettledPaymentAsset(_)
                    | DeliveryStageOutputSlotForm::HandedOverIssuanceSecret { .. }
                    | DeliveryStageOutputSlotForm::RetiredParameterSet(_),
                )
                | None => {
                    let form = out.claim_sidecar_root.form();
                    if form.role() != MerkleObjectRole::Sidecar
                        || form.scheme_id() != Some(claim_form.sidecar_commitment_scheme())
                    {
                        return Err(DeliveryStageOutputDefect::SidecarRootReceiptInvalid);
                    }
                    form
                }
            };
            out.claim_sidecar_root
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: expected_root_form,
                })
                .map_err(|_| DeliveryStageOutputDefect::SidecarRootReceiptInvalid)?;
            check_commit_receipts(
                &out.single_use_commit_receipts,
                &[
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        allow_output_emission: false,
                    },
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                        allow_output_emission: false,
                    },
                ],
            )?;
            check_outcome_envelope(&out.outcome_envelope, expected_record_version, false)
        }
        (
            ClaimLineageMode::IssuanceSecretHandover,
            ClaimLineageOutput::IssuanceSecretHandover(out),
        ) => {
            let expected_secret_form = IssuanceSecretFormDescriptor::from_credential_form(
                claim_form.source_parameter_set_form().credential_form(),
            );
            out.handed_over_issuance_secret
                .decode_receipt(IssuanceSecretProductReceiptParams {
                    accepted_form: expected_secret_form,
                })
                .map_err(|_| DeliveryStageOutputDefect::HandedOverSecretReceiptInvalid)?;
            check_commit_receipts(
                &out.single_use_commit_receipts,
                &[
                    ExpectedReceiptSlot::Secret {
                        scope: SingleUseScope::AssetScope,
                        material_kind: SecretMaterialKind::IssuanceSecret,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Secret {
                        scope: SingleUseScope::AssetScope,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        allow_output_emission: false,
                    },
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                        allow_output_emission: false,
                    },
                ],
            )?;
            check_outcome_envelope(&out.outcome_envelope, expected_record_version, true)?;
            if let Ok(raw_bytes) = out.handed_over_issuance_secret.expose_for_custody() {
                let needles = build_secret_leak_needles(raw_bytes);
                let rendered = format!("{full_output:?}");
                if text_contains_secret_leak(&rendered, &needles) {
                    return Err(DeliveryStageOutputDefect::DiagnosticSecretLeak);
                }
            }
            Ok(())
        }
        (ClaimLineageMode::VoluntaryReplacement, ClaimLineageOutput::VoluntaryReplacement(out)) => {
            let Some(stmt_form) = claim_form.replacement_statement_form() else {
                return Err(DeliveryStageOutputDefect::StatementReceiptInvalid);
            };
            check_verified_delivery_bundle(DeliveryBundleCheck {
                envelope: &out.delivered_envelope,
                expected_envelope_form: stmt_form.envelope_form(),
                statement: &out.delivery_statement,
                expected_statement_form: stmt_form,
                proof: &out.delivery_proof,
                expected_proof_form: stmt_form.expected_proof_form(),
                interval: &out.settled_interval,
                expected_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                pq_anchor: &out.recipient_pq_anchor,
            })?;
            let scope = claim_form
                .claimant_parameter_set_form()
                .identity_scope()
                .to_single_use_scope();
            check_commit_receipts(
                &out.single_use_commit_receipts,
                &[
                    ExpectedReceiptSlot::Secret {
                        scope,
                        material_kind: SecretMaterialKind::IssuanceSecret,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Secret {
                        scope,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Secret {
                        scope,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                        commit_mode: SingleUseCommitMode::DurableStoreCustody,
                    },
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        allow_output_emission: false,
                    },
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                        allow_output_emission: false,
                    },
                ],
            )?;
            check_outcome_envelope(&out.outcome_envelope, expected_record_version, false)
        }
        (
            ClaimLineageMode::ParameterSetRetirement,
            ClaimLineageOutput::ParameterSetRetirement(out),
        ) => {
            out.retired_parameter_set
                .decode_receipt(ParameterSetProductReceiptParams {
                    accepted_form: claim_form.source_parameter_set_form(),
                })
                .map_err(|_| DeliveryStageOutputDefect::RetiredParameterSetReceiptInvalid)?;
            check_commit_receipts(
                &out.single_use_commit_receipts,
                &[
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::SignedIntent,
                        allow_output_emission: false,
                    },
                    ExpectedReceiptSlot::Public {
                        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                        allow_output_emission: false,
                    },
                ],
            )?;
            check_outcome_envelope(&out.outcome_envelope, expected_record_version, false)
        }
        (
            ClaimLineageMode::SidecarAddition,
            ClaimLineageOutput::IssuanceSecretHandover(_)
            | ClaimLineageOutput::VoluntaryReplacement(_)
            | ClaimLineageOutput::ParameterSetRetirement(_),
        )
        | (
            ClaimLineageMode::IssuanceSecretHandover,
            ClaimLineageOutput::SidecarAddition(_)
            | ClaimLineageOutput::VoluntaryReplacement(_)
            | ClaimLineageOutput::ParameterSetRetirement(_),
        )
        | (
            ClaimLineageMode::VoluntaryReplacement,
            ClaimLineageOutput::SidecarAddition(_)
            | ClaimLineageOutput::IssuanceSecretHandover(_)
            | ClaimLineageOutput::ParameterSetRetirement(_),
        )
        | (
            ClaimLineageMode::ParameterSetRetirement,
            ClaimLineageOutput::SidecarAddition(_)
            | ClaimLineageOutput::IssuanceSecretHandover(_)
            | ClaimLineageOutput::VoluntaryReplacement(_),
        ) => Err(DeliveryStageOutputDefect::OutputArmMismatch),
    }
}
