//! Top-level `ICustodyPort::invoke` dispatch routing `Fresh` and `ResumeByKey` envelopes inside span `custody_keyring_invoke` for [`super`].

use custody_port::declaration::CustodyOperationKind;
use custody_port::error::{PreCustodyDisposition, PreCustodyRefusalDetail};
use custody_port::port::{
    CustodyCallFuture, CustodyFamilyInput, CustodyInvocationEnvelope, CustodyPortParams,
    CustodyPortPayload, ICustodyPort,
};
use tracing::Instrument;

use super::inner_calls::empty_unconsumed;
use super::interface::{KeyringCustodyAdapter, SettledCallOutcome};
use super::invoke_provision_store::{
    handle_provision_device_and_envelope_secrets, handle_provision_root_authority,
};
use super::invoke_read::handle_read_custodied_material;
use super::invoke_recovery_purge_read::{
    handle_purge_revoked_device_custody, handle_recover_root_from_holder_seed,
};
use super::invoke_store::{
    handle_persist_entitlement_envelope, handle_store_erased_rz_issuance_secret,
};
use super::invoke_upgrade::{
    handle_finalize_verified_upgrade, handle_verify_and_stage_in_place_upgrade,
};
use super::invoke_validation::{
    check_key_scope, compute_request_fingerprint, pre_custody_refusal,
    validate_fresh_input_and_receipts,
};
use super::telemetry::{emit_lapsed_lease_reclaimed_event, emit_success_event, invoke_span};

impl ICustodyPort for KeyringCustodyAdapter {
    fn invoke<'a>(
        &'a self,
        params: CustodyPortParams,
        payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        let plan = params.plan_params;
        let op = plan.operation_kind();
        let role = plan.device_role();
        let span = invoke_span(
            op,
            role,
            payload.envelope.is_resume_by_key(),
            payload.idempotency_key.scope_kind(),
        );
        Box::pin(
            async move {
                let checked = check_key_scope(params, payload)?;
                let key = checked.idempotency_key;
                match checked.envelope {
                    CustodyInvocationEnvelope::ResumeByKey => {
                        let settled = {
                            let guard = match self.state.lock() {
                                Ok(g) => g,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                            guard.settled_calls.get(&key).cloned()
                        };
                        match settled {
                            Some(rec) if rec.operation_kind == op => match rec.outcome {
                                SettledCallOutcome::Committed(out) => {
                                    emit_lapsed_lease_reclaimed_event(
                                        op,
                                        self.settings.lease_ttl_millis(),
                                    );
                                    emit_success_event(op, role);
                                    Ok(out.into_family_output())
                                }
                            },
                            _ => Err(pre_custody_refusal(
                                op,
                                PreCustodyDisposition::ValueRefusal,
                                PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
                                empty_unconsumed(),
                            )),
                        }
                    }
                    CustodyInvocationEnvelope::Fresh(input) => {
                        if let Err(detail) =
                            validate_fresh_input_and_receipts(self, plan, key, &input)
                        {
                            return Err(pre_custody_refusal(
                                op,
                                PreCustodyDisposition::ValueRefusal,
                                *detail,
                                input.into_unconsumed_inputs(),
                            ));
                        }
                        if op == CustodyOperationKind::ReadCustodiedMaterial {
                            let CustodyFamilyInput::ReadCustodiedMaterial(req) = *input else {
                                return Err(pre_custody_refusal(
                                    op,
                                    PreCustodyDisposition::ValueRefusal,
                                    PreCustodyRefusalDetail::ReceiptFormRefusal {
                                        refused_slot:
                                            custody_port::error::CustodyRefusedSlot::Input(
                                                custody_port::declaration::CustodyInputSlot::BlobHeader,
                                            ),
                                        operation_kind: op,
                                    },
                                    empty_unconsumed(),
                                ));
                            };
                            let out = handle_read_custodied_material(self, plan, key, req).await?;
                            emit_success_event(op, role);
                            return Ok(out);
                        }

                        let fingerprint = compute_request_fingerprint(self, op, key, &input)?;
                        let prior = {
                            let guard = match self.state.lock() {
                                Ok(g) => g,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                            guard.settled_calls.get(&key).cloned()
                        };
                        if let Some(rec) = prior {
                            if rec.operation_kind != op || rec.fingerprint != fingerprint {
                                return Err(pre_custody_refusal(
                                    op,
                                    PreCustodyDisposition::ValueRefusal,
                                    PreCustodyRefusalDetail::KeyPayloadMismatch {
                                        key: Box::new(key),
                                        recorded_fingerprint: rec.fingerprint,
                                        presented_fingerprint: fingerprint,
                                    },
                                    input.into_unconsumed_inputs(),
                                ));
                            }
                            return match rec.outcome {
                                SettledCallOutcome::Committed(out) => {
                                    emit_success_event(op, role);
                                    Ok(out.into_family_output())
                                }
                            };
                        }

                        let output = match *input {
                            CustodyFamilyInput::ProvisionRootAuthority(req) => {
                                handle_provision_root_authority(self, plan, key, fingerprint, req)
                                    .await?
                            }
                            CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
                                handle_provision_device_and_envelope_secrets(
                                    self,
                                    plan,
                                    key,
                                    fingerprint,
                                    req,
                                )
                                .await?
                            }
                            CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
                                handle_store_erased_rz_issuance_secret(
                                    self,
                                    plan,
                                    key,
                                    fingerprint,
                                    req,
                                )
                                .await?
                            }
                            CustodyFamilyInput::PersistEntitlementEnvelope(req) => {
                                handle_persist_entitlement_envelope(
                                    self,
                                    plan,
                                    key,
                                    fingerprint,
                                    req,
                                )
                                .await?
                            }
                            CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req) => {
                                handle_verify_and_stage_in_place_upgrade(
                                    self,
                                    plan,
                                    key,
                                    fingerprint,
                                    req,
                                )
                                .await?
                            }
                            CustodyFamilyInput::FinalizeVerifiedUpgrade(req) => {
                                handle_finalize_verified_upgrade(self, plan, key, fingerprint, req)?
                            }
                            CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
                                handle_recover_root_from_holder_seed(
                                    self,
                                    plan,
                                    key,
                                    fingerprint,
                                    req,
                                )
                                .await?
                            }
                            CustodyFamilyInput::PurgeRevokedDeviceCustody(req) => {
                                handle_purge_revoked_device_custody(
                                    self,
                                    plan,
                                    key,
                                    fingerprint,
                                    req,
                                )?
                            }
                            CustodyFamilyInput::ReadCustodiedMaterial(req) => {
                                handle_read_custodied_material(self, plan, key, req).await?
                            }
                        };
                        emit_success_event(op, role);
                        Ok(output)
                    }
                }
            }
            .instrument(span),
        )
    }
}
