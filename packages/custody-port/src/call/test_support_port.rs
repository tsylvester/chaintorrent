//! Test-only future polling helper and configurable `ICustodyPort` test harness for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use protocol_products::credential_forms::IssuanceSecretProductReceiptParams;
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, EntitlementIdReceiptParams, IntervalIndexReceiptParams,
    ParameterSetDigestReceiptParams, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductReceiptParams, EnvelopePublicKeyProductReceiptParams,
    EnvelopeSecretKeyProductReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    CustodyDerivationBranch, CustodyIdentifier, CustodyInputSlot, CustodyRecordKind,
};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyFailedCapability,
    CustodyRecoveryAction, CustodyRefusedSlot, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet, PreCustodyDisposition,
    PreCustodyRefusalDetail, SampleCustodyMemberErrorOverrides, build_sample_custody_member_error,
};
use crate::port::{
    CustodyCallFuture, CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    CustodyPortParams, CustodyPortPayload, CustodyReadQuery, ICustodyPort,
    PurgeRevokedDeviceCustodyResponse,
};

use super::contract_traits::{extract_envelope_digest, extract_issuance_digest};
use super::test_support_port_reads::build_conforming_resume_output;
use super::test_support_port_responses::{build_conforming_fresh_output, make_header};

/// Polls a ready boxed future synchronously inside unit tests without spawning a runtime.
pub(super) fn poll_ready<F: Future + Unpin>(mut fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let ready = match std::pin::Pin::new(&mut fut).poll(&mut cx) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    };
    ready.expect("test custody future must resolve synchronously")
}

/// Configurable behavior mode for [`ConfigurableTestCustodyPort`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestPortMode {
    /// Decodes every product input, verifies cross-slot digests, and emits conforming responses.
    Conforming,
    /// Returns an opaque [`crate::error::SampleCustodyMemberError`] with `PreEffectFailure` and intact unconsumed inputs.
    OpaquePreEffectMemberError { generation: u64 },
    /// Returns a malformed output (wrong operation variant) so `project_output_form` rejects it.
    MalformedWrongOutputVariant,
    /// Returns a well-formed output whose `principal_id_form` disagrees with `accept_custody`'s computed form.
    MismatchedOutputPrincipalForm,
    /// On `ProvisionRootAuthority`, returns a `CustodyBlobHeader` with mismatched `blob_version` / wrong role.
    EmitMismatchedHeaderRole,
    /// On `ProvisionRootAuthority`, returns a malformed `PrincipalId` encoding under an accepted form descriptor.
    EmitMalformedPrincipalId,
    /// On `PersistEntitlementEnvelope`, skips receipt decoding and returns `Ok` even on malformed encodings.
    AcceptMalformedEnvelope,
    /// On malformed inputs, returns `PreEffectFailure` instead of `ValueRefusal`.
    WrongDispositionOnMalformed,
    /// On malformed inputs, returns `ValueRefusal` but drops all unconsumed wrappers.
    DropUnconsumedOnValueRefusal,
}

/// Thread-safe configurable [`ICustodyPort`] test harness recording invocation counts.
pub(super) struct ConfigurableTestCustodyPort {
    mode: TestPortMode,
    invoke_count: Mutex<u32>,
}

impl ConfigurableTestCustodyPort {
    pub(super) fn new(mode: TestPortMode) -> Self {
        Self {
            mode,
            invoke_count: Mutex::new(0_u32),
        }
    }

    pub(super) fn invoke_count(&self) -> u32 {
        *self
            .invoke_count
            .lock()
            .expect("test invoke_count mutex is unpoisoned")
    }
}

pub(super) fn check_inputs_decodable(
    input: &CustodyFamilyInput,
    mode: TestPortMode,
) -> Result<(), Box<PreCustodyRefusalDetail>> {
    let op = input.operation_kind();
    let receipt_err = |slot| {
        Box::new(PreCustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(slot),
            operation_kind: op,
        })
    };
    match input {
        CustodyFamilyInput::ProvisionRootAuthority(req) => {
            req.holder_seed
                .expose_for_custody()
                .map_err(|_| receipt_err(CustodyInputSlot::HolderSeedMaterial))?;
            for secret in [
                req.identity_signing_secret.as_ref(),
                req.pq_anchor_secret.as_ref(),
                req.publisher_derivation_seed.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                secret
                    .expose_for_custody()
                    .map_err(|_| receipt_err(CustodyInputSlot::SigningSecretMaterial))?;
            }
        }
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
            req.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.principal_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::SigningSecretMaterial))?;
            if let Some(secret) = &req.device_signing_secret {
                secret
                    .expose_for_custody()
                    .map_err(|_| receipt_err(CustodyInputSlot::SigningSecretMaterial))?;
            }
            for key in std::iter::once(&req.primary_envelope_secret)
                .chain(req.additional_envelope_secrets.iter().flatten())
            {
                key.expose_for_custody()
                    .map_err(|_| receipt_err(CustodyInputSlot::RecipientEnvelopeSecret))?;
                key.decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                    accepted_form: key.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::RecipientEnvelopeSecret))?;
            }
        }
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
            req.deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: req.deployment_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
            req.expected_parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: req.expected_parameter_set_digest.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
            req.erased_rz_issuance_secret
                .expose_for_custody()
                .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
            let view = req
                .erased_rz_issuance_secret
                .decode_receipt(IssuanceSecretProductReceiptParams {
                    accepted_form: req.erased_rz_issuance_secret.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::ErasedRzIssuanceSecret))?;
            let actual_digest = extract_issuance_digest(&view);
            if actual_digest != req.expected_parameter_set_digest {
                return Err(Box::new(
                    PreCustodyRefusalDetail::IssuanceParameterSetDigestMismatch {
                        credential_form: req.credential_form,
                        issuance_form: req.erased_rz_issuance_secret.form_descriptor(),
                        expected_digest: req.expected_parameter_set_digest.clone(),
                        actual_digest,
                    },
                ));
            }
        }
        CustodyFamilyInput::PersistEntitlementEnvelope(req) => {
            if mode == TestPortMode::AcceptMalformedEnvelope {
                return Ok(());
            }
            req.entitlement_id
                .decode_receipt(EntitlementIdReceiptParams {
                    accepted_form: req.entitlement_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
            req.interval_index
                .decode_receipt(IntervalIndexReceiptParams {
                    accepted_form: req.interval_index.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
            req.parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: req.parameter_set_digest.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
            let view = req
                .envelope
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: req.envelope.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
            if extract_envelope_digest(&view).as_ref() != Some(&req.parameter_set_digest) {
                return Err(receipt_err(CustodyInputSlot::EntitlementEnvelope));
            }
        }
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req) => {
            req.expected_principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.expected_principal.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            req.expected_handshake_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: req.expected_handshake_commitment.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            if let Some(pq) = &req.expected_pq_anchor_commitment {
                pq.decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: pq.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
            for pk in req.expected_envelope_public_keys.values() {
                pk.decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: pk.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
            for held in &req.held_envelopes_to_verify {
                held.entitlement_id
                    .decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: held.entitlement_id.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                held.interval_index
                    .decode_receipt(IntervalIndexReceiptParams {
                        accepted_form: held.interval_index.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                held.parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: held.parameter_set_digest.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                let view = held
                    .envelope
                    .decode_receipt(EnvelopeProductReceiptParams {
                        accepted_form: held.envelope.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::EntitlementEnvelope))?;
                if extract_envelope_digest(&view).as_ref() != Some(&held.parameter_set_digest) {
                    return Err(receipt_err(CustodyInputSlot::EntitlementEnvelope));
                }
            }
        }
        CustodyFamilyInput::FinalizeVerifiedUpgrade(req) => {
            req.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.principal_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
        }
        CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
            req.holder_seed
                .expose_for_custody()
                .map_err(|_| receipt_err(CustodyInputSlot::HolderSeedMaterial))?;
            if let Some(secret) = &req.publisher_derivation_seed {
                secret
                    .expose_for_custody()
                    .map_err(|_| receipt_err(CustodyInputSlot::HolderSeedMaterial))?;
            }
            req.expected_principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.expected_principal.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
            req.expected_handshake_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: req.expected_handshake_commitment.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
            req.expected_pq_anchor_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: req.expected_pq_anchor_commitment.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
            for item in &req.chain_recovered_envelopes {
                item.entitlement_id
                    .decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: item.entitlement_id.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
                item.interval_index
                    .decode_receipt(IntervalIndexReceiptParams {
                        accepted_form: item.interval_index.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
                item.parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: item.parameter_set_digest.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
                let view = item
                    .envelope
                    .decode_receipt(EnvelopeProductReceiptParams {
                        accepted_form: item.envelope.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::OnChainBindingExpectation))?;
                if extract_envelope_digest(&view).as_ref() != Some(&item.parameter_set_digest) {
                    return Err(receipt_err(CustodyInputSlot::OnChainBindingExpectation));
                }
            }
        }
        CustodyFamilyInput::PurgeRevokedDeviceCustody(req) => {
            req.principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: req.principal_id.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            if let Some(ent) = &req.entitlement_scope_filter {
                ent.decode_receipt(EntitlementIdReceiptParams {
                    accepted_form: ent.form_descriptor(),
                })
                .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
        }
        CustodyFamilyInput::ReadCustodiedMaterial(req) => match &req.query {
            CustodyReadQuery::ErasedRzIssuanceSecret { deployment_id, .. } => {
                deployment_id
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: deployment_id.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
            }
            CustodyReadQuery::EntitlementEnvelopeRecord {
                entitlement_id,
                expected_interval,
            } => {
                entitlement_id
                    .decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: entitlement_id.form_descriptor(),
                    })
                    .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
                if let Some(interval) = expected_interval {
                    interval
                        .decode_receipt(IntervalIndexReceiptParams {
                            accepted_form: interval.form_descriptor(),
                        })
                        .map_err(|_| receipt_err(CustodyInputSlot::BlobHeader))?;
                }
            }
            CustodyReadQuery::HolderSeed
            | CustodyReadQuery::RootIdentitySigningKey
            | CustodyReadQuery::RootPqAnchorKey
            | CustodyReadQuery::PublisherDerivationSeed
            | CustodyReadQuery::DeviceMlDsa87SignerKey
            | CustodyReadQuery::RecipientEnvelopeSecret { .. } => {}
        },
    }
    Ok(())
}

impl ICustodyPort for ConfigurableTestCustodyPort {
    fn invoke<'a>(
        &'a self,
        params: CustodyPortParams,
        payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        let mode = self.mode;
        if let Ok(mut count) = self.invoke_count.lock() {
            *count += 1;
        }
        Box::pin(async move {
            let op = params.plan_params.operation_kind();
            if let TestPortMode::OpaquePreEffectMemberError { generation } = mode {
                return Err(CustodyError::new(CustodyErrorInfallibleParams {
                    member_identifier: Some(CustodyIdentifier::Keyring),
                    operation_kind: Some(op),
                    spec: CustodyErrorSpec::PreCustodyMemberSource {
                        disposition: PreCustodyDisposition::PreEffectFailure,
                        failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                        recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                        source: Box::new(build_sample_custody_member_error(
                            SampleCustodyMemberErrorOverrides {
                                capability: Some(
                                    CustodyFailedCapability::WrappingKeyAndUserPresence,
                                ),
                                generation: Some(generation),
                            },
                        )),
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    },
                }));
            }
            if mode == TestPortMode::MalformedWrongOutputVariant
                && !payload.envelope.is_resume_by_key()
            {
                let wrong_op_output = CustodyFamilyOutput::PurgeRevokedDeviceCustody(
                    PurgeRevokedDeviceCustodyResponse {
                        device_role: params.plan_params.device_role(),
                        blob_version: params.plan_params.expected_blob_version(),
                        principal_id: build_principal_id(
                            PrincipalIdConstructorParamsOverrides::default(),
                        ),
                        purged_blob_headers: BTreeSet::from([make_header(
                            params.plan_params,
                            CustodyRecordKind::DeviceMlDsa87SignerKey,
                            CustodyDerivationBranch::EnvelopeSecrets,
                            PrincipalIdFormDescriptor::EvmBytes20,
                        )]),
                        purged_record_count: 1,
                        wrapping_key_retired: true,
                    },
                );
                return Ok(wrong_op_output);
            }
            match payload.envelope {
                CustodyInvocationEnvelope::Fresh(input) => {
                    if let Err(detail) = check_inputs_decodable(&input, mode) {
                        let unconsumed_inputs = if mode
                            == TestPortMode::DropUnconsumedOnValueRefusal
                        {
                            CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
                                slots: CustodyUnconsumedSlotSet::Empty,
                            })
                        } else {
                            input.into_unconsumed_inputs()
                        };
                        let disposition = if mode == TestPortMode::WrongDispositionOnMalformed {
                            PreCustodyDisposition::PreEffectFailure
                        } else {
                            PreCustodyDisposition::ValueRefusal
                        };
                        return Err(CustodyError::new(CustodyErrorInfallibleParams {
                            member_identifier: Some(CustodyIdentifier::Keyring),
                            operation_kind: Some(op),
                            spec: CustodyErrorSpec::PreCustodyRefusal {
                                disposition,
                                detail: *detail,
                                unconsumed_inputs,
                            },
                        }));
                    }
                    Ok(build_conforming_fresh_output(
                        params.plan_params,
                        *input,
                        mode,
                    ))
                }
                CustodyInvocationEnvelope::ResumeByKey => {
                    Ok(build_conforming_resume_output(params.plan_params, mode))
                }
            }
        })
    }
}
