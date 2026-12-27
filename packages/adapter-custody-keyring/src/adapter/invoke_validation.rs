//! Pre-custody key-scope, read-only resume, form-projection, `accept_custody`, receipt-decoding, header/commitment derivation, and `InputFingerprint` helpers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use custody_port::acceptance::{
    CustodyAcceptanceDeps, CustodyAcceptanceParams, CustodyAcceptancePayload, accept_custody,
};
use custody_port::declaration::{
    CustodyBlobHeader, CustodyBlobHeaderConstructorParams, CustodyBlobVersion,
    CustodyDerivationBranch, CustodyInputSlot, CustodyOperationEffectProfile, CustodyOperationKind,
    CustodyRecordKind, CustodyStagePlanParams, MIN_CUSTODY_KEY_GENERATION,
};
use custody_port::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyFailedCapability,
    CustodyRecoveryAction, CustodyRefusalDetailNarrowing, CustodyRefusedSlot,
    CustodyUnconsumedInputs, PreCustodyDisposition, PreCustodyRefusalDetail,
};
use custody_port::port::{
    CustodyFamilyInput, CustodyInputFormProjectionParams, CustodyPortParams, CustodyPortPayload,
    CustodyReadQuery,
};
use protocol_products::credential_forms::IssuanceSecretProductReceiptParams;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EntitlementId, EntitlementIdReceiptParams,
    EntitlementIdView, EvmBytes20PrincipalView, IntervalIndex, IntervalIndexReceiptParams,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
};

use crate::declaration::KEYRING_CUSTODY_IDENTIFIER;
use crate::error::{KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyErrorOutcome};

use super::inner_calls::{derive_kdf_bytes, empty_unconsumed, wrap_keyring_error};
use super::interface::KeyringCustodyAdapter;
use super::invoke_receipts::validate_all_input_receipts;
use super::product_codec::{encode_envelope_secret_view, encode_issuance_view};
use super::telemetry::{ErrorTelemetryFields, emit_error_event};

pub(super) fn pre_custody_refusal(
    op: CustodyOperationKind,
    disposition: PreCustodyDisposition,
    detail: PreCustodyRefusalDetail,
    unconsumed_inputs: CustodyUnconsumedInputs,
) -> CustodyError {
    let widened = detail.clone().into_refusal_detail();
    emit_error_event(ErrorTelemetryFields {
        operation_kind: op,
        disposition: disposition.into_disposition(),
        failed_capability: widened.failed_capability(),
        recovery_action: widened.recovery_action(),
        failure_category: None,
        refusal_kind: Some(widened.kind()),
        reason: widened.kind().name(),
    });
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(KEYRING_CUSTODY_IDENTIFIER),
        operation_kind: Some(op),
        spec: CustodyErrorSpec::PreCustodyRefusal {
            disposition,
            detail,
            unconsumed_inputs,
        },
    })
}

pub(super) fn check_key_scope(
    params: CustodyPortParams,
    payload: CustodyPortPayload,
) -> Result<CustodyPortPayload, CustodyError> {
    let op = params.plan_params.operation_kind();
    let presented_scope = payload.idempotency_key.scope_kind();
    let expected_scope = params.plan_params.execution_scope();
    let scope_ok = match expected_scope {
        Some(expected) => presented_scope == expected.into_scope_kind(),
        None => presented_scope != IdempotencyScopeKind::SagaRun,
    };
    if !scope_ok {
        let key = payload.idempotency_key;
        let detail = PreCustodyRefusalDetail::InvalidExecutionIdempotencyKey { key };
        return Err(pre_custody_refusal(
            op,
            PreCustodyDisposition::ValueRefusal,
            detail,
            payload.into_unconsumed_inputs(),
        ));
    }
    if payload.envelope.is_resume_by_key()
        && op.effect_profile() == CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect
    {
        let key = payload.idempotency_key;
        return Err(pre_custody_refusal(
            op,
            PreCustodyDisposition::ValueRefusal,
            PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
            payload.into_unconsumed_inputs(),
        ));
    }
    Ok(payload)
}

pub(super) fn validate_fresh_input_and_receipts(
    adapter: &KeyringCustodyAdapter,
    plan: CustodyStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    input: &CustodyFamilyInput,
) -> Result<(), Box<PreCustodyRefusalDetail>> {
    let op = plan.operation_kind();
    let projected_form = input
        .project_input_form(CustodyInputFormProjectionParams { plan_params: plan })
        .map_err(|detail| match (*detail).into_narrowing() {
            CustodyRefusalDetailNarrowing::PreCustody(pre) => Box::new(pre),
            CustodyRefusalDetailNarrowing::ReplayOrClaim(_) => {
                Box::new(PreCustodyRefusalDetail::ReceiptFormRefusal {
                    refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
                    operation_kind: op,
                })
            }
        })?;

    let mut secret_slot_forms = BTreeSet::<SecretFormDescriptor>::new();
    let mut single_use_issuance_form: Option<SingleUseFormDescriptor> = None;
    let mut envelope_secret_key_forms = BTreeSet::<EnvelopeSecretKeyFormDescriptor>::new();
    match input {
        CustodyFamilyInput::ProvisionRootAuthority(req) => {
            secret_slot_forms.insert(req.holder_seed.form_descriptor());
            for secret in [
                req.identity_signing_secret.as_ref(),
                req.pq_anchor_secret.as_ref(),
                req.publisher_derivation_seed.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                secret_slot_forms.insert(secret.form_descriptor());
            }
        }
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
            if let Some(secret) = &req.device_signing_secret {
                secret_slot_forms.insert(secret.form_descriptor());
            }
            envelope_secret_key_forms.insert(req.primary_envelope_secret.form_descriptor());
            for extra in req.additional_envelope_secrets.iter().flatten() {
                envelope_secret_key_forms.insert(extra.form_descriptor());
            }
        }
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
            single_use_issuance_form = req
                .accompanying_single_use
                .as_ref()
                .map(SingleUseWrapper::form_descriptor);
        }
        CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
            secret_slot_forms.insert(req.holder_seed.form_descriptor());
            if let Some(secret) = &req.publisher_derivation_seed {
                secret_slot_forms.insert(secret.form_descriptor());
            }
        }
        CustodyFamilyInput::PersistEntitlementEnvelope(_)
        | CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(_)
        | CustodyFamilyInput::FinalizeVerifiedUpgrade(_)
        | CustodyFamilyInput::PurgeRevokedDeviceCustody(_)
        | CustodyFamilyInput::ReadCustodiedMaterial(_) => {}
    }
    let observed_key_scope = plan
        .execution_scope()
        .map(|_: ExecutionIdempotencyScopeKind| idempotency_key.scope_kind());

    accept_custody(
        &CustodyAcceptanceDeps {},
        CustodyAcceptanceParams {
            declaration: adapter.declaration().clone(),
            plan_params: plan,
        },
        CustodyAcceptancePayload {
            input_form: projected_form,
            observed_key_scope,
            secret_slot_forms,
            single_use_issuance_form,
            envelope_secret_key_forms,
        },
    )
    .map_err(|_| {
        Box::new(PreCustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::BlobHeader),
            operation_kind: op,
        })
    })?;

    validate_all_input_receipts(input)
}

pub(super) fn canonical_entitlement_key(id: &EntitlementId) -> Vec<u8> {
    match id.decode_receipt(EntitlementIdReceiptParams {
        accepted_form: id.form_descriptor(),
    }) {
        Ok(EntitlementIdView::EvmUint256(v)) => {
            let mut out = vec![1_u8];
            out.extend_from_slice(&v.bytes);
            out
        }
        Ok(EntitlementIdView::ProtocolBytes64(v)) => {
            let mut out = vec![2_u8];
            out.extend_from_slice(&v.bytes);
            out
        }
        Err(_) => Vec::new(),
    }
}

pub(super) fn canonical_interval_key(idx: &IntervalIndex) -> u64 {
    match idx.decode_receipt(IntervalIndexReceiptParams {
        accepted_form: idx.form_descriptor(),
    }) {
        Ok(view) => view.interval,
        Err(_) => 0_u64,
    }
}

pub(super) fn make_nonzero_64(bytes: &[u8]) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = bytes.get(idx).copied().unwrap_or(0xA5_u8);
    }
    if out.iter().all(|&b| b == 0_u8) {
        out[0] = 1_u8;
    }
    out
}

pub(super) fn make_fingerprint(bytes: &[u8]) -> Result<InputFingerprint, CustodyError> {
    let raw = make_nonzero_64(bytes);
    let digest = KeyedDigest { bytes: raw };
    InputFingerprint::try_new(InputFingerprintConstructorParams { digest }).map_err(|_| {
        wrap_keyring_error(
            CustodyOperationKind::ProvisionRootAuthority,
            CustodyFailedCapability::IdempotencyLeaseAndOutcome,
            CustodyRecoveryAction::InspectSettledOutcomeOrIssueFreshKey,
            None,
            KeyringCustodyCause::BlobFraming {
                reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
                blob_version: None,
                record_kind: None,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })
}

pub(super) fn compute_request_fingerprint(
    adapter: &KeyringCustodyAdapter,
    op: CustodyOperationKind,
    key: StageIdempotencyKey,
    input: &CustodyFamilyInput,
) -> Result<InputFingerprint, CustodyError> {
    let mut transcript = Vec::new();
    transcript.push(op.wire_code());
    match input {
        CustodyFamilyInput::ProvisionRootAuthority(req) => {
            transcript.extend_from_slice(req.holder_seed.expose_secret_bytes());
            transcript.extend_from_slice(&req.signing_scheme.wire_code().to_be_bytes());
        }
        CustodyFamilyInput::ProvisionDeviceAndEnvelopeSecrets(req) => {
            transcript.extend_from_slice(
                req.primary_envelope_secret
                    .form_descriptor()
                    .name()
                    .as_bytes(),
            );
            if let Ok(v) =
                req.primary_envelope_secret
                    .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
                        accepted_form: req.primary_envelope_secret.form_descriptor(),
                    })
                && let Ok((_, encoded)) = encode_envelope_secret_view(op, &v)
            {
                transcript.extend_from_slice(&encoded);
            }
        }
        CustodyFamilyInput::StoreErasedRzIssuanceSecret(req) => {
            transcript.push(req.credential_form.wire_code());
            if let Ok(v) =
                req.erased_rz_issuance_secret
                    .decode_receipt(IssuanceSecretProductReceiptParams {
                        accepted_form: req.erased_rz_issuance_secret.form_descriptor(),
                    })
                && let Ok(encoded) = encode_issuance_view(op, &v)
            {
                transcript.extend_from_slice(&encoded);
            }
        }
        CustodyFamilyInput::PersistEntitlementEnvelope(req) => {
            transcript.extend_from_slice(&canonical_entitlement_key(&req.entitlement_id));
            transcript
                .extend_from_slice(&canonical_interval_key(&req.interval_index).to_be_bytes());
        }
        CustodyFamilyInput::VerifyAndStageInPlaceUpgrade(req) => {
            transcript.push(req.upgrade_form.source_blob_version().wire_code());
            transcript.push(req.upgrade_form.target_blob_version().wire_code());
            let len_u64 = u64::try_from(req.retained_blob_headers.len()).unwrap_or(u64::MAX);
            transcript.extend_from_slice(&len_u64.to_be_bytes());
        }
        CustodyFamilyInput::FinalizeVerifiedUpgrade(req) => {
            transcript.push(req.source_blob_version.wire_code());
            transcript.push(req.target_blob_version.wire_code());
            let len_u64 = u64::try_from(req.staged_blob_headers.len()).unwrap_or(u64::MAX);
            transcript.extend_from_slice(&len_u64.to_be_bytes());
        }
        CustodyFamilyInput::RecoverRootFromHolderSeed(req) => {
            transcript.push(req.recovery_mode.wire_code());
            transcript.extend_from_slice(req.holder_seed.expose_secret_bytes());
        }
        CustodyFamilyInput::PurgeRevokedDeviceCustody(req) => {
            let len_u64 = u64::try_from(req.target_blob_headers.len()).unwrap_or(u64::MAX);
            transcript.extend_from_slice(&len_u64.to_be_bytes());
        }
        CustodyFamilyInput::ReadCustodiedMaterial(req) => {
            let kind = match &req.query {
                CustodyReadQuery::HolderSeed => CustodyRecordKind::HolderSeed,
                CustodyReadQuery::RootIdentitySigningKey => {
                    CustodyRecordKind::RootIdentitySigningKey
                }
                CustodyReadQuery::RootPqAnchorKey => CustodyRecordKind::RootPqAnchorKey,
                CustodyReadQuery::PublisherDerivationSeed => {
                    CustodyRecordKind::PublisherDerivationSeed
                }
                CustodyReadQuery::ErasedRzIssuanceSecret { .. } => {
                    CustodyRecordKind::ErasedRzIssuanceSecret
                }
                CustodyReadQuery::DeviceMlDsa87SignerKey => {
                    CustodyRecordKind::DeviceMlDsa87SignerKey
                }
                CustodyReadQuery::RecipientEnvelopeSecret { .. } => {
                    CustodyRecordKind::RecipientEnvelopeSecret
                }
                CustodyReadQuery::EntitlementEnvelopeRecord { .. } => {
                    CustodyRecordKind::EntitlementEnvelopeRecord
                }
            };
            transcript.push(kind.wire_code());
        }
    }
    let key_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x5D_u8; 32],
    })
    .map_err(|_| {
        wrap_keyring_error(
            op,
            CustodyFailedCapability::IdempotencyLeaseAndOutcome,
            CustodyRecoveryAction::InspectSettledOutcomeOrIssueFreshKey,
            Some(key),
            KeyringCustodyCause::BlobFraming {
                reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
                blob_version: None,
                record_kind: None,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })?;
    let derived = derive_kdf_bytes(adapter, op, key, &key_seed, &transcript, true)?;
    make_fingerprint(&derived)
}

pub(super) struct BlobHeaderSpec {
    pub(super) blob_version: CustodyBlobVersion,
    pub(super) plan: CustodyStagePlanParams,
    pub(super) record_kind: CustodyRecordKind,
    pub(super) derivation_branch: CustodyDerivationBranch,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) wrapping_key_generation: u64,
    pub(super) nonce_counter: u64,
}

pub(super) fn build_header(
    spec: BlobHeaderSpec,
    salt_bytes: &[u8],
) -> Result<CustodyBlobHeader, CustodyError> {
    let mut wrap_ref = [0x21_u8; BYTES64_IDENTIFIER_BYTES];
    wrap_ref[..8].copy_from_slice(&spec.wrapping_key_generation.to_be_bytes());
    let mut salt_ref = make_nonzero_64(salt_bytes);
    salt_ref[..8].copy_from_slice(&spec.nonce_counter.to_be_bytes());
    let key_gen = spec.wrapping_key_generation.max(MIN_CUSTODY_KEY_GENERATION);
    CustodyBlobHeader::try_new(CustodyBlobHeaderConstructorParams {
        blob_version: spec.blob_version,
        adapter_identifier: KEYRING_CUSTODY_IDENTIFIER,
        device_role: spec.plan.device_role(),
        record_kind: spec.record_kind,
        wrapping_key_protection: spec.plan.wrapping_key_protection(),
        kdf_profile: spec.plan.kdf_profile(),
        derivation_branch: spec.derivation_branch,
        principal_id_form: spec.principal_id_form,
        wrapping_key_generation: key_gen,
        derivation_generation: key_gen,
        wrapping_key_reference_digest: wrap_ref,
        derivation_salt_digest: salt_ref,
    })
    .map_err(|decl_err| {
        wrap_keyring_error(
            spec.plan.operation_kind(),
            CustodyFailedCapability::SlotFormAcceptance,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            None,
            KeyringCustodyCause::Declaration(decl_err),
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })
}

pub(super) fn derive_principal_from_bytes(
    form: PrincipalIdFormDescriptor,
    bytes: &[u8],
) -> Result<PrincipalId, CustodyError> {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let mut arr = [0_u8; EVM_PRINCIPAL_ID_BYTES];
            for (idx, slot) in arr.iter_mut().enumerate() {
                *slot = bytes.get(idx).copied().unwrap_or(0x11_u8);
            }
            if arr.iter().all(|&b| b == 0_u8) {
                arr[0] = 1_u8;
            }
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: arr })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: make_nonzero_64(bytes),
            })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| {
        wrap_keyring_error(
            CustodyOperationKind::ProvisionRootAuthority,
            CustodyFailedCapability::SigningAndAnchorAuthority,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            None,
            KeyringCustodyCause::BlobFraming {
                reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
                blob_version: None,
                record_kind: None,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })
}

pub(super) fn derive_handshake_commitment(
    form: HandshakeKeyCommitmentFormDescriptor,
    signing_scheme: SignatureSchemeId,
    bytes: &[u8],
) -> Result<HandshakeKeyCommitment, CustodyError> {
    HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor: form,
        view: HandshakeKeyCommitmentView {
            scheme_id: signing_scheme,
            commitment: make_nonzero_64(bytes),
        },
    })
    .map_err(|_| {
        wrap_keyring_error(
            CustodyOperationKind::ProvisionRootAuthority,
            CustodyFailedCapability::SigningAndAnchorAuthority,
            CustodyRecoveryAction::CorrectInputFormOrSelection,
            None,
            KeyringCustodyCause::BlobFraming {
                reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
                blob_version: None,
                record_kind: None,
            },
            KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::PreEffectFailure,
                unconsumed_inputs: empty_unconsumed(),
            },
        )
    })
}
