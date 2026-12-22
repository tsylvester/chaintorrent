//! Single-use `R_Z`-erased issuance-secret storage and entitlement-envelope persistence handlers for [`super::CustodyPortSubstitute`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretProductReceiptParams};

use crate::declaration::{
    CustodyDerivationBranch, CustodyMemberDeclaration, CustodyOperationKind, CustodyRecordKind,
    CustodyStagePlanParams, DeviceRole,
};
use crate::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition,
};
use crate::port::{
    PersistEntitlementEnvelopeRequest, PersistEntitlementEnvelopeResponse,
    StoreErasedRzIssuanceSecretRequest, StoreErasedRzIssuanceSecretResponse,
};

use super::crypto_and_codec::{
    HeaderSlotSpec, encrypt_at_rest, header_params_from_plan, make_blob_header, scrub_issuance_blob,
};
use super::crypto_views::encode_issuance_view;
use super::interface::CustodySubstituteMemberError;
use super::interface_contract::InternalMutationPrepareReturn;
use super::interface_substitute::{
    EncryptedIssuanceBlob, PreparedCustodyMutation, PreparedPersistEntitlementDelta,
    PreparedStoreIssuanceDelta, SettledCustodyOutput, StoredEntitlementEnvelope,
    SubstituteStateInner,
};
use super::invoke_validation::{
    canonical_deployment_key, canonical_entitlement_key, canonical_interval_key, empty_unconsumed,
    pre_custody_member_error,
};

fn next_nonce(state: &mut SubstituteStateInner) -> u64 {
    let nonce = state.next_cipher_nonce;
    state.next_cipher_nonce = nonce.saturating_add(1_u64);
    nonce
}

fn crypto_failure(
    declaration: &CustodyMemberDeclaration,
    op: CustodyOperationKind,
    err: CustodySubstituteMemberError,
) -> CustodyError {
    pre_custody_member_error(
        declaration.identifier(),
        op,
        PreCustodyDisposition::PreEffectFailure,
        CustodyFailedCapability::WrappingKeyAndUserPresence,
        CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
        err,
        empty_unconsumed(),
    )
}

pub(super) fn prepare_store_issuance(
    wrapping_key: &SecretWrapper,
    declaration: &CustodyMemberDeclaration,
    state: &mut SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: StoreErasedRzIssuanceSecretRequest,
) -> InternalMutationPrepareReturn {
    let op = CustodyOperationKind::StoreErasedRzIssuanceSecret;
    let issuance_form = req.erased_rz_issuance_secret.form_descriptor();
    let view = req
        .erased_rz_issuance_secret
        .decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: issuance_form,
        })
        .map_err(|_| {
            crypto_failure(
                declaration,
                op,
                CustodySubstituteMemberError::CipherIntegrityCorrupted {
                    record_kind: CustodyRecordKind::ErasedRzIssuanceSecret,
                },
            )
        })?;
    let encoded_view =
        encode_issuance_view(&view).map_err(|e| crypto_failure(declaration, op, e))?;
    let nonce = next_nonce(state);
    let header = make_blob_header(
        wrapping_key,
        header_params_from_plan(
            declaration.identifier(),
            declaration.emitted_blob_version(),
            plan,
            HeaderSlotSpec {
                record_kind: CustodyRecordKind::ErasedRzIssuanceSecret,
                derivation_branch: CustodyDerivationBranch::PublisherIssuance,
                principal_id_form: req.principal_id_form,
                generation: state.active_wrapping_key_generation,
                nonce,
            },
        ),
    )
    .map_err(|e| crypto_failure(declaration, op, e))?;
    let ciphertext_and_tag = encrypt_at_rest(
        wrapping_key,
        CustodyRecordKind::ErasedRzIssuanceSecret,
        nonce,
        encoded_view,
    )
    .map_err(|e| crypto_failure(declaration, op, e))?;

    let commit_params = SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    };
    let commit_receipt = req
        .erased_rz_issuance_secret
        .commit(commit_params)
        .map_err(|_| {
            crypto_failure(
                declaration,
                op,
                CustodySubstituteMemberError::CipherIntegrityCorrupted {
                    record_kind: CustodyRecordKind::ErasedRzIssuanceSecret,
                },
            )
        })?;
    if let Some(su) = req.accompanying_single_use {
        let _ = su.commit(commit_params).map_err(|_| {
            crypto_failure(
                declaration,
                op,
                CustodySubstituteMemberError::CipherIntegrityCorrupted {
                    record_kind: CustodyRecordKind::ErasedRzIssuanceSecret,
                },
            )
        })?;
    }

    let map_key = (
        canonical_deployment_key(&req.deployment_id),
        req.credential_form,
    );
    let blob = EncryptedIssuanceBlob {
        header,
        deployment_id: req.deployment_id.clone(),
        credential_form: req.credential_form,
        issuance_form,
        parameter_set_digest: req.expected_parameter_set_digest.clone(),
        issuance_origin: req.issuance_origin,
        nonce_counter: nonce,
        ciphertext_and_tag,
    };
    let response = Box::new(StoreErasedRzIssuanceSecretResponse {
        blob_header: header,
        deployment_id: req.deployment_id,
        credential_form: req.credential_form,
        parameter_set_digest: req.expected_parameter_set_digest,
        issuance_origin: req.issuance_origin,
        commit_receipt,
    });
    Ok(PreparedCustodyMutation::StoreErasedRzIssuanceSecret(
        Box::new(PreparedStoreIssuanceDelta {
            map_key,
            blob,
            response,
        }),
    ))
}

pub(super) fn apply_store_issuance(
    state: &mut SubstituteStateInner,
    delta: PreparedStoreIssuanceDelta,
) -> SettledCustodyOutput {
    let bucket = state.roles.entry(DeviceRole::Root).or_default();
    if let Some(mut old) = bucket.issuance_secrets.remove(&delta.map_key) {
        bucket.active_headers.remove(&old.header);
        scrub_issuance_blob(&mut old);
        state.erased_secret_buffer_count = state.erased_secret_buffer_count.saturating_add(1);
    }
    bucket.active_headers.insert(delta.blob.header);
    bucket.issuance_secrets.insert(delta.map_key, delta.blob);
    SettledCustodyOutput::StoreErasedRzIssuanceSecret(delta.response)
}

pub(super) fn prepare_persist_entitlement(
    wrapping_key: &SecretWrapper,
    declaration: &CustodyMemberDeclaration,
    state: &mut SubstituteStateInner,
    plan: CustodyStagePlanParams,
    req: PersistEntitlementEnvelopeRequest,
) -> InternalMutationPrepareReturn {
    let op = CustodyOperationKind::PersistEntitlementEnvelope;
    let role = plan.device_role();
    let credential_form = req
        .envelope
        .form_descriptor()
        .credential_form()
        .unwrap_or(CredentialForm::C12MpCat5Asset);
    let nonce = next_nonce(state);
    let header = make_blob_header(
        wrapping_key,
        header_params_from_plan(
            declaration.identifier(),
            declaration.emitted_blob_version(),
            plan,
            HeaderSlotSpec {
                record_kind: CustodyRecordKind::EntitlementEnvelopeRecord,
                derivation_branch: CustodyDerivationBranch::DirectWrap,
                principal_id_form: req.principal_id_form,
                generation: state.active_wrapping_key_generation,
                nonce,
            },
        ),
    )
    .map_err(|e| crypto_failure(declaration, op, e))?;
    if let Some(presence_nonce) = req.presence_confirmation_nonce {
        let _ = presence_nonce
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::DurableStoreCustody,
            })
            .map_err(|_| {
                crypto_failure(
                    declaration,
                    op,
                    CustodySubstituteMemberError::CipherIntegrityCorrupted {
                        record_kind: CustodyRecordKind::EntitlementEnvelopeRecord,
                    },
                )
            })?;
    }
    let map_key = (
        canonical_entitlement_key(&req.entitlement_id),
        canonical_interval_key(&req.interval_index),
    );
    let record = StoredEntitlementEnvelope {
        header,
        entitlement_id: req.entitlement_id.clone(),
        interval_index: req.interval_index.clone(),
        parameter_set_digest: req.parameter_set_digest.clone(),
        credential_form,
        envelope: req.envelope,
    };
    let response = Box::new(PersistEntitlementEnvelopeResponse {
        blob_header: header,
        entitlement_id: req.entitlement_id,
        interval_index: req.interval_index,
        parameter_set_digest: req.parameter_set_digest,
        credential_form,
    });
    Ok(PreparedCustodyMutation::PersistEntitlementEnvelope(
        Box::new(PreparedPersistEntitlementDelta {
            device_role: role,
            map_key,
            record,
            response,
        }),
    ))
}

pub(super) fn apply_persist_entitlement(
    state: &mut SubstituteStateInner,
    delta: PreparedPersistEntitlementDelta,
) -> SettledCustodyOutput {
    let bucket = state.roles.entry(delta.device_role).or_default();
    if let Some(old) = bucket.entitlement_envelopes.remove(&delta.map_key) {
        bucket.active_headers.remove(&old.header);
    }
    bucket.active_headers.insert(delta.record.header);
    bucket
        .entitlement_envelopes
        .insert(delta.map_key, delta.record);
    SettledCustodyOutput::PersistEntitlementEnvelope(delta.response)
}
