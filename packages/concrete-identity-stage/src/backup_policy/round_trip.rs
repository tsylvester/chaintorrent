//! Mandatory four-phase zero-plaintext setup round-trip backup verification producing principal-bound `BackupVerificationReceipt` `v1` and `RecoveryConfirmationPersistencePayload` for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor,
};
use custody_port::call::{CustodyCallDeps, CustodyCallParams, CustodyCallPayload, call_custody};
use custody_port::declaration::{CustodyIdentifier, CustodyStagePlanParams, DeviceRole};
use custody_port::port::{
    CustodiedMaterialView, CustodyFamilyInput, CustodyFamilyOutput, CustodyInvocationEnvelope,
    CustodyReadQuery, ReadCustodiedMaterialRequest,
};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingBytes64DigestParams, HashingByteInputForm,
    HashingByteInputProduct, HashingByteInputProductConstructorParams, HashingByteInputRole,
    HashingByteInputView, HashingBytes64DigestForm, HashingCustomizationMode, HashingDigestOutput,
    HashingDigestSourceInput, HashingDomainTag, HashingDomainTagConstructorParams,
    HashingIdentifier, HashingInput, HashingOutput, HashingSecurityTier, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use subtle::ConstantTimeEq;

use crate::error::{
    BackupPolicyRefusal, BackupVerificationPhase, IdentityLifecycleError, RecoveryBundleRefusal,
};
use crate::recovery_bundle::{
    HOLDER_SEED_BYTES, PUBLISHER_DERIVATION_SEED_BYTES, RecoveryBundleProvenanceDeps,
    VerifyBundleProvenanceParams, parse_and_admit_recovery_bundle_json,
    verify_bundle_provenance_pre_kdf,
};

use super::identifiers::{BackupProfileMode, BackupVerificationReceiptVersion};
use super::interface::{
    BACKUP_RECEIPT_FINGERPRINT_DOMAIN_TAG, BackupStatus, BackupVerificationReceipt,
    BackupVerificationReceiptConstructorParams, RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME,
    RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL, RecoveryBundleUnsealerParams,
    RecoveryBundleUnsealerPayload, RecoveryConfirmationPersistencePayload,
    RoundTripVerificationDeps, RoundTripVerificationFuture, RoundTripVerificationOutput,
    RoundTripVerificationParams, RoundTripVerificationReturn,
};

const HASHING_BUNDLE_MAX_PAYLOAD_BYTES: u32 = 65_536_u32;

fn phase_err(phase: BackupVerificationPhase) -> IdentityLifecycleError {
    IdentityLifecycleError::BackupPolicy(BackupPolicyRefusal::RoundTripVerificationFailed { phase })
}

fn derive_inner_key(
    parent_key: StageIdempotencyKey,
    label: &[u8],
    phase: BackupVerificationPhase,
) -> Result<StageIdempotencyKey, IdentityLifecycleError> {
    parent_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: label,
            issued_at_unix_millis: parent_key.issued_at_unix_millis(),
        })
        .map_err(|_| phase_err(phase))
}

fn compute_bundle_fingerprint(
    hashing_deps: &HashingCallDeps,
    hashing_identifier: HashingIdentifier,
    stage_key: StageIdempotencyKey,
    bundle_json_bytes: &[u8],
) -> Result<[u8; BYTES64_DIGEST_BYTE_LENGTH], IdentityLifecycleError> {
    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: BACKUP_RECEIPT_FINGERPRINT_DOMAIN_TAG.to_vec(),
    })
    .map_err(|_| phase_err(BackupVerificationPhase::BundleParseAndAdmit))?;

    let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role: HashingByteInputRole::DomainMessage,
            max_payload_bytes: HASHING_BUNDLE_MAX_PAYLOAD_BYTES,
        },
        view: HashingByteInputView {
            input_role: HashingByteInputRole::DomainMessage,
            payload_bytes: bundle_json_bytes.to_vec(),
        },
    })
    .map_err(|_| phase_err(BackupVerificationPhase::BundleParseAndAdmit))?;

    let output = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: hashing_identifier,
            plan_params: HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                secret_output_form: None,
            },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(byte_input),
            }),
        },
    )
    .map_err(|err| IdentityLifecycleError::Hashing(Box::new(err)))?;

    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(digest_product),
    } = output
    else {
        return Err(phase_err(BackupVerificationPhase::BundleParseAndAdmit));
    };

    let decoded = digest_product
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: HashingBytes64DigestForm {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
            },
        })
        .map_err(|_| phase_err(BackupVerificationPhase::BundleParseAndAdmit))?;
    Ok(decoded.view.digest_bytes)
}

async fn read_root_custody_material(
    custody_deps: &CustodyCallDeps,
    custody_identifier: CustodyIdentifier,
    custody_plan_params: CustodyStagePlanParams,
    principal_id_form: PrincipalIdFormDescriptor,
    stage_key: StageIdempotencyKey,
    query: CustodyReadQuery,
) -> Result<CustodiedMaterialView, IdentityLifecycleError> {
    let output = call_custody(
        custody_deps,
        CustodyCallParams {
            identifier: custody_identifier,
            plan_params: custody_plan_params,
        },
        CustodyCallPayload {
            idempotency_key: stage_key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form,
                    expected_blob_header: None,
                    query,
                })),
            )),
        },
    )
    .await
    .map_err(|err| IdentityLifecycleError::Custody(Box::new(err)))?;

    let CustodyFamilyOutput::ReadCustodiedMaterial(resp) = output else {
        return Err(phase_err(BackupVerificationPhase::AeadDecryptAndVerify));
    };
    if resp.device_role != DeviceRole::Root {
        return Err(phase_err(BackupVerificationPhase::AeadDecryptAndVerify));
    }
    Ok(resp.material)
}

fn ct_eq_fixed_seed(actual: &[u8], expected: &[u8], expected_len: usize) -> bool {
    actual.len() == expected_len
        && expected.len() == expected_len
        && bool::from(actual.ct_eq(expected))
}

async fn execute_verify_backup_round_trip(
    deps: RoundTripVerificationDeps<'_>,
    params: RoundTripVerificationParams<'_>,
) -> RoundTripVerificationReturn {
    let RoundTripVerificationParams {
        profile_mode,
        device_role,
        custody_identifier,
        custody_plan_params,
        hashing_identifier,
        execution_key,
        active_principal_form,
        active_principal_bytes,
        active_pq_anchor_commitment,
        has_active_publisher_derivation_seed,
        re_read_bundle_json_bytes,
        freshly_entered_unlock_secret,
        presence_confirmation_nonce,
        verified_at_utc_secs,
    } = params;

    // Phase 1 pre-checks: Root-only, FullNetworked, XA-02 PresenceConfirmationNonce.
    let presence_form_ok = matches!(
        presence_confirmation_nonce.form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            ..
        }
    );
    if profile_mode == BackupProfileMode::CacheOnly
        || device_role != DeviceRole::Root
        || !presence_form_ok
    {
        drop(freshly_entered_unlock_secret);
        return Err(phase_err(BackupVerificationPhase::BundleParseAndAdmit));
    }

    // Phase 1: parse & admit `.ctrecovery.json`, verify principal + PQ anchor + optional provenance + bundle fingerprint.
    let admitted_bundle = match parse_and_admit_recovery_bundle_json(re_read_bundle_json_bytes) {
        Ok(bundle) => bundle,
        Err(_) => {
            drop(freshly_entered_unlock_secret);
            return Err(phase_err(BackupVerificationPhase::BundleParseAndAdmit));
        }
    };

    let header = admitted_bundle.header();
    let principal_matches = header.principal_id_form() == active_principal_form
        && header.principal_id().len() == active_principal_bytes.len()
        && bool::from(header.principal_id().ct_eq(active_principal_bytes));
    if !principal_matches {
        drop(freshly_entered_unlock_secret);
        return Err(IdentityLifecycleError::BackupPolicy(
            BackupPolicyRefusal::ReceiptPrincipalMismatch,
        ));
    }

    let pq_anchor_matches = bool::from(
        header
            .pq_anchor_commitment()
            .as_slice()
            .ct_eq(active_pq_anchor_commitment.as_slice()),
    );
    if !pq_anchor_matches {
        drop(freshly_entered_unlock_secret);
        return Err(phase_err(BackupVerificationPhase::BundleParseAndAdmit));
    }

    let provenance_status = match verify_bundle_provenance_pre_kdf(
        &RecoveryBundleProvenanceDeps {
            hashing_deps: deps.hashing,
            signature_deps: deps.signature,
        },
        VerifyBundleProvenanceParams {
            bundle: &admitted_bundle,
            execution_key,
        },
    )
    .await
    {
        Ok(status) => status,
        Err(IdentityLifecycleError::RecoveryBundle(_)) => {
            drop(freshly_entered_unlock_secret);
            return Err(phase_err(BackupVerificationPhase::BundleParseAndAdmit));
        }
        Err(other_err) => {
            drop(freshly_entered_unlock_secret);
            return Err(other_err);
        }
    };

    let parent_stage_key = execution_key.into_stage_idempotency_key();
    let fp_key = match derive_inner_key(
        parent_stage_key,
        b"backup-policy.bundle-fingerprint",
        BackupVerificationPhase::BundleParseAndAdmit,
    ) {
        Ok(key) => key,
        Err(err) => {
            drop(freshly_entered_unlock_secret);
            return Err(err);
        }
    };
    let bundle_fingerprint = match compute_bundle_fingerprint(
        deps.hashing,
        hashing_identifier,
        fp_key,
        re_read_bundle_json_bytes,
    ) {
        Ok(fp) => fp,
        Err(err) => {
            drop(freshly_entered_unlock_secret);
            return Err(err);
        }
    };

    // Phase 2: KDF + CMT-4 + AEAD unseal via injected IRecoveryBundleUnsealer, then scrub unlock secret immediately.
    let unseal_result = deps.unsealer.unseal(
        RecoveryBundleUnsealerParams { execution_key },
        RecoveryBundleUnsealerPayload {
            bundle: &admitted_bundle,
            unlock_secret: &freshly_entered_unlock_secret,
        },
    );
    drop(freshly_entered_unlock_secret);

    let decrypted_secrets = match unseal_result {
        Ok(secrets) => secrets,
        Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::KeyCommitmentMismatch
            | RecoveryBundleRefusal::Argon2idDerivationFailed
            | RecoveryBundleRefusal::Argon2idBoundsRefused
            | RecoveryBundleRefusal::PassphrasePolicyRefused,
        )) => {
            return Err(phase_err(BackupVerificationPhase::KdfAndKeyCommitment));
        }
        Err(IdentityLifecycleError::RecoveryBundle(_)) => {
            return Err(phase_err(BackupVerificationPhase::AeadDecryptAndVerify));
        }
        Err(other_err) => {
            return Err(other_err);
        }
    };

    // Phase 3: verify decrypted seeds against Root custody in constant time, then scrub both immediately.
    let publisher_presence_matches = decrypted_secrets.publisher_derivation_seed.is_some()
        == has_active_publisher_derivation_seed
        && admitted_bundle.header().has_publisher_derivation_seed()
            == has_active_publisher_derivation_seed;
    if !publisher_presence_matches {
        drop(decrypted_secrets);
        return Err(phase_err(BackupVerificationPhase::AeadDecryptAndVerify));
    }

    let holder_read_key = derive_inner_key(
        parent_stage_key,
        b"backup-policy.read-holder-seed",
        BackupVerificationPhase::AeadDecryptAndVerify,
    )?;
    let custodied_holder = match read_root_custody_material(
        deps.custody,
        custody_identifier,
        custody_plan_params,
        active_principal_form,
        holder_read_key,
        CustodyReadQuery::HolderSeed,
    )
    .await
    {
        Ok(view) => view,
        Err(err) => {
            drop(decrypted_secrets);
            return Err(err);
        }
    };

    let holder_matches = match custodied_holder {
        CustodiedMaterialView::HolderSeed { holder_seed, .. } => ct_eq_fixed_seed(
            decrypted_secrets.holder_seed.expose_secret_bytes(),
            holder_seed.expose_secret_bytes(),
            HOLDER_SEED_BYTES,
        ),
        CustodiedMaterialView::RootIdentitySigningKey { .. }
        | CustodiedMaterialView::RootPqAnchorKey { .. }
        | CustodiedMaterialView::PublisherDerivationSeed { .. }
        | CustodiedMaterialView::ErasedRzIssuanceSecret(_)
        | CustodiedMaterialView::DeviceMlDsa87SignerKey { .. }
        | CustodiedMaterialView::RecipientEnvelopeSecret { .. }
        | CustodiedMaterialView::EntitlementEnvelopeRecord { .. } => false,
    };
    if !holder_matches {
        drop(decrypted_secrets);
        return Err(phase_err(BackupVerificationPhase::AeadDecryptAndVerify));
    }

    if let Some(decrypted_publisher_seed) = decrypted_secrets.publisher_derivation_seed.as_ref() {
        let pub_read_key = derive_inner_key(
            parent_stage_key,
            b"backup-policy.read-publisher-seed",
            BackupVerificationPhase::AeadDecryptAndVerify,
        )?;
        let custodied_publisher = match read_root_custody_material(
            deps.custody,
            custody_identifier,
            custody_plan_params,
            active_principal_form,
            pub_read_key,
            CustodyReadQuery::PublisherDerivationSeed,
        )
        .await
        {
            Ok(view) => view,
            Err(err) => {
                drop(decrypted_secrets);
                return Err(err);
            }
        };
        let publisher_matches = match custodied_publisher {
            CustodiedMaterialView::PublisherDerivationSeed { publisher_seed, .. } => {
                ct_eq_fixed_seed(
                    decrypted_publisher_seed.expose_secret_bytes(),
                    publisher_seed.expose_secret_bytes(),
                    PUBLISHER_DERIVATION_SEED_BYTES,
                )
            }
            CustodiedMaterialView::HolderSeed { .. }
            | CustodiedMaterialView::RootIdentitySigningKey { .. }
            | CustodiedMaterialView::RootPqAnchorKey { .. }
            | CustodiedMaterialView::ErasedRzIssuanceSecret(_)
            | CustodiedMaterialView::DeviceMlDsa87SignerKey { .. }
            | CustodiedMaterialView::RecipientEnvelopeSecret { .. }
            | CustodiedMaterialView::EntitlementEnvelopeRecord { .. } => false,
        };
        if !publisher_matches {
            drop(decrypted_secrets);
            return Err(phase_err(BackupVerificationPhase::AeadDecryptAndVerify));
        }
    }
    drop(decrypted_secrets);

    // Phase 4: build secret-free BackupVerificationReceipt v1 JSON and commit XA-02 presence nonce.
    let receipt = BackupVerificationReceipt::try_new(BackupVerificationReceiptConstructorParams {
        receipt_version: BackupVerificationReceiptVersion::V1,
        principal_id_form: active_principal_form,
        principal_id_bytes: active_principal_bytes.to_vec(),
        pq_anchor_commitment: active_pq_anchor_commitment,
        bundle_fingerprint,
        kdf_profile: admitted_bundle.header().kdf_params().kdf_profile(),
        includes_publisher_derivation_seed: has_active_publisher_derivation_seed,
        verified_at_utc_secs,
    })
    .map_err(|_| phase_err(BackupVerificationPhase::ReceiptPersistence))?;

    let receipt_canonical_json_bytes = receipt
        .to_canonical_json_bytes()
        .map_err(|_| phase_err(BackupVerificationPhase::ReceiptPersistence))?;

    let presence_commit_receipt = presence_confirmation_nonce
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .map_err(|_| phase_err(BackupVerificationPhase::ReceiptPersistence))?;

    Ok(RoundTripVerificationOutput {
        status: BackupStatus::Verified,
        persistence_payload: RecoveryConfirmationPersistencePayload {
            receipt,
            receipt_canonical_json_bytes,
            consent_item_name: RECOVERY_CONFIRMATION_CONSENT_ITEM_NAME,
            shown_at_install: RECOVERY_CONFIRMATION_SHOWN_AT_INSTALL,
            xa02_presence_verified: true,
        },
        presence_commit_receipt,
        provenance_status,
    })
}

/// Runs mandatory four-phase zero-plaintext setup round-trip backup verification producing principal-bound `BackupVerificationReceipt` `v1` and `RecoveryConfirmationPersistencePayload` (`IW-05`, `CR-07`, `ST-04`, `SI-19`, `XA-02`).
#[must_use]
pub fn verify_backup_round_trip<'a>(
    deps: RoundTripVerificationDeps<'a>,
    params: RoundTripVerificationParams<'a>,
) -> RoundTripVerificationFuture<'a> {
    Box::pin(execute_verify_backup_round_trip(deps, params))
}
