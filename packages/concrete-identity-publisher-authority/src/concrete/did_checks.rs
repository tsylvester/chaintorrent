//! Internal `hashing-port/call` and `W3C CID v1.0` / `RFC 9964` `AKP` / JCS DID-anchor verification helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, ExecutionStageIdempotencyKey, IdempotencyScopeKind,
    StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use hashing_port::call::{HashingCallParams, call_hashing};
use hashing_port::declaration::{
    DecodeHashingBytes64DigestParams, HashingByteInputForm, HashingByteInputProduct,
    HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
    HashingCustomizationMode, HashingDigestOutput, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingInput, HashingOperationKind, HashingOutput,
    HashingSecurityTier, HashingStagePlanParams,
};
use hashing_port::error::HashingDisposition;
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityOperationKind,
};
use identity_port::error::{IdentityError, IdentityRecoverableDisposition, IdentityRecoveryAction};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorFormDescriptor, DidDocumentAnchorReceiptParams,
    DidDocumentAnchorView, KeyCommitmentError,
};

use crate::error::{
    DidAnchorRejectionReason, PublisherAuthorityIdentityCause, PublisherAuthorityIdentityError,
    PublisherAuthorityIdentityErrorOutcome, PublisherAuthorityIdentityErrorParams,
};

use super::interface::{
    DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG, PublisherAuthorityIdentityConcrete,
    RFC9964_AKP_THUMBPRINT_DOMAIN_TAG,
};

pub(super) type DidDigestReturn = Result<[u8; BYTES64_IDENTIFIER_BYTES], IdentityError>;

pub(super) fn member_identity_error(
    operation: IdentityOperationKind,
    capability_layer: IdentityCapabilityLayer,
    recovery_action: IdentityRecoveryAction,
    stage_idempotency_key: Option<StageIdempotencyKey>,
    disposition: IdentityRecoverableDisposition,
    cause: PublisherAuthorityIdentityCause,
) -> IdentityError {
    PublisherAuthorityIdentityError::new(PublisherAuthorityIdentityErrorParams {
        operation,
        capability_layer,
        recovery_action,
        stage_idempotency_key,
        cause,
        outcome: PublisherAuthorityIdentityErrorOutcome::Recoverable {
            disposition,
            unconsumed_single_use_inputs: Vec::new(),
        },
    })
    .into_identity_error()
}

pub(super) fn derive_child_stage_key(
    parent: StageIdempotencyKey,
    child_label: &[u8],
) -> StageIdempotencyKey {
    parent
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: child_label,
            issued_at_unix_millis: parent.issued_at_unix_millis(),
        })
        .unwrap_or(parent)
}

pub(super) fn derive_child_exec_key(
    parent: StageIdempotencyKey,
    child_label: &[u8],
) -> ExecutionStageIdempotencyKey {
    let child = derive_child_stage_key(parent, child_label);
    match child.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(exec_key) => exec_key,
        StageIdempotencyKeyNarrowing::SagaRun(_) => {
            unreachable!("InnerFamilyCall child key always narrows to Execution")
        }
    }
}

pub(super) fn compute_digest_bytes64(
    concrete: &PublisherAuthorityIdentityConcrete,
    operation: IdentityOperationKind,
    idempotency_key: StageIdempotencyKey,
    child_label: &[u8],
    domain_tag_bytes: &[u8],
    data: &[u8],
) -> DidDigestReturn {
    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: domain_tag_bytes.to_vec(),
    })
    .map_err(|_| {
        did_anchor_err(
            operation,
            idempotency_key,
            IdentityRecoverableDisposition::PreEffectFailure,
            IdentityRecoveryAction::InspectMemberDiagnostic,
            DidAnchorRejectionReason::JcsDigestConflict,
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        )
    })?;

    let max_payload_bytes = u32::try_from(data.len().max(1)).map_err(|_| {
        did_anchor_err(
            operation,
            idempotency_key,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            DidAnchorRejectionReason::JcsDigestConflict,
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        )
    })?;

    let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role: HashingByteInputRole::DomainMessage,
            max_payload_bytes,
        },
        view: HashingByteInputView {
            input_role: HashingByteInputRole::DomainMessage,
            payload_bytes: data.to_vec(),
        },
    })
    .map_err(|_| {
        did_anchor_err(
            operation,
            idempotency_key,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            DidAnchorRejectionReason::JcsDigestConflict,
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        )
    })?;

    let child_key = derive_child_stage_key(idempotency_key, child_label);
    let output = call_hashing(
        &concrete.deps.hashing_call_deps,
        HashingCallParams {
            identifier: concrete.params.hashing_identifier,
            plan_params: HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                secret_output_form: None,
            },
        },
        HashingPortPayload {
            idempotency_key: child_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(byte_input),
            }),
        },
    )
    .map_err(|hashing_err| {
        let disposition = match hashing_err.disposition() {
            HashingDisposition::ValueRefusal => IdentityRecoverableDisposition::ValueRefusal,
            HashingDisposition::PreEffectFailure
            | HashingDisposition::SettledPostEffectFailure
            | HashingDisposition::AmbiguousInFlightFailure => {
                IdentityRecoverableDisposition::PreEffectFailure
            }
        };
        member_identity_error(
            operation,
            IdentityCapabilityLayer::PostQuantumAnchor,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            Some(idempotency_key),
            disposition,
            PublisherAuthorityIdentityCause::Hashing {
                operation: HashingOperationKind::DigestBytes64,
                source: Box::new(hashing_err),
            },
        )
    })?;

    match output {
        HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::PublicDigest(product),
        } => {
            let decoded = product
                .decode_receipt(DecodeHashingBytes64DigestParams {
                    accepted_form: product.form(),
                })
                .map_err(|_| {
                    did_anchor_err(
                        operation,
                        idempotency_key,
                        IdentityRecoverableDisposition::PreEffectFailure,
                        IdentityRecoveryAction::InspectMemberDiagnostic,
                        DidAnchorRejectionReason::JcsDigestConflict,
                        DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                    )
                })?;
            Ok(decoded.view.digest_bytes)
        }
        HashingOutput::CommitMerkle { .. }
        | HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 {
            digest: HashingDigestOutput::SecretDigest(_),
        }
        | HashingOutput::ExpandXof { .. } => Err(did_anchor_err(
            operation,
            idempotency_key,
            IdentityRecoverableDisposition::PreEffectFailure,
            IdentityRecoveryAction::InspectMemberDiagnostic,
            DidAnchorRejectionReason::JcsDigestConflict,
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        )),
    }
}

fn did_anchor_err(
    operation: IdentityOperationKind,
    idempotency_key: StageIdempotencyKey,
    disposition: IdentityRecoverableDisposition,
    recovery_action: IdentityRecoveryAction,
    reason: DidAnchorRejectionReason,
    did_anchor_form: DidDocumentAnchorFormDescriptor,
) -> IdentityError {
    member_identity_error(
        operation,
        IdentityCapabilityLayer::PostQuantumAnchor,
        recovery_action,
        Some(idempotency_key),
        disposition,
        PublisherAuthorityIdentityCause::DidAnchor {
            reason,
            did_anchor_form,
        },
    )
}

fn json_contains_priv_key(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.contains_key("priv") || map.values().any(json_contains_priv_key)
        }
        serde_json::Value::Array(items) => items.iter().any(json_contains_priv_key),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => false,
    }
}

fn json_mixes_verification_methods(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            (map.contains_key("publicKeyJwk") && map.contains_key("publicKeyMultibase"))
                || map.values().any(json_mixes_verification_methods)
        }
        serde_json::Value::Array(items) => items.iter().any(json_mixes_verification_methods),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => false,
    }
}

fn json_has_envelope_key_agreement(root: &serde_json::Value) -> bool {
    fn search(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(map) => {
                if map.get("type").and_then(serde_json::Value::as_str)
                    == Some("ChainTorrentModuleLweEnvelopeKey2026")
                {
                    return true;
                }
                map.values().any(search)
            }
            serde_json::Value::Array(items) => items.iter().any(search),
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_) => false,
        }
    }
    root.get("keyAgreement").is_some_and(search)
}

fn extract_canonical_akp_jwk_bytes(root: &serde_json::Value) -> Option<Vec<u8>> {
    fn find_akp_jwk(
        value: &serde_json::Value,
    ) -> Option<&serde_json::Map<String, serde_json::Value>> {
        match value {
            serde_json::Value::Object(map) => {
                if map.get("type").and_then(serde_json::Value::as_str) == Some("JsonWebKey")
                    && let Some(serde_json::Value::Object(jwk)) = map.get("publicKeyJwk")
                    && jwk.get("kty").and_then(serde_json::Value::as_str) == Some("AKP")
                    && !jwk.contains_key("priv")
                {
                    return Some(jwk);
                }
                for child in map.values() {
                    if let Some(found) = find_akp_jwk(child) {
                        return Some(found);
                    }
                }
                None
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(found) = find_akp_jwk(item) {
                        return Some(found);
                    }
                }
                None
            }
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::String(_) => None,
        }
    }

    let jwk = find_akp_jwk(root)?;
    let alg = jwk.get("alg").and_then(serde_json::Value::as_str)?;
    let pub_key = jwk.get("pub").and_then(serde_json::Value::as_str)?;
    if alg.is_empty() || pub_key.is_empty() {
        return None;
    }
    let mut canonical = serde_json::Map::new();
    canonical.insert("alg".to_owned(), serde_json::Value::String(alg.to_owned()));
    canonical.insert(
        "kty".to_owned(),
        serde_json::Value::String("AKP".to_owned()),
    );
    canonical.insert(
        "pub".to_owned(),
        serde_json::Value::String(pub_key.to_owned()),
    );
    serde_json::to_vec(&serde_json::Value::Object(canonical)).ok()
}

fn verify_jcs_json_and_digest(
    concrete: &PublisherAuthorityIdentityConcrete,
    operation: IdentityOperationKind,
    idempotency_key: StageIdempotencyKey,
    did_form: DidDocumentAnchorFormDescriptor,
    jcs_json: &str,
    expected_digest: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<serde_json::Value, IdentityError> {
    let parsed: serde_json::Value = serde_json::from_str(jcs_json).map_err(|_| {
        did_anchor_err(
            operation,
            idempotency_key,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            DidAnchorRejectionReason::JcsDigestConflict,
            did_form,
        )
    })?;
    if json_contains_priv_key(&parsed) {
        return Err(did_anchor_err(
            operation,
            idempotency_key,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            DidAnchorRejectionReason::ForbiddenPrivateKey,
            did_form,
        ));
    }
    if json_mixes_verification_methods(&parsed) {
        return Err(did_anchor_err(
            operation,
            idempotency_key,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            DidAnchorRejectionReason::MixedVerificationMethods,
            did_form,
        ));
    }
    if !json_has_envelope_key_agreement(&parsed) {
        return Err(did_anchor_err(
            operation,
            idempotency_key,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            DidAnchorRejectionReason::EnvelopeKeyDiscrepancy,
            did_form,
        ));
    }
    let computed_jcs_digest = compute_digest_bytes64(
        concrete,
        operation,
        idempotency_key,
        b"concrete-identity-publisher-authority.did-jcs-digest.v1",
        DID_JCS_ANCHOR_DIGEST_DOMAIN_TAG,
        jcs_json.as_bytes(),
    )?;
    if computed_jcs_digest != expected_digest {
        return Err(did_anchor_err(
            operation,
            idempotency_key,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            DidAnchorRejectionReason::JcsDigestConflict,
            did_form,
        ));
    }
    Ok(parsed)
}

pub(super) fn verify_did_document_anchor(
    concrete: &PublisherAuthorityIdentityConcrete,
    operation: IdentityOperationKind,
    idempotency_key: StageIdempotencyKey,
    anchor: &DidDocumentAnchor,
) -> DidDigestReturn {
    let did_form = anchor.form_descriptor();
    let decoded = anchor
        .decode_receipt(DidDocumentAnchorReceiptParams {
            accepted_form: did_form,
        })
        .map_err(|key_err| {
            let cause = if matches!(
                key_err,
                KeyCommitmentError::DidDocumentContainsPrivateKeyMaterial
            ) {
                PublisherAuthorityIdentityCause::DidAnchor {
                    reason: DidAnchorRejectionReason::ForbiddenPrivateKey,
                    did_anchor_form: did_form,
                }
            } else if matches!(
                key_err,
                KeyCommitmentError::DidVerificationMethodMixesRepresentations
            ) {
                PublisherAuthorityIdentityCause::DidAnchor {
                    reason: DidAnchorRejectionReason::MixedVerificationMethods,
                    did_anchor_form: did_form,
                }
            } else {
                PublisherAuthorityIdentityCause::Receipt(IdentityDeclarationError::KeyCommitment(
                    key_err,
                ))
            };
            member_identity_error(
                operation,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                cause,
            )
        })?;

    match decoded {
        DidDocumentAnchorView::OnChainJcsDigest(on_chain) => Ok(on_chain.jcs_anchor_digest),
        DidDocumentAnchorView::W3cCidRfc9964AkpProfile(akp) => {
            let parsed = verify_jcs_json_and_digest(
                concrete,
                operation,
                idempotency_key,
                did_form,
                &akp.jcs_canonical_utf8_json,
                akp.jcs_anchor_digest,
            )?;
            let canonical_jwk = extract_canonical_akp_jwk_bytes(&parsed).ok_or_else(|| {
                did_anchor_err(
                    operation,
                    idempotency_key,
                    IdentityRecoverableDisposition::ValueRefusal,
                    IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
                    DidAnchorRejectionReason::AkpThumbprintDivergence,
                    did_form,
                )
            })?;
            let computed_thumbprint = compute_digest_bytes64(
                concrete,
                operation,
                idempotency_key,
                b"concrete-identity-publisher-authority.rfc9964-akp-thumbprint.v1",
                RFC9964_AKP_THUMBPRINT_DOMAIN_TAG,
                &canonical_jwk,
            )?;
            if computed_thumbprint != akp.akp_sha512_thumbprint {
                return Err(did_anchor_err(
                    operation,
                    idempotency_key,
                    IdentityRecoverableDisposition::ValueRefusal,
                    IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
                    DidAnchorRejectionReason::AkpThumbprintDivergence,
                    did_form,
                ));
            }
            Ok(akp.jcs_anchor_digest)
        }
        DidDocumentAnchorView::W3cCidMultikeyDocument(mk) => {
            let _parsed = verify_jcs_json_and_digest(
                concrete,
                operation,
                idempotency_key,
                did_form,
                &mk.jcs_canonical_utf8_json,
                mk.jcs_anchor_digest,
            )?;
            Ok(mk.jcs_anchor_digest)
        }
    }
}
