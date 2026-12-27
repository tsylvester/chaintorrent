//! Deterministic canonical binary AAD encoder and UTF-8 JSON serializer for [`super`].

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::error::RecoveryBundleRefusal;
use crate::settings::ARGON2ID_VERSION_TAG;

use super::interface::{
    AdmittedRecoveryBundle, MAX_RECOVERY_BUNDLE_JSON_BYTES, RECOVERY_BUNDLE_AAD_DOMAIN_TAG,
    RECOVERY_BUNDLE_MASTER_KEY_BYTES, RECOVERY_BUNDLE_NONCE_BYTES, RECOVERY_BUNDLE_SALT_BYTES,
    RecoveryBundleAadHeader, RecoveryBundleBytesReturn, RecoveryBundleKdfParams,
    RecoveryBundleKdfParamsField, RecoveryBundleProvenanceField, RecoveryBundleTopLevelField,
};
use super::records::encode_lowercase_hex;

impl AdmittedRecoveryBundle {
    /// Serializes this bundle's public AAD header into canonical binary AAD bytes.
    pub fn encode_canonical_aad(&self) -> RecoveryBundleBytesReturn {
        encode_canonical_bundle_aad(&self.header)
    }

    /// Serializes this admitted bundle to deterministic UTF-8 JSON (`<= MAX_RECOVERY_BUNDLE_JSON_BYTES`).
    pub fn to_canonical_json_bytes(&self) -> RecoveryBundleBytesReturn {
        let mut root = serde_json::Map::new();
        root.insert(
            RecoveryBundleTopLevelField::BundleVersion.name().to_owned(),
            serde_json::Value::String(self.header.bundle_version().name().to_owned()),
        );
        root.insert(
            RecoveryBundleTopLevelField::PrincipalIdForm
                .name()
                .to_owned(),
            serde_json::Value::String(self.header.principal_id_form().name().to_owned()),
        );
        root.insert(
            RecoveryBundleTopLevelField::PrincipalId.name().to_owned(),
            serde_json::Value::String(encode_lowercase_hex(self.header.principal_id())),
        );
        root.insert(
            RecoveryBundleTopLevelField::SigningScheme.name().to_owned(),
            serde_json::Value::String(self.header.signing_scheme().name().to_owned()),
        );
        root.insert(
            RecoveryBundleTopLevelField::HandshakeCommitmentForm
                .name()
                .to_owned(),
            serde_json::Value::String(self.header.handshake_commitment_form().name().to_owned()),
        );
        root.insert(
            RecoveryBundleTopLevelField::HandshakeCommitment
                .name()
                .to_owned(),
            serde_json::Value::String(encode_lowercase_hex(self.header.handshake_commitment())),
        );
        root.insert(
            RecoveryBundleTopLevelField::PqAnchorCommitmentForm
                .name()
                .to_owned(),
            serde_json::Value::String(self.header.pq_anchor_commitment_form().name().to_owned()),
        );
        root.insert(
            RecoveryBundleTopLevelField::PqAnchorCommitment
                .name()
                .to_owned(),
            serde_json::Value::String(encode_lowercase_hex(self.header.pq_anchor_commitment())),
        );
        root.insert(
            RecoveryBundleTopLevelField::Caip2ChainId.name().to_owned(),
            serde_json::Value::String(self.header.caip2_chain_id().to_owned()),
        );
        root.insert(
            RecoveryBundleTopLevelField::BindingStatusAtBackup
                .name()
                .to_owned(),
            serde_json::Value::String(self.header.binding_status_at_backup().name().to_owned()),
        );
        root.insert(
            RecoveryBundleTopLevelField::HasPublisherDerivationSeed
                .name()
                .to_owned(),
            serde_json::Value::Bool(self.header.has_publisher_derivation_seed()),
        );
        root.insert(
            RecoveryBundleTopLevelField::KdfProfile.name().to_owned(),
            serde_json::Value::String(self.header.kdf_params().kdf_profile().name().to_owned()),
        );
        let mut kdf_obj = serde_json::Map::new();
        match self.header.kdf_params() {
            RecoveryBundleKdfParams::Argon2id { params, salt } => {
                kdf_obj.insert(
                    RecoveryBundleKdfParamsField::Version.name().to_owned(),
                    serde_json::Value::from(ARGON2ID_VERSION_TAG),
                );
                kdf_obj.insert(
                    RecoveryBundleKdfParamsField::MemoryKib.name().to_owned(),
                    serde_json::Value::from(params.memory_kib()),
                );
                kdf_obj.insert(
                    RecoveryBundleKdfParamsField::TimeCost.name().to_owned(),
                    serde_json::Value::from(params.time_cost()),
                );
                kdf_obj.insert(
                    RecoveryBundleKdfParamsField::Lanes.name().to_owned(),
                    serde_json::Value::from(params.lanes()),
                );
                kdf_obj.insert(
                    RecoveryBundleKdfParamsField::Salt.name().to_owned(),
                    serde_json::Value::String(encode_lowercase_hex(&salt)),
                );
                kdf_obj.insert(
                    RecoveryBundleKdfParamsField::OutputBytes.name().to_owned(),
                    serde_json::Value::from(
                        u64::try_from(RECOVERY_BUNDLE_MASTER_KEY_BYTES).unwrap_or(32_u64),
                    ),
                );
            }
            RecoveryBundleKdfParams::RecoveryKeyKmac256 { salt } => {
                kdf_obj.insert(
                    RecoveryBundleKdfParamsField::Salt.name().to_owned(),
                    serde_json::Value::String(encode_lowercase_hex(&salt)),
                );
                kdf_obj.insert(
                    RecoveryBundleKdfParamsField::OutputBytes.name().to_owned(),
                    serde_json::Value::from(
                        u64::try_from(RECOVERY_BUNDLE_MASTER_KEY_BYTES).unwrap_or(32_u64),
                    ),
                );
            }
        }
        root.insert(
            RecoveryBundleTopLevelField::KdfParams.name().to_owned(),
            serde_json::Value::Object(kdf_obj),
        );
        root.insert(
            RecoveryBundleTopLevelField::CipherProfile.name().to_owned(),
            serde_json::Value::String(self.header.cipher_profile().name().to_owned()),
        );
        root.insert(
            RecoveryBundleTopLevelField::Nonce.name().to_owned(),
            serde_json::Value::String(encode_lowercase_hex(self.header.nonce())),
        );
        root.insert(
            RecoveryBundleTopLevelField::KeyCommitment.name().to_owned(),
            serde_json::Value::String(encode_lowercase_hex(&self.key_commitment)),
        );
        root.insert(
            RecoveryBundleTopLevelField::Ciphertext.name().to_owned(),
            serde_json::Value::String(encode_lowercase_hex(&self.ciphertext)),
        );
        root.insert(
            RecoveryBundleTopLevelField::CreatedAtUtcSecs
                .name()
                .to_owned(),
            serde_json::Value::from(self.header.created_at_utc_secs()),
        );
        if let Some(prov) = &self.pq_provenance {
            let mut prov_obj = serde_json::Map::new();
            prov_obj.insert(
                RecoveryBundleProvenanceField::Scheme.name().to_owned(),
                serde_json::Value::String(prov.scheme().name().to_owned()),
            );
            prov_obj.insert(
                RecoveryBundleProvenanceField::Context.name().to_owned(),
                serde_json::Value::String(prov.context().to_owned()),
            );
            prov_obj.insert(
                RecoveryBundleProvenanceField::PublicKey.name().to_owned(),
                serde_json::Value::String(encode_lowercase_hex(prov.mldsa87_public_key())),
            );
            prov_obj.insert(
                RecoveryBundleProvenanceField::Signature.name().to_owned(),
                serde_json::Value::String(encode_lowercase_hex(prov.mldsa87_signature())),
            );
            root.insert(
                RecoveryBundleTopLevelField::PqProvenance.name().to_owned(),
                serde_json::Value::Object(prov_obj),
            );
        }

        let encoded = serde_json::to_vec(&serde_json::Value::Object(root))
            .map_err(|_| RecoveryBundleRefusal::MalformedSyntax)?;
        if encoded.len() > MAX_RECOVERY_BUNDLE_JSON_BYTES {
            return Err(RecoveryBundleRefusal::BytesExceedMaximum {
                actual_bytes: encoded.len(),
                max_bytes: MAX_RECOVERY_BUNDLE_JSON_BYTES,
            });
        }
        Ok(encoded)
    }
}

/// Encodes a validated [`RecoveryBundleAadHeader`] into deterministic canonical binary AAD bytes (`IW-05`, `CR-07`).
pub fn encode_canonical_bundle_aad(header: &RecoveryBundleAadHeader) -> RecoveryBundleBytesReturn {
    let principal_len_u32 = u32::try_from(header.principal_id().len())
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    let caip2_len_u32 = u32::try_from(header.caip2_chain_id().len())
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    let kdf_extra_bytes = match header.kdf_params() {
        RecoveryBundleKdfParams::Argon2id { .. } => 16_usize,
        RecoveryBundleKdfParams::RecoveryKeyKmac256 { .. } => 0_usize,
    };
    let capacity = RECOVERY_BUNDLE_AAD_DOMAIN_TAG
        .len()
        .checked_add(1_usize)
        .and_then(|n| n.checked_add(1_usize))
        .and_then(|n| n.checked_add(4_usize))
        .and_then(|n| n.checked_add(header.principal_id().len()))
        .and_then(|n| n.checked_add(2_usize))
        .and_then(|n| n.checked_add(1_usize))
        .and_then(|n| n.checked_add(BYTES64_IDENTIFIER_BYTES))
        .and_then(|n| n.checked_add(1_usize))
        .and_then(|n| n.checked_add(BYTES64_IDENTIFIER_BYTES))
        .and_then(|n| n.checked_add(4_usize))
        .and_then(|n| n.checked_add(header.caip2_chain_id().len()))
        .and_then(|n| n.checked_add(1_usize))
        .and_then(|n| n.checked_add(1_usize))
        .and_then(|n| n.checked_add(1_usize))
        .and_then(|n| n.checked_add(kdf_extra_bytes))
        .and_then(|n| n.checked_add(RECOVERY_BUNDLE_SALT_BYTES))
        .and_then(|n| n.checked_add(4_usize))
        .and_then(|n| n.checked_add(1_usize))
        .and_then(|n| n.checked_add(RECOVERY_BUNDLE_NONCE_BYTES))
        .and_then(|n| n.checked_add(8_usize))
        .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;

    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(RECOVERY_BUNDLE_AAD_DOMAIN_TAG);
    out.push(header.bundle_version().wire_code());
    out.push(header.principal_id_form().wire_code());
    out.extend_from_slice(&principal_len_u32.to_be_bytes());
    out.extend_from_slice(header.principal_id());
    out.extend_from_slice(&header.signing_scheme().wire_code().to_be_bytes());
    out.push(header.handshake_commitment_form().wire_code());
    out.extend_from_slice(header.handshake_commitment());
    out.push(header.pq_anchor_commitment_form().wire_code());
    out.extend_from_slice(header.pq_anchor_commitment());
    out.extend_from_slice(&caip2_len_u32.to_be_bytes());
    out.extend_from_slice(header.caip2_chain_id().as_bytes());
    out.push(header.binding_status_at_backup().wire_code());
    out.push(u8::from(header.has_publisher_derivation_seed()));
    out.push(header.kdf_params().kdf_profile().wire_code());
    match header.kdf_params() {
        RecoveryBundleKdfParams::Argon2id { params, salt } => {
            out.extend_from_slice(&ARGON2ID_VERSION_TAG.to_be_bytes());
            out.extend_from_slice(&params.memory_kib().to_be_bytes());
            out.extend_from_slice(&params.time_cost().to_be_bytes());
            out.extend_from_slice(&params.lanes().to_be_bytes());
            out.extend_from_slice(&salt);
        }
        RecoveryBundleKdfParams::RecoveryKeyKmac256 { salt } => {
            out.extend_from_slice(&salt);
        }
    }
    let out_bytes_u32 = u32::try_from(RECOVERY_BUNDLE_MASTER_KEY_BYTES)
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    out.extend_from_slice(&out_bytes_u32.to_be_bytes());
    out.push(header.cipher_profile().wire_code());
    out.extend_from_slice(header.nonce());
    out.extend_from_slice(&header.created_at_utc_secs().to_be_bytes());
    Ok(out)
}
