//! Private additive-versioned `.adapter-meta/` non-secret JSON metadata ledger beneath `{holder_root}/tmp/` for [`super`].

use std::io::Write;
use std::path::{Path, PathBuf};

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind,
};
use filesystem_port::declaration::{PayloadPersistenceKind, PrincipalPermissionFormDescriptor};
use filesystem_port::port::FilesystemEntryKind;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::error::{
    OsFilesystemFailureDetail, OsFilesystemPhase, OsIoFailureKind, OsIoFailureParams,
};
use crate::settings::SAME_VOLUME_STAGING_DIR_NAME;

use super::fs_path::normalize_os_path;
use super::fs_perms::{
    create_exclusive_dir_chain, make_file_writable_for_replace_or_scrub, open_private_write_file,
};
use super::integrity::{compute_metadata_key_hex, decode_hex_fixed, encode_hex_lower};
use super::interface::{OS_FILESYSTEM_METADATA_SCHEMA_VERSION, OS_FILESYSTEM_METADATA_SUBDIR_NAME};

/// Non-secret verified Merkle commitment record stored in `.adapter-meta/` JSON metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StoredMerkleRecord {
    pub(super) form: MerkleRootForm,
    pub(super) root: MerkleRoot,
}

impl StoredMerkleRecord {
    pub(super) fn from_product(
        product: &MerkleRootProduct,
    ) -> Result<Option<Self>, OsFilesystemFailureDetail> {
        let form = product.form();
        let decoded = product
            .decode_receipt(
                protocol_products::merkle_commitment::DecodeMerkleRootParams {
                    accepted_form: form,
                },
            )
            .map_err(|_| OsFilesystemFailureDetail::MerkleCommitmentMismatch {
                path_form_kind:
                    filesystem_port::declaration::FilesystemPathFormKind::ContentAddressedMerkle,
            })?;
        let root_opt = match decoded.view {
            MerkleRootView::PlaintextPublic { root }
            | MerkleRootView::PlaintextKeyed { root, .. }
            | MerkleRootView::Ciphertext { root, .. }
            | MerkleRootView::Sidecar { root, .. }
            | MerkleRootView::ClaimSet { root } => Some(root),
            MerkleRootView::PlaintextAbsent => None,
        };
        Ok(root_opt.map(|root| Self { form, root }))
    }

    pub(super) fn to_product(self) -> Option<MerkleRootProduct> {
        let view = match self.form {
            MerkleRootForm::PlaintextPublic { .. } => {
                MerkleRootView::PlaintextPublic { root: self.root }
            }
            MerkleRootForm::PlaintextKeyed { scheme_id, .. } => MerkleRootView::PlaintextKeyed {
                scheme_id,
                root: self.root,
            },
            MerkleRootForm::PlaintextAbsent { .. } => MerkleRootView::PlaintextAbsent,
            MerkleRootForm::Ciphertext { scheme_id, .. } => MerkleRootView::Ciphertext {
                scheme_id,
                root: self.root,
            },
            MerkleRootForm::Sidecar { scheme_id, .. } => MerkleRootView::Sidecar {
                scheme_id,
                root: self.root,
            },
            MerkleRootForm::ClaimSet { .. } => MerkleRootView::ClaimSet { root: self.root },
        };
        MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: self.form,
            view,
        })
        .ok()
    }
}

/// Non-secret additive-versioned entry metadata record persisted inside `{holder_root}/tmp/.adapter-meta/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EntryMetadataRecord {
    pub(super) schema_version: u32,
    pub(super) entry_kind: FilesystemEntryKind,
    pub(super) byte_length: u64,
    pub(super) integrity_digest: [u8; KEYED_DIGEST_BYTE_LENGTH],
    pub(super) permission_form: PrincipalPermissionFormDescriptor,
    pub(super) persistence_kind: PayloadPersistenceKind,
    pub(super) optional_secret_form: Option<SecretFormDescriptor>,
    pub(super) optional_merkle_record: Option<StoredMerkleRecord>,
    pub(super) permission_widened: bool,
}

impl EntryMetadataRecord {
    pub(super) const fn for_directory(permission_form: PrincipalPermissionFormDescriptor) -> Self {
        Self {
            schema_version: OS_FILESYSTEM_METADATA_SCHEMA_VERSION,
            entry_kind: FilesystemEntryKind::Directory,
            byte_length: 0,
            integrity_digest: [0_u8; KEYED_DIGEST_BYTE_LENGTH],
            permission_form,
            persistence_kind: PayloadPersistenceKind::PublicOrAtRestCiphertext,
            optional_secret_form: None,
            optional_merkle_record: None,
            permission_widened: false,
        }
    }
}

fn secret_form_from_parts(
    material_name: &str,
    declared_byte_length: usize,
) -> Option<SecretFormDescriptor> {
    let kind = SecretMaterialKind::ALL
        .iter()
        .copied()
        .find(|candidate| candidate.name() == material_name)?;
    Some(match kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    })
}

fn merkle_form_tag_and_codec(form: MerkleRootForm) -> (&'static str, MerkleCodecKind) {
    match form {
        MerkleRootForm::PlaintextPublic { codec_kind } => ("plaintext_public", codec_kind),
        MerkleRootForm::PlaintextKeyed { codec_kind, .. } => ("plaintext_keyed", codec_kind),
        MerkleRootForm::PlaintextAbsent { codec_kind } => ("plaintext_absent", codec_kind),
        MerkleRootForm::Ciphertext { codec_kind, .. } => ("ciphertext", codec_kind),
        MerkleRootForm::Sidecar { codec_kind, .. } => ("sidecar", codec_kind),
        MerkleRootForm::ClaimSet { codec_kind } => ("claim_set", codec_kind),
    }
}

fn merkle_form_from_parts(
    tag: &str,
    scheme_id: CommitmentSchemeId,
    codec_kind: MerkleCodecKind,
) -> Option<MerkleRootForm> {
    match tag {
        "plaintext_public" => Some(MerkleRootForm::PlaintextPublic { codec_kind }),
        "plaintext_keyed" => Some(MerkleRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        }),
        "plaintext_absent" => Some(MerkleRootForm::PlaintextAbsent { codec_kind }),
        "ciphertext" => Some(MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        }),
        "sidecar" => Some(MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        }),
        "claim_set" => Some(MerkleRootForm::ClaimSet { codec_kind }),
        _ => None,
    }
}

fn record_to_json(record: &EntryMetadataRecord) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        String::from("schema_version"),
        serde_json::Value::Number(u64::from(record.schema_version).into()),
    );
    map.insert(
        String::from("entry_kind"),
        serde_json::Value::String(String::from(record.entry_kind.name())),
    );
    map.insert(
        String::from("byte_length"),
        serde_json::Value::Number(record.byte_length.into()),
    );
    map.insert(
        String::from("integrity_digest_hex"),
        serde_json::Value::String(encode_hex_lower(&record.integrity_digest)),
    );
    map.insert(
        String::from("permission_form"),
        serde_json::Value::String(String::from(record.permission_form.name())),
    );
    map.insert(
        String::from("persistence_kind"),
        serde_json::Value::String(String::from(record.persistence_kind.name())),
    );
    if let Some(secret_form) = record.optional_secret_form {
        map.insert(
            String::from("secret_material_kind"),
            serde_json::Value::String(String::from(secret_form.material_kind().name())),
        );
        if let Ok(len_u64) = u64::try_from(secret_form.declared_byte_length()) {
            map.insert(
                String::from("secret_declared_byte_length"),
                serde_json::Value::Number(len_u64.into()),
            );
        }
    }
    if let Some(merkle) = record.optional_merkle_record {
        let (tag, codec_kind) = merkle_form_tag_and_codec(merkle.form);
        map.insert(
            String::from("merkle_form_tag"),
            serde_json::Value::String(String::from(tag)),
        );
        map.insert(
            String::from("merkle_codec_kind"),
            serde_json::Value::String(String::from(codec_kind.name())),
        );
        map.insert(
            String::from("merkle_scheme_id"),
            serde_json::Value::String(String::from(merkle.root.scheme_id().name())),
        );
        map.insert(
            String::from("merkle_root_hex"),
            serde_json::Value::String(encode_hex_lower(merkle.root.as_bytes())),
        );
    }
    map.insert(
        String::from("permission_widened"),
        serde_json::Value::Bool(record.permission_widened),
    );
    serde_json::Value::Object(map)
}

fn record_from_json(value: &serde_json::Value) -> Option<EntryMetadataRecord> {
    let map = value.as_object()?;
    let schema_version = u32::try_from(map.get("schema_version")?.as_u64()?).ok()?;
    if schema_version != OS_FILESYSTEM_METADATA_SCHEMA_VERSION {
        return None;
    }
    let entry_kind = FilesystemEntryKind::try_from_name(map.get("entry_kind")?.as_str()?).ok()?;
    let byte_length = map.get("byte_length")?.as_u64()?;
    let integrity_digest =
        decode_hex_fixed::<KEYED_DIGEST_BYTE_LENGTH>(map.get("integrity_digest_hex")?.as_str()?)?;
    let permission_form =
        PrincipalPermissionFormDescriptor::try_from_name(map.get("permission_form")?.as_str()?)
            .ok()?;
    let persistence_kind =
        PayloadPersistenceKind::try_from_name(map.get("persistence_kind")?.as_str()?).ok()?;
    let optional_secret_form = match (
        map.get("secret_material_kind"),
        map.get("secret_declared_byte_length"),
    ) {
        (Some(kind_val), Some(len_val)) => {
            let len_usize = usize::try_from(len_val.as_u64()?).ok()?;
            Some(secret_form_from_parts(kind_val.as_str()?, len_usize)?)
        }
        (None, None) => None,
        _ => return None,
    };
    let optional_merkle_record = match (
        map.get("merkle_form_tag"),
        map.get("merkle_codec_kind"),
        map.get("merkle_scheme_id"),
        map.get("merkle_root_hex"),
    ) {
        (Some(tag_val), Some(codec_val), Some(scheme_val), Some(hex_val)) => {
            let codec_kind = MerkleCodecKind::try_from_name(codec_val.as_str()?).ok()?;
            let scheme_id = CommitmentSchemeId::try_from_name(scheme_val.as_str()?).ok()?;
            let root_bytes = decode_hex_fixed::<MERKLE_ROOT_BYTE_LENGTH>(hex_val.as_str()?)?;
            let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: root_bytes,
            })
            .ok()?;
            let form = merkle_form_from_parts(tag_val.as_str()?, scheme_id, codec_kind)?;
            Some(StoredMerkleRecord { form, root })
        }
        (None, None, None, None) => None,
        _ => return None,
    };
    let permission_widened = map
        .get("permission_widened")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    Some(EntryMetadataRecord {
        schema_version,
        entry_kind,
        byte_length,
        integrity_digest,
        permission_form,
        persistence_kind,
        optional_secret_form,
        optional_merkle_record,
        permission_widened,
    })
}

pub(super) fn metadata_dir_components() -> [String; 2] {
    [
        String::from(SAME_VOLUME_STAGING_DIR_NAME),
        String::from(OS_FILESYSTEM_METADATA_SUBDIR_NAME),
    ]
}

fn metadata_file_path(
    root: &Path,
    logical_key: &str,
) -> Result<PathBuf, OsFilesystemFailureDetail> {
    let key_hex = compute_metadata_key_hex(logical_key)?;
    let path = root
        .join(SAME_VOLUME_STAGING_DIR_NAME)
        .join(OS_FILESYSTEM_METADATA_SUBDIR_NAME)
        .join(format!("m-{key_hex}.json"));
    Ok(normalize_os_path(&path))
}

pub(super) fn write_entry_metadata(
    root: &Path,
    logical_key: &str,
    record: &EntryMetadataRecord,
    phase: OsFilesystemPhase,
) -> Result<(), OsFilesystemFailureDetail> {
    let meta_components = metadata_dir_components();
    let _ = create_exclusive_dir_chain(root, &meta_components, phase)?;
    let final_path = metadata_file_path(root, logical_key)?;
    let key_hex = compute_metadata_key_hex(logical_key)?;
    let tmp_path = normalize_os_path(
        &root
            .join(SAME_VOLUME_STAGING_DIR_NAME)
            .join(OS_FILESYSTEM_METADATA_SUBDIR_NAME)
            .join(format!("m-{key_hex}.tmp")),
    );
    let encoded = serde_json::to_vec(&record_to_json(record)).map_err(|_| {
        OsFilesystemFailureDetail::IoOperation {
            phase,
            io_kind: OsIoFailureKind::InvalidData,
            optional_raw_os_error: None,
        }
    })?;
    let mut file = open_private_write_file(&tmp_path, phase)?;
    file.write_all(&encoded)
        .and_then(|()| file.flush())
        .map_err(|io_error| {
            OsFilesystemFailureDetail::from_io_error(OsIoFailureParams {
                phase,
                io_error: &io_error,
            })
        })?;
    drop(file);
    if final_path.exists() {
        make_file_writable_for_replace_or_scrub(&final_path, phase)?;
    }
    std::fs::rename(&tmp_path, &final_path).map_err(|io_error| {
        OsFilesystemFailureDetail::from_io_error(OsIoFailureParams {
            phase,
            io_error: &io_error,
        })
    })
}

pub(super) fn read_entry_metadata(
    root: &Path,
    logical_key: &str,
    phase: OsFilesystemPhase,
) -> Result<Option<EntryMetadataRecord>, OsFilesystemFailureDetail> {
    let path = metadata_file_path(root, logical_key)?;
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(io_error) if io_error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(io_error) => {
            return Err(OsFilesystemFailureDetail::from_io_error(
                OsIoFailureParams {
                    phase,
                    io_error: &io_error,
                },
            ));
        }
    };
    let parsed: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| OsFilesystemFailureDetail::IoOperation {
            phase,
            io_kind: OsIoFailureKind::InvalidData,
            optional_raw_os_error: None,
        })?;
    let record = record_from_json(&parsed).ok_or(OsFilesystemFailureDetail::IoOperation {
        phase,
        io_kind: OsIoFailureKind::InvalidData,
        optional_raw_os_error: None,
    })?;
    Ok(Some(record))
}

pub(super) fn remove_entry_metadata(
    root: &Path,
    logical_key: &str,
    phase: OsFilesystemPhase,
) -> Result<(), OsFilesystemFailureDetail> {
    let path = metadata_file_path(root, logical_key)?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(io_error) if io_error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(io_error) => Err(OsFilesystemFailureDetail::from_io_error(
            OsIoFailureParams {
                phase,
                io_error: &io_error,
            },
        )),
    }
}
