//! `test-support` builders and persisted regression fixtures for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::error::RecoveryBundleRefusal;
use crate::settings::Argon2idPresetIdentifier;

use super::interface::{
    AdmittedRecoveryBundle, AdmittedRecoveryBundleConstructorParams, HOLDER_SEED_BYTES,
    PUBLISHER_DERIVATION_SEED_BYTES, RECOVERY_BUNDLE_AEAD_KEY_BYTES,
    RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES, RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES,
    RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES, RECOVERY_BUNDLE_NONCE_BYTES, RECOVERY_BUNDLE_SALT_BYTES,
    RecoveryBundleAadHeader, RecoveryBundleAadHeaderConstructorParams, RecoveryBundleBindingStatus,
    RecoveryBundleCipherProfile, RecoveryBundleDecryptFramingRegressionCase,
    RecoveryBundleKdfParams, RecoveryBundleParseRegressionCase, RecoveryBundlePqProvenance,
    RecoveryBundlePqProvenanceConstructorParams, RecoveryBundleSealKdfSelection,
    RecoveryBundleSecretMaterial, RecoveryBundleVersion, RecoveryUnlockSecret,
    SealProvenanceSigningParams, SealRecoveryBundleParams, UnsealRecoveryBundleParams,
};

/// Overrides for [`build_recovery_bundle_pq_provenance`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryBundlePqProvenanceOverrides {
    /// Optional `2_592`-byte `ML-DSA-87` public key.
    pub mldsa87_public_key: Option<Vec<u8>>,
    /// Optional `4_627`-byte `ML-DSA-87` signature.
    pub mldsa87_signature: Option<Vec<u8>>,
}

/// Builds a validated [`RecoveryBundlePqProvenance`] fixture.
#[must_use]
pub fn build_recovery_bundle_pq_provenance(
    overrides: RecoveryBundlePqProvenanceOverrides,
) -> RecoveryBundlePqProvenance {
    let params = RecoveryBundlePqProvenanceConstructorParams {
        mldsa87_public_key: overrides
            .mldsa87_public_key
            .unwrap_or_else(|| vec![0x31_u8; ML_DSA_87_PUBLIC_KEY_BYTES]),
        mldsa87_signature: overrides
            .mldsa87_signature
            .unwrap_or_else(|| vec![0x52_u8; ML_DSA_87_SIGNATURE_BYTES]),
    };
    RecoveryBundlePqProvenance::try_new(params).unwrap_or_else(|_| RecoveryBundlePqProvenance {
        mldsa87_public_key: vec![0x31_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
        mldsa87_signature: vec![0x52_u8; ML_DSA_87_SIGNATURE_BYTES],
    })
}

/// Overrides for [`build_recovery_bundle_aad_header`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryBundleAadHeaderOverrides {
    /// Optional bundle version.
    pub bundle_version: Option<RecoveryBundleVersion>,
    /// Optional principal form.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional principal bytes.
    pub principal_id: Option<Vec<u8>>,
    /// Optional handshake signing scheme.
    pub signing_scheme: Option<SignatureSchemeId>,
    /// Optional handshake commitment form.
    pub handshake_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional handshake commitment bytes.
    pub handshake_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional PQ anchor commitment form.
    pub pq_anchor_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional PQ anchor commitment bytes.
    pub pq_anchor_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional CAIP-2 chain identifier.
    pub caip2_chain_id: Option<String>,
    /// Optional binding status at backup export.
    pub binding_status_at_backup: Option<RecoveryBundleBindingStatus>,
    /// Optional publisher derivation seed presence flag.
    pub has_publisher_derivation_seed: Option<bool>,
    /// Optional KDF parameters.
    pub kdf_params: Option<RecoveryBundleKdfParams>,
    /// Optional cipher profile.
    pub cipher_profile: Option<RecoveryBundleCipherProfile>,
    /// Optional `12`-byte AES-GCM nonce.
    pub nonce: Option<[u8; RECOVERY_BUNDLE_NONCE_BYTES]>,
    /// Optional UTC creation timestamp in seconds.
    pub created_at_utc_secs: Option<u64>,
}

/// Builds a validated [`RecoveryBundleAadHeader`] fixture.
#[must_use]
pub fn build_recovery_bundle_aad_header(
    overrides: RecoveryBundleAadHeaderOverrides,
) -> RecoveryBundleAadHeader {
    let principal_id_form = overrides
        .principal_id_form
        .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20);
    let default_principal = match principal_id_form {
        PrincipalIdFormDescriptor::EvmBytes20 => vec![0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        PrincipalIdFormDescriptor::ProtocolBytes64 => vec![0x12_u8; BYTES64_IDENTIFIER_BYTES],
    };
    let params = RecoveryBundleAadHeaderConstructorParams {
        bundle_version: overrides
            .bundle_version
            .unwrap_or(RecoveryBundleVersion::V1),
        principal_id_form,
        principal_id: overrides.principal_id.unwrap_or(default_principal),
        signing_scheme: overrides
            .signing_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        handshake_commitment_form: overrides
            .handshake_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        handshake_commitment: overrides
            .handshake_commitment
            .unwrap_or([0x21_u8; BYTES64_IDENTIFIER_BYTES]),
        pq_anchor_commitment_form: overrides
            .pq_anchor_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        pq_anchor_commitment: overrides
            .pq_anchor_commitment
            .unwrap_or([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(|| String::from("eip155:8453")),
        binding_status_at_backup: overrides
            .binding_status_at_backup
            .unwrap_or(RecoveryBundleBindingStatus::BoundAtExport),
        has_publisher_derivation_seed: overrides.has_publisher_derivation_seed.unwrap_or(false),
        kdf_params: overrides
            .kdf_params
            .unwrap_or_else(|| RecoveryBundleKdfParams::Argon2id {
                params: Argon2idPresetIdentifier::LowRam19MiB.parameter_set(),
                salt: [0x41_u8; RECOVERY_BUNDLE_SALT_BYTES],
            }),
        cipher_profile: overrides
            .cipher_profile
            .unwrap_or(RecoveryBundleCipherProfile::Aes256GcmKmac256Cmt4V1),
        nonce: overrides
            .nonce
            .unwrap_or([0x51_u8; RECOVERY_BUNDLE_NONCE_BYTES]),
        created_at_utc_secs: overrides.created_at_utc_secs.unwrap_or(1_750_000_000_u64),
    };
    RecoveryBundleAadHeader::try_new(params).unwrap_or_else(|_| RecoveryBundleAadHeader {
        bundle_version: RecoveryBundleVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        principal_id: vec![0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        signing_scheme: SignatureSchemeId::MlDsa87,
        handshake_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        handshake_commitment: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
        pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        pq_anchor_commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
        caip2_chain_id: String::from("eip155:8453"),
        binding_status_at_backup: RecoveryBundleBindingStatus::BoundAtExport,
        has_publisher_derivation_seed: false,
        kdf_params: RecoveryBundleKdfParams::Argon2id {
            params: Argon2idPresetIdentifier::LowRam19MiB.parameter_set(),
            salt: [0x41_u8; RECOVERY_BUNDLE_SALT_BYTES],
        },
        cipher_profile: RecoveryBundleCipherProfile::Aes256GcmKmac256Cmt4V1,
        nonce: [0x51_u8; RECOVERY_BUNDLE_NONCE_BYTES],
        created_at_utc_secs: 1_750_000_000_u64,
    })
}

/// Overrides for [`build_admitted_recovery_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmittedRecoveryBundleOverrides {
    /// Optional validated AAD header.
    pub header: Option<RecoveryBundleAadHeader>,
    /// Optional `32`-byte `CMT-4` key commitment.
    pub key_commitment: Option<[u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES]>,
    /// Optional ciphertext bytes.
    pub ciphertext: Option<Vec<u8>>,
    /// Optional `ML-DSA-87` provenance override (`Some(None)` clears provenance).
    pub pq_provenance: Option<Option<RecoveryBundlePqProvenance>>,
}

/// Builds a validated [`AdmittedRecoveryBundle`] fixture.
#[must_use]
pub fn build_admitted_recovery_bundle(
    overrides: AdmittedRecoveryBundleOverrides,
) -> AdmittedRecoveryBundle {
    let header = overrides.header.unwrap_or_else(|| {
        build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides::default())
    });
    let expected_ct_len = if header.has_publisher_derivation_seed() {
        RECOVERY_BUNDLE_CIPHERTEXT_WITH_PUBLISHER_BYTES
    } else {
        RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES
    };
    let ciphertext = overrides
        .ciphertext
        .unwrap_or_else(|| vec![0x61_u8; expected_ct_len]);
    let key_commitment = overrides
        .key_commitment
        .unwrap_or([0x71_u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES]);
    let pq_provenance = overrides.pq_provenance.unwrap_or(None);
    AdmittedRecoveryBundle::try_new(AdmittedRecoveryBundleConstructorParams {
        header: header.clone(),
        key_commitment,
        ciphertext: ciphertext.clone(),
        pq_provenance: pq_provenance.clone(),
    })
    .unwrap_or(AdmittedRecoveryBundle {
        header,
        key_commitment,
        ciphertext,
        pq_provenance,
    })
}

/// Overrides for [`build_recovery_bundle_secret_material`].
#[derive(Default)]
pub struct RecoveryBundleSecretMaterialOverrides {
    /// Optional holder seed wrapper.
    pub holder_seed: Option<SecretWrapper>,
    /// Optional publisher derivation seed override (`Some(None)` clears it).
    pub publisher_derivation_seed: Option<Option<SecretWrapper>>,
}

/// Builds a valid [`RecoveryBundleSecretMaterial`] fixture.
#[must_use]
pub fn build_recovery_bundle_secret_material(
    overrides: RecoveryBundleSecretMaterialOverrides,
) -> RecoveryBundleSecretMaterial {
    let holder_seed = overrides.holder_seed.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: HOLDER_SEED_BYTES,
            }),
            secret_bytes: Some(vec![0x81_u8; HOLDER_SEED_BYTES]),
        })
    });
    let publisher_derivation_seed = overrides.publisher_derivation_seed.unwrap_or(None);
    RecoveryBundleSecretMaterial {
        holder_seed,
        publisher_derivation_seed,
    }
}

/// Builds a valid `32`-byte [`SecretFormDescriptor::PublisherDerivationSeed`] wrapper fixture.
#[must_use]
pub fn build_publisher_derivation_seed_wrapper(fill_byte: u8) -> SecretWrapper {
    let byte = if fill_byte == 0_u8 {
        0x82_u8
    } else {
        fill_byte
    };
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: PUBLISHER_DERIVATION_SEED_BYTES,
        }),
        secret_bytes: Some(vec![byte; PUBLISHER_DERIVATION_SEED_BYTES]),
    })
}

/// Builds a valid [`StageIdempotencyKey`] fixture for `recovery_bundle` tests.
#[must_use]
pub fn build_recovery_bundle_stage_key() -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
}

/// Builds a valid [`ExecutionStageIdempotencyKey`] fixture for `recovery_bundle` tests.
#[must_use]
pub fn build_recovery_bundle_execution_key() -> ExecutionStageIdempotencyKey {
    build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    )
}

/// Overrides for [`build_seal_recovery_bundle_params`].
#[derive(Default)]
pub struct SealRecoveryBundleParamsOverrides {
    /// Optional principal form.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional principal bytes.
    pub principal_id: Option<Vec<u8>>,
    /// Optional handshake signing scheme.
    pub signing_scheme: Option<SignatureSchemeId>,
    /// Optional handshake commitment form.
    pub handshake_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional handshake commitment bytes.
    pub handshake_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional PQ anchor commitment form.
    pub pq_anchor_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional PQ anchor commitment bytes.
    pub pq_anchor_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional CAIP-2 chain id.
    pub caip2_chain_id: Option<String>,
    /// Optional binding status.
    pub binding_status_at_backup: Option<RecoveryBundleBindingStatus>,
    /// Optional KDF selection.
    pub kdf_selection: Option<RecoveryBundleSealKdfSelection>,
    /// Optional UTC creation timestamp in seconds.
    pub created_at_utc_secs: Option<u64>,
    /// Optional execution stage idempotency key.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional provenance signing override.
    pub provenance_signing: Option<Option<SealProvenanceSigningParams>>,
}

/// Builds a [`SealRecoveryBundleParams`] fixture borrowing `unlock_secret`.
#[must_use]
pub fn build_seal_recovery_bundle_params<'a>(
    unlock_secret: &'a RecoveryUnlockSecret,
    overrides: SealRecoveryBundleParamsOverrides,
) -> SealRecoveryBundleParams<'a> {
    let principal_id_form = overrides
        .principal_id_form
        .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20);
    let default_principal = match principal_id_form {
        PrincipalIdFormDescriptor::EvmBytes20 => vec![0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        PrincipalIdFormDescriptor::ProtocolBytes64 => vec![0x12_u8; BYTES64_IDENTIFIER_BYTES],
    };
    SealRecoveryBundleParams {
        principal_id_form,
        principal_id: overrides.principal_id.unwrap_or(default_principal),
        signing_scheme: overrides
            .signing_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        handshake_commitment_form: overrides
            .handshake_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        handshake_commitment: overrides
            .handshake_commitment
            .unwrap_or([0x21_u8; BYTES64_IDENTIFIER_BYTES]),
        pq_anchor_commitment_form: overrides
            .pq_anchor_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        pq_anchor_commitment: overrides
            .pq_anchor_commitment
            .unwrap_or([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(|| String::from("eip155:8453")),
        binding_status_at_backup: overrides
            .binding_status_at_backup
            .unwrap_or(RecoveryBundleBindingStatus::BoundAtExport),
        kdf_selection: overrides
            .kdf_selection
            .unwrap_or(RecoveryBundleSealKdfSelection::RecoveryKeyKmac256),
        created_at_utc_secs: overrides.created_at_utc_secs.unwrap_or(1_750_000_000_u64),
        unlock_secret,
        execution_key: overrides
            .execution_key
            .unwrap_or_else(build_recovery_bundle_execution_key),
        provenance_signing: overrides.provenance_signing.unwrap_or(None),
    }
}

/// Overrides for [`build_unseal_recovery_bundle_params`].
#[derive(Default)]
pub struct UnsealRecoveryBundleParamsOverrides {
    /// Optional stage idempotency key.
    pub stage_key: Option<StageIdempotencyKey>,
}

/// Builds an [`UnsealRecoveryBundleParams`] fixture borrowing `bundle` and `unlock_secret`.
#[must_use]
pub fn build_unseal_recovery_bundle_params<'a>(
    bundle: &'a AdmittedRecoveryBundle,
    unlock_secret: &'a RecoveryUnlockSecret,
    overrides: UnsealRecoveryBundleParamsOverrides,
) -> UnsealRecoveryBundleParams<'a> {
    UnsealRecoveryBundleParams {
        bundle,
        unlock_secret,
        stage_key: overrides
            .stage_key
            .unwrap_or_else(build_recovery_bundle_stage_key),
    }
}

/// Overrides for [`build_recovery_bundle_parse_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryBundleParseRegressionCaseOverrides {
    /// Optional regression case name.
    pub case_name: Option<String>,
    /// Optional raw JSON bytes.
    pub raw_json_bytes: Option<Vec<u8>>,
    /// Optional expected refusal.
    pub expected_refusal: Option<RecoveryBundleRefusal>,
}

/// Builds a [`RecoveryBundleParseRegressionCase`] fixture.
#[must_use]
pub fn build_recovery_bundle_parse_regression_case(
    overrides: RecoveryBundleParseRegressionCaseOverrides,
) -> RecoveryBundleParseRegressionCase {
    RecoveryBundleParseRegressionCase {
        case_name: overrides
            .case_name
            .unwrap_or_else(|| String::from("invalid_utf8_header")),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| vec![0xFF_u8, 0xFE_u8]),
        expected_refusal: overrides
            .expected_refusal
            .unwrap_or(RecoveryBundleRefusal::InvalidUtf8),
    }
}

/// Overrides for [`build_recovery_bundle_decrypt_framing_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryBundleDecryptFramingRegressionCaseOverrides {
    /// Optional regression case name.
    pub case_name: Option<String>,
    /// Optional admitted bundle.
    pub bundle: Option<AdmittedRecoveryBundle>,
    /// Optional AEAD key bytes.
    pub aead_key_bytes: Option<Vec<u8>>,
    /// Optional expected `CMT-4` key commitment.
    pub expected_key_commitment: Option<[u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES]>,
    /// Optional expected refusal.
    pub expected_refusal: Option<RecoveryBundleRefusal>,
}

/// Builds a [`RecoveryBundleDecryptFramingRegressionCase`] fixture.
#[must_use]
pub fn build_recovery_bundle_decrypt_framing_regression_case(
    overrides: RecoveryBundleDecryptFramingRegressionCaseOverrides,
) -> RecoveryBundleDecryptFramingRegressionCase {
    let bundle = overrides.bundle.unwrap_or_else(|| {
        build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides::default())
    });
    let mut mismatched = *bundle.key_commitment();
    if let Some(first) = mismatched.first_mut() {
        *first ^= 0xFF_u8;
    }
    RecoveryBundleDecryptFramingRegressionCase {
        case_name: overrides
            .case_name
            .unwrap_or_else(|| String::from("cmt4_commitment_mismatch")),
        bundle,
        aead_key_bytes: overrides
            .aead_key_bytes
            .unwrap_or_else(|| vec![0x91_u8; RECOVERY_BUNDLE_AEAD_KEY_BYTES]),
        expected_key_commitment: overrides.expected_key_commitment.unwrap_or(mismatched),
        expected_refusal: overrides
            .expected_refusal
            .unwrap_or(RecoveryBundleRefusal::KeyCommitmentMismatch),
    }
}
