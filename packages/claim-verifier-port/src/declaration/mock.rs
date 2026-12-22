//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for verifier keys, deduplication identities, upstream targets, calldata public keys, and re-exported form, plan/declaration, envelope, and `proptest` builders.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, VoucherNonce,
    VoucherNonceConstructorParamsOverrides, build_caip2_chain_id, build_voucher_nonce,
};
use protocol_products::key_commitment::{ML_DSA_87_PUBLIC_KEY_BYTES, SignatureSchemeId};

use super::interface::{VerifierKeyFormDescriptor, VerifierKeyStatus};
use super::interface_records::{
    CalldataVerifierPublicKey, CalldataVerifierPublicKeyConstructorParams,
    ClaimVerifierUpstreamTargetConstructorParams, ClaimVerifierUpstreamTargetDescriptor,
    VerifierKeyRecord, VerifierKeyRecordConstructorParams, VerifierKeySet,
    VerifierKeySetConstructorParams, VerifierKeyValidityWindow,
    VerifierKeyValidityWindowConstructorParams, VoucherDeduplicationIdentity,
    VoucherDeduplicationIdentityConstructorParams,
};

pub use super::mock_envelopes::*;
pub use super::mock_envelopes_output::*;
pub use super::mock_forms::*;
pub use super::mock_plan_decl::*;
pub use super::mock_proptest::*;

pub(super) const DEFAULT_VALID_FROM_UNIX_SECONDS: u64 = 1_700_000_000;
pub(super) const DEFAULT_VALID_UNTIL_UNIX_SECONDS: u64 = 1_700_100_000;
pub(super) const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 15_000;
pub(super) const DEFAULT_VOUCHER_TTL_SECONDS: u64 = 3_600;
pub(super) const DEFAULT_MAX_COVERED_RECORDS: u32 = 64;
pub(super) const DEFAULT_MAX_KEYS_RETURNED: u16 = 32;
pub(super) const DEFAULT_PROOF_MATERIAL_BYTES: usize = 32;
pub(super) const DEFAULT_PQ_KEY_ID_BYTE: u8 = 0x11;
pub(super) const DEFAULT_CLASSICAL_KEY_ID_BYTE: u8 = 0x12;
pub(super) const DEFAULT_PQ_KEY_COMMITMENT_BYTE: u8 = 0x21;
pub(super) const DEFAULT_CLASSICAL_KEY_COMMITMENT_BYTE: u8 = 0x22;
pub(super) const DEFAULT_REGISTRY_EVM_BYTE: u8 = 0x31;
pub(super) const DEFAULT_VERSION_DIGEST_BYTE: u8 = 0x41;

pub(super) const fn default_proof_material_form() -> SingleUseFormDescriptor {
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: DEFAULT_PROOF_MATERIAL_BYTES,
        },
    }
}

/// Optional field overrides for [`build_verifier_key_validity_window_constructor_params`] and [`build_verifier_key_validity_window`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifierKeyValidityWindowConstructorParamsOverrides {
    /// Optional replacement `valid_from_unix_seconds`.
    pub valid_from_unix_seconds: Option<u64>,
    /// Optional replacement `valid_until_unix_seconds`.
    pub valid_until_unix_seconds: Option<u64>,
}

/// Builds valid [`VerifierKeyValidityWindowConstructorParams`].
#[must_use]
pub fn build_verifier_key_validity_window_constructor_params(
    overrides: VerifierKeyValidityWindowConstructorParamsOverrides,
) -> VerifierKeyValidityWindowConstructorParams {
    VerifierKeyValidityWindowConstructorParams {
        valid_from_unix_seconds: overrides
            .valid_from_unix_seconds
            .unwrap_or(DEFAULT_VALID_FROM_UNIX_SECONDS),
        valid_until_unix_seconds: overrides
            .valid_until_unix_seconds
            .unwrap_or(DEFAULT_VALID_UNTIL_UNIX_SECONDS),
    }
}

/// Builds a real validated [`VerifierKeyValidityWindow`].
#[must_use]
pub fn build_verifier_key_validity_window(
    overrides: VerifierKeyValidityWindowConstructorParamsOverrides,
) -> VerifierKeyValidityWindow {
    VerifierKeyValidityWindow::try_new(build_verifier_key_validity_window_constructor_params(
        overrides,
    ))
    .expect("built VerifierKeyValidityWindowConstructorParams satisfy non-zero range invariants")
}

/// Optional field overrides for [`build_verifier_key_record_constructor_params`] and [`build_verifier_key_record`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifierKeyRecordConstructorParamsOverrides {
    /// Optional replacement `64`-byte `verifier_key_id`.
    pub verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`VerifierKeyFormDescriptor`].
    pub key_form: Option<VerifierKeyFormDescriptor>,
    /// Optional replacement [`SignatureSchemeId`].
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte `key_commitment`.
    pub key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`VerifierKeyStatus`].
    pub status: Option<VerifierKeyStatus>,
    /// Optional replacement [`VerifierKeyValidityWindow`].
    pub validity_window: Option<VerifierKeyValidityWindow>,
}

/// Builds valid [`VerifierKeyRecordConstructorParams`] defaulting to an active `MlDsa87Primary` record.
#[must_use]
pub fn build_verifier_key_record_constructor_params(
    overrides: VerifierKeyRecordConstructorParamsOverrides,
) -> VerifierKeyRecordConstructorParams {
    let key_form = overrides
        .key_form
        .unwrap_or(VerifierKeyFormDescriptor::MlDsa87Primary);
    let default_scheme = match key_form {
        VerifierKeyFormDescriptor::MlDsa87Primary => SignatureSchemeId::MlDsa87,
        VerifierKeyFormDescriptor::BaseDualClassical => SignatureSchemeId::Ed25519,
        VerifierKeyFormDescriptor::BoundSchemeAlternate => SignatureSchemeId::MlDsa65,
    };
    VerifierKeyRecordConstructorParams {
        verifier_key_id: overrides
            .verifier_key_id
            .unwrap_or([DEFAULT_PQ_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        key_form,
        scheme_id: overrides.scheme_id.unwrap_or(default_scheme),
        key_commitment: overrides
            .key_commitment
            .unwrap_or([DEFAULT_PQ_KEY_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        status: overrides.status.unwrap_or(VerifierKeyStatus::Active),
        validity_window: overrides.validity_window.unwrap_or_else(|| {
            build_verifier_key_validity_window(
                VerifierKeyValidityWindowConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a real validated [`VerifierKeyRecord`].
#[must_use]
pub fn build_verifier_key_record(
    overrides: VerifierKeyRecordConstructorParamsOverrides,
) -> VerifierKeyRecord {
    VerifierKeyRecord::try_new(build_verifier_key_record_constructor_params(overrides))
        .expect("built VerifierKeyRecordConstructorParams satisfy VerifierKeyRecord invariants")
}

/// Optional field overrides for [`build_verifier_key_set_constructor_params`] and [`build_verifier_key_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifierKeySetConstructorParamsOverrides {
    /// Optional replacement vector of [`VerifierKeyRecord`] entries.
    pub records: Option<Vec<VerifierKeyRecord>>,
}

/// Builds valid [`VerifierKeySetConstructorParams`] containing one active `MlDsa87Primary` record by default.
#[must_use]
pub fn build_verifier_key_set_constructor_params(
    overrides: VerifierKeySetConstructorParamsOverrides,
) -> VerifierKeySetConstructorParams {
    VerifierKeySetConstructorParams {
        records: overrides.records.unwrap_or_else(|| {
            vec![build_verifier_key_record(
                VerifierKeyRecordConstructorParamsOverrides::default(),
            )]
        }),
    }
}

/// Builds a real validated [`VerifierKeySet`].
#[must_use]
pub fn build_verifier_key_set(
    overrides: VerifierKeySetConstructorParamsOverrides,
) -> VerifierKeySet {
    VerifierKeySet::try_new(build_verifier_key_set_constructor_params(overrides))
        .expect("built VerifierKeySetConstructorParams satisfy VerifierKeySet invariants")
}

/// Optional field overrides for [`build_voucher_deduplication_identity_constructor_params`] and [`build_voucher_deduplication_identity`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VoucherDeduplicationIdentityConstructorParamsOverrides {
    /// Optional replacement [`Caip2ChainId`].
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement registry contract [`PrincipalId`].
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement `64`-byte `verifier_key_id`.
    pub verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement explicit [`VoucherNonce`].
    pub voucher_nonce: Option<VoucherNonce>,
}

/// Builds valid [`VoucherDeduplicationIdentityConstructorParams`].
#[must_use]
pub fn build_voucher_deduplication_identity_constructor_params(
    overrides: VoucherDeduplicationIdentityConstructorParamsOverrides,
) -> VoucherDeduplicationIdentityConstructorParams {
    VoucherDeduplicationIdentityConstructorParams {
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(8_453),
            })
        }),
        registry_contract: overrides.registry_contract.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some([DEFAULT_REGISTRY_EVM_BYTE; EVM_PRINCIPAL_ID_BYTES]),
                    }),
                )),
            })
        }),
        verifier_key_id: overrides
            .verifier_key_id
            .unwrap_or([DEFAULT_PQ_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        voucher_nonce: overrides.voucher_nonce.unwrap_or_else(|| {
            build_voucher_nonce(VoucherNonceConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a real validated [`VoucherDeduplicationIdentity`].
#[must_use]
pub fn build_voucher_deduplication_identity(
    overrides: VoucherDeduplicationIdentityConstructorParamsOverrides,
) -> VoucherDeduplicationIdentity {
    VoucherDeduplicationIdentity::try_new(build_voucher_deduplication_identity_constructor_params(
        overrides,
    ))
    .expect(
        "built VoucherDeduplicationIdentityConstructorParams satisfy namespace and key invariants",
    )
}

/// Optional field overrides for [`build_claim_verifier_upstream_target_constructor_params`] and [`build_claim_verifier_upstream_target_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierUpstreamTargetConstructorParamsOverrides {
    /// Optional replacement printable-ASCII `package_identifier`.
    pub package_identifier: Option<String>,
    /// Optional replacement `64`-byte `version_specifier_digest`.
    pub version_specifier_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `requested_max_covered_records`.
    pub requested_max_covered_records: Option<u32>,
}

/// Builds valid [`ClaimVerifierUpstreamTargetConstructorParams`].
#[must_use]
pub fn build_claim_verifier_upstream_target_constructor_params(
    overrides: ClaimVerifierUpstreamTargetConstructorParamsOverrides,
) -> ClaimVerifierUpstreamTargetConstructorParams {
    ClaimVerifierUpstreamTargetConstructorParams {
        package_identifier: overrides
            .package_identifier
            .unwrap_or_else(|| String::from("@chaintorrent/core-pkg")),
        version_specifier_digest: overrides
            .version_specifier_digest
            .unwrap_or([DEFAULT_VERSION_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        requested_max_covered_records: overrides
            .requested_max_covered_records
            .unwrap_or(DEFAULT_MAX_COVERED_RECORDS),
    }
}

/// Builds a real validated [`ClaimVerifierUpstreamTargetDescriptor`].
#[must_use]
pub fn build_claim_verifier_upstream_target_descriptor(
    overrides: ClaimVerifierUpstreamTargetConstructorParamsOverrides,
) -> ClaimVerifierUpstreamTargetDescriptor {
    ClaimVerifierUpstreamTargetDescriptor::try_new(
        build_claim_verifier_upstream_target_constructor_params(overrides),
    )
    .expect("built ClaimVerifierUpstreamTargetConstructorParams satisfy PC-04 invariants")
}

/// Optional field overrides for [`build_calldata_verifier_public_key_constructor_params`] and [`build_calldata_verifier_public_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CalldataVerifierPublicKeyConstructorParamsOverrides {
    /// Optional replacement `64`-byte `verifier_key_id`.
    pub verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`SignatureSchemeId`].
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement canonical `public_key_bytes`.
    pub public_key_bytes: Option<Vec<u8>>,
}

/// Builds valid [`CalldataVerifierPublicKeyConstructorParams`] defaulting to `MlDsa87` with `2_592` non-zero bytes.
#[must_use]
pub fn build_calldata_verifier_public_key_constructor_params(
    overrides: CalldataVerifierPublicKeyConstructorParamsOverrides,
) -> CalldataVerifierPublicKeyConstructorParams {
    let scheme_id = overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87);
    let default_len = if scheme_id == SignatureSchemeId::MlDsa87 {
        ML_DSA_87_PUBLIC_KEY_BYTES
    } else {
        scheme_id.public_key_byte_bounds().min_bytes
    };
    CalldataVerifierPublicKeyConstructorParams {
        verifier_key_id: overrides
            .verifier_key_id
            .unwrap_or([DEFAULT_PQ_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        scheme_id,
        public_key_bytes: overrides
            .public_key_bytes
            .unwrap_or_else(|| vec![0x5A_u8; default_len]),
    }
}

/// Builds a real validated [`CalldataVerifierPublicKey`].
#[must_use]
pub fn build_calldata_verifier_public_key(
    overrides: CalldataVerifierPublicKeyConstructorParamsOverrides,
) -> CalldataVerifierPublicKey {
    CalldataVerifierPublicKey::try_new(build_calldata_verifier_public_key_constructor_params(
        overrides,
    ))
    .expect("built CalldataVerifierPublicKeyConstructorParams satisfy CT-KEY-COMMIT-V1 framing")
}
