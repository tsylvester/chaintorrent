//! Reusable `test-support` `<Type>Overrides` and `build_*` builders for [`ClaimVerifierPortSubstitute`] and re-exported port-contract builders and function mock.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimProofClassIdentifier, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    ED25519_PUBLIC_KEY_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    CalldataVerifierPublicKey, CalldataVerifierPublicKeyConstructorParamsOverrides,
    ClaimVerifierMemberDeclaration, ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierUpstreamTargetDescriptor, VerifierKeyFormDescriptor, VerifierKeyRecord,
    VerifierKeyRecordConstructorParamsOverrides, VerifierKeyStatus, VoucherDeduplicationIdentity,
    build_calldata_verifier_public_key, build_claim_verifier_member_declaration,
    build_verifier_key_record,
};

use super::interface::{
    ClaimVerifierPortSubstitute, ClaimVerifierPortSubstituteConstructorParams,
    ClaimVerifierSubstituteServiceMode, SUBSTITUTE_SIGNING_SECRET_BYTES,
    SubstituteProofDigestParams, SubstituteRegisterKeyParams, SubstituteRegisteredKey,
    SubstituteRevokeKeyParams, SubstituteRotateKeyParams, SubstituteUpstreamCatalogKey,
    SubstituteUpstreamClaimSet,
};

pub use super::mock_contract::{
    ClaimVerifierPortContractDepsOverrides, ClaimVerifierPortContractParamsOverrides,
    ClaimVerifierPortContractPayloadOverrides, ClaimVerifierPortContractSuccessReturnOverrides,
    ClaimVerifierPortKeyLifecycleCaseOverrides, ClaimVerifierPortKeyQueryCaseOverrides,
    ClaimVerifierPortOuterEdgeRefusalCaseOverrides, ClaimVerifierPortRoundTripCaseOverrides,
    build_claim_verifier_port_contract_deps, build_claim_verifier_port_contract_params,
    build_claim_verifier_port_contract_payload, build_claim_verifier_port_contract_success_return,
    build_claim_verifier_port_key_lifecycle_case, build_claim_verifier_port_key_query_case,
    build_claim_verifier_port_outer_edge_refusal_case, build_claim_verifier_port_round_trip_case,
    mock_run_claim_verifier_port_contract,
};

pub(super) const DEFAULT_PQ_KEY_ID: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x11_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_CLASSICAL_KEY_ID: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x12_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_ALT_KEY_ID: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x13_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_REPLACEMENT_KEY_ID: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x14_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_CLASSICAL_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x22_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_ALT_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x23_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_REPLACEMENT_COMMITMENT: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x24_u8; BYTES64_IDENTIFIER_BYTES];
const DEFAULT_REGISTRY_EVM_BYTE: u8 = 0x31;
const DEFAULT_VERSION_DIGEST_BYTE: u8 = 0x41;
const DEFAULT_PQ_SIGNING_SECRET_BYTE: u8 = 0xA1;
const DEFAULT_CLASSICAL_SIGNING_SECRET_BYTE: u8 = 0xA2;
const DEFAULT_ALT_SIGNING_SECRET_BYTE: u8 = 0xA3;
const DEFAULT_REPLACEMENT_SIGNING_SECRET_BYTE: u8 = 0xA4;

pub(super) fn default_chain_id() -> Caip2ChainId {
    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(8_453),
    })
}

pub(super) fn default_registry_contract() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([DEFAULT_REGISTRY_EVM_BYTE; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

pub(super) fn default_signing_secret(fill_byte: u8) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: SUBSTITUTE_SIGNING_SECRET_BYTES,
        }),
        secret_bytes: Some(vec![fill_byte; SUBSTITUTE_SIGNING_SECRET_BYTES]),
    })
}

pub(super) fn build_default_classical_registered_key() -> SubstituteRegisteredKey {
    build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
        chain_id: Some(default_chain_id()),
        registry_contract: Some(default_registry_contract()),
        record: Some(build_verifier_key_record(
            VerifierKeyRecordConstructorParamsOverrides {
                verifier_key_id: Some(DEFAULT_CLASSICAL_KEY_ID),
                key_form: Some(VerifierKeyFormDescriptor::BaseDualClassical),
                scheme_id: Some(SignatureSchemeId::Ed25519),
                key_commitment: Some(DEFAULT_CLASSICAL_COMMITMENT),
                status: Some(VerifierKeyStatus::Active),
                validity_window: None,
            },
        )),
        calldata_public_key: Some(build_calldata_verifier_public_key(
            CalldataVerifierPublicKeyConstructorParamsOverrides {
                verifier_key_id: Some(DEFAULT_CLASSICAL_KEY_ID),
                scheme_id: Some(SignatureSchemeId::Ed25519),
                public_key_bytes: Some(vec![0x6B_u8; ED25519_PUBLIC_KEY_BYTES]),
            },
        )),
        signing_secret: Some(default_signing_secret(
            DEFAULT_CLASSICAL_SIGNING_SECRET_BYTE,
        )),
    })
}

pub(super) fn build_default_alternate_registered_key() -> SubstituteRegisteredKey {
    build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
        chain_id: Some(default_chain_id()),
        registry_contract: Some(default_registry_contract()),
        record: Some(build_verifier_key_record(
            VerifierKeyRecordConstructorParamsOverrides {
                verifier_key_id: Some(DEFAULT_ALT_KEY_ID),
                key_form: Some(VerifierKeyFormDescriptor::BoundSchemeAlternate),
                scheme_id: Some(SignatureSchemeId::MlDsa65),
                key_commitment: Some(DEFAULT_ALT_COMMITMENT),
                status: Some(VerifierKeyStatus::Active),
                validity_window: None,
            },
        )),
        calldata_public_key: Some(build_calldata_verifier_public_key(
            CalldataVerifierPublicKeyConstructorParamsOverrides {
                verifier_key_id: Some(DEFAULT_ALT_KEY_ID),
                scheme_id: Some(SignatureSchemeId::MlDsa65),
                public_key_bytes: Some(vec![0x6C_u8; ML_DSA_65_PUBLIC_KEY_BYTES]),
            },
        )),
        signing_secret: Some(default_signing_secret(DEFAULT_ALT_SIGNING_SECRET_BYTE)),
    })
}

/// Optional field overrides for [`build_substitute_registered_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubstituteRegisteredKeyOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement registry contract principal identifier.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement revocable [`VerifierKeyRecord`].
    pub record: Option<VerifierKeyRecord>,
    /// Optional replacement [`CalldataVerifierPublicKey`].
    pub calldata_public_key: Option<CalldataVerifierPublicKey>,
    /// Optional replacement `IdentitySigningKey` [`SecretWrapper`].
    pub signing_secret: Option<SecretWrapper>,
}

/// Builds a valid [`SubstituteRegisteredKey`] defaulting to an active `MlDsa87Primary` registration on `eip155:8453`.
#[must_use]
pub fn build_substitute_registered_key(
    overrides: SubstituteRegisteredKeyOverrides,
) -> SubstituteRegisteredKey {
    SubstituteRegisteredKey {
        chain_id: overrides.chain_id.unwrap_or_else(default_chain_id),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(default_registry_contract),
        record: overrides.record.unwrap_or_else(|| {
            build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides::default())
        }),
        calldata_public_key: overrides.calldata_public_key.unwrap_or_else(|| {
            build_calldata_verifier_public_key(
                CalldataVerifierPublicKeyConstructorParamsOverrides::default(),
            )
        }),
        signing_secret: overrides
            .signing_secret
            .unwrap_or_else(|| default_signing_secret(DEFAULT_PQ_SIGNING_SECRET_BYTE)),
    }
}

/// Optional field overrides for [`build_substitute_upstream_catalog_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubstituteUpstreamCatalogKeyOverrides {
    /// Optional replacement upstream package identifier.
    pub package_identifier: Option<String>,
    /// Optional replacement `64`-byte version-specifier digest.
    pub version_specifier_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`SubstituteUpstreamCatalogKey`] aligned with default upstream target builders.
#[must_use]
pub fn build_substitute_upstream_catalog_key(
    overrides: SubstituteUpstreamCatalogKeyOverrides,
) -> SubstituteUpstreamCatalogKey {
    SubstituteUpstreamCatalogKey {
        package_identifier: overrides
            .package_identifier
            .unwrap_or_else(|| String::from("@chaintorrent/core-pkg")),
        version_specifier_digest: overrides
            .version_specifier_digest
            .unwrap_or([DEFAULT_VERSION_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_substitute_upstream_claim_set`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubstituteUpstreamClaimSetOverrides {
    /// Optional replacement narrowed `CT-MERKLE-512-4K-V1` claim-set root.
    pub claim_set_root: Option<CtMerkle512Root>,
    /// Optional replacement covered escrow record count.
    pub covered_record_count: Option<u32>,
    /// Optional replacement admitted publisher proof class set.
    pub admitted_proof_classes: Option<BTreeSet<ClaimProofClassIdentifier>>,
    /// Optional replacement expected `KMAC256` proof digest (`Option<Option<KeyedDigest>>`).
    pub expected_proof_digest: Option<Option<KeyedDigest>>,
}

/// Builds a valid First-Finder-independent [`SubstituteUpstreamClaimSet`].
#[must_use]
pub fn build_substitute_upstream_claim_set(
    overrides: SubstituteUpstreamClaimSetOverrides,
) -> SubstituteUpstreamClaimSet {
    SubstituteUpstreamClaimSet {
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        covered_record_count: overrides.covered_record_count.unwrap_or(16),
        admitted_proof_classes: overrides
            .admitted_proof_classes
            .unwrap_or_else(|| ClaimProofClassIdentifier::ALL.into_iter().collect()),
        expected_proof_digest: overrides.expected_proof_digest.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_claim_verifier_port_substitute_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`ClaimVerifierMemberDeclaration`].
    pub declaration: Option<ClaimVerifierMemberDeclaration>,
    /// Optional replacement bound signature schemes (`None` defaults to `declaration.required_signature_schemes().clone()`).
    pub bound_signature_schemes: Option<BTreeSet<SignatureSchemeId>>,
    /// Optional replacement initial [`ClaimVerifierSubstituteServiceMode`].
    pub service_mode: Option<ClaimVerifierSubstituteServiceMode>,
    /// Optional replacement initial monotonic `VoucherNonce` counter.
    pub initial_next_voucher_nonce: Option<u64>,
    /// Optional replacement registered verifier key list.
    pub registered_keys: Option<Vec<SubstituteRegisteredKey>>,
    /// Optional replacement upstream claim-set catalog.
    pub upstream_catalog:
        Option<BTreeMap<SubstituteUpstreamCatalogKey, SubstituteUpstreamClaimSet>>,
    /// Optional replacement pre-spent voucher deduplication identities.
    pub pre_spent_vouchers: Option<BTreeSet<VoucherDeduplicationIdentity>>,
}

/// Builds valid [`ClaimVerifierPortSubstituteConstructorParams`] pre-populated with active `MlDsa87Primary`, `BaseDualClassical`, and `BoundSchemeAlternate` keys plus a default upstream catalog entry.
#[must_use]
pub fn build_claim_verifier_port_substitute_constructor_params(
    overrides: ClaimVerifierPortSubstituteConstructorParamsOverrides,
) -> ClaimVerifierPortSubstituteConstructorParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_claim_verifier_member_declaration(
            ClaimVerifierMemberDeclarationConstructorParamsOverrides::default(),
        )
    });
    let bound_signature_schemes = overrides
        .bound_signature_schemes
        .unwrap_or_else(|| declaration.required_signature_schemes().clone());
    ClaimVerifierPortSubstituteConstructorParams {
        declaration,
        bound_signature_schemes,
        service_mode: overrides
            .service_mode
            .unwrap_or(ClaimVerifierSubstituteServiceMode::Healthy),
        initial_next_voucher_nonce: overrides.initial_next_voucher_nonce.unwrap_or(1),
        registered_keys: overrides.registered_keys.unwrap_or_else(|| {
            vec![
                build_substitute_registered_key(SubstituteRegisteredKeyOverrides::default()),
                build_default_classical_registered_key(),
                build_default_alternate_registered_key(),
            ]
        }),
        upstream_catalog: overrides.upstream_catalog.unwrap_or_else(|| {
            BTreeMap::from([(
                build_substitute_upstream_catalog_key(
                    SubstituteUpstreamCatalogKeyOverrides::default(),
                ),
                build_substitute_upstream_claim_set(SubstituteUpstreamClaimSetOverrides::default()),
            )])
        }),
        pre_spent_vouchers: overrides.pre_spent_vouchers.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_substitute_register_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubstituteRegisterKeyParamsOverrides {
    /// Optional replacement [`SubstituteRegisteredKey`].
    pub key: Option<SubstituteRegisteredKey>,
}

/// Builds valid [`SubstituteRegisterKeyParams`] carrying a fresh non-duplicate `MlDsa87Primary` key.
#[must_use]
pub fn build_substitute_register_key_params(
    overrides: SubstituteRegisterKeyParamsOverrides,
) -> SubstituteRegisterKeyParams {
    SubstituteRegisterKeyParams {
        key: overrides.key.unwrap_or_else(|| {
            build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
                record: Some(build_verifier_key_record(
                    VerifierKeyRecordConstructorParamsOverrides {
                        verifier_key_id: Some(DEFAULT_REPLACEMENT_KEY_ID),
                        key_commitment: Some(DEFAULT_REPLACEMENT_COMMITMENT),
                        ..Default::default()
                    },
                )),
                calldata_public_key: Some(build_calldata_verifier_public_key(
                    CalldataVerifierPublicKeyConstructorParamsOverrides {
                        verifier_key_id: Some(DEFAULT_REPLACEMENT_KEY_ID),
                        ..Default::default()
                    },
                )),
                signing_secret: Some(default_signing_secret(
                    DEFAULT_REPLACEMENT_SIGNING_SECRET_BYTE,
                )),
                ..Default::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_substitute_rotate_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubstituteRotateKeyParamsOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement registry contract principal identifier.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement predecessor `64`-byte `verifier_key_id`.
    pub predecessor_verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement active [`SubstituteRegisteredKey`].
    pub replacement_key: Option<SubstituteRegisteredKey>,
}

/// Builds valid [`SubstituteRotateKeyParams`] rotating the default active `MlDsa87Primary` key to a fresh active replacement.
#[must_use]
pub fn build_substitute_rotate_key_params(
    overrides: SubstituteRotateKeyParamsOverrides,
) -> SubstituteRotateKeyParams {
    SubstituteRotateKeyParams {
        chain_id: overrides.chain_id.unwrap_or_else(default_chain_id),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(default_registry_contract),
        predecessor_verifier_key_id: overrides
            .predecessor_verifier_key_id
            .unwrap_or(DEFAULT_PQ_KEY_ID),
        replacement_key: overrides.replacement_key.unwrap_or_else(|| {
            build_substitute_register_key_params(SubstituteRegisterKeyParamsOverrides::default())
                .key
        }),
    }
}

/// Optional field overrides for [`build_substitute_revoke_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubstituteRevokeKeyParamsOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement registry contract principal identifier.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement `64`-byte `verifier_key_id`.
    pub verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds valid [`SubstituteRevokeKeyParams`] targeting the default `MlDsa87Primary` key.
#[must_use]
pub fn build_substitute_revoke_key_params(
    overrides: SubstituteRevokeKeyParamsOverrides,
) -> SubstituteRevokeKeyParams {
    SubstituteRevokeKeyParams {
        chain_id: overrides.chain_id.unwrap_or_else(default_chain_id),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(default_registry_contract),
        verifier_key_id: overrides.verifier_key_id.unwrap_or(DEFAULT_PQ_KEY_ID),
    }
}

/// Optional field overrides for [`build_substitute_proof_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubstituteProofDigestParamsOverrides {
    /// Optional replacement [`ClaimProofClassIdentifier`].
    pub proof_class: Option<ClaimProofClassIdentifier>,
}

/// Builds [`SubstituteProofDigestParams`] from caller-borrowed proof material and upstream target descriptor.
#[must_use]
pub fn build_substitute_proof_digest_params<'a>(
    raw_proof_material: &'a SingleUseWrapper,
    upstream_target: &'a ClaimVerifierUpstreamTargetDescriptor,
    overrides: SubstituteProofDigestParamsOverrides,
) -> SubstituteProofDigestParams<'a> {
    SubstituteProofDigestParams {
        raw_proof_material,
        upstream_target,
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
    }
}

/// Optional field overrides for [`build_claim_verifier_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierPortSubstituteOverrides {
    /// Optional replacement [`ClaimVerifierPortSubstituteConstructorParams`].
    pub constructor_params: Option<ClaimVerifierPortSubstituteConstructorParams>,
}

/// Builds a validated [`ClaimVerifierPortSubstitute`] defaulting to a `Healthy` substitute pre-populated with active `MlDsa87Primary`, `BaseDualClassical`, and `BoundSchemeAlternate` keys plus a default upstream catalog entry.
#[must_use]
pub fn build_claim_verifier_port_substitute(
    overrides: ClaimVerifierPortSubstituteOverrides,
) -> ClaimVerifierPortSubstitute {
    let params = overrides.constructor_params.unwrap_or_else(|| {
        build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides::default(),
        )
    });
    ClaimVerifierPortSubstitute::try_new(params)
        .expect("built ClaimVerifierPortSubstituteConstructorParams satisfy substitute invariants")
}
