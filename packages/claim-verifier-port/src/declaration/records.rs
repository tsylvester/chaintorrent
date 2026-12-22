//! Validated constructors, read accessors, and invariant checks for verifier keys, key sets, deduplication identities, upstream targets, and calldata verifier public keys.

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ClaimVoucherFormDescriptor, VoucherNonce,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    MAX_COVERED_ESCROW_RECORDS, MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, MAX_VERIFIER_KEYS_PER_QUERY,
    MIN_COVERED_ESCROW_RECORDS, MIN_PROOF_MATERIAL_BYTES, MIN_UNIX_TIMESTAMP_SECONDS,
    VerifierKeyFormDescriptor, VerifierKeyStatus,
};
use super::interface_error::{ClaimVerifierDeclarationError, InternalCheckReturn};
use super::interface_records::{
    CalldataVerifierPublicKey, CalldataVerifierPublicKeyConstructorParams,
    CalldataVerifierPublicKeyReturn, ClaimVerifierUpstreamTargetConstructorParams,
    ClaimVerifierUpstreamTargetDescriptor, ClaimVerifierUpstreamTargetReturn, VerifierKeyRecord,
    VerifierKeyRecordConstructorParams, VerifierKeyRecordReturn, VerifierKeySet,
    VerifierKeySetConstructorParams, VerifierKeySetReturn, VerifierKeyValidityWindow,
    VerifierKeyValidityWindowConstructorParams, VerifierKeyValidityWindowReturn,
    VoucherDeduplicationIdentity, VoucherDeduplicationIdentityConstructorParams,
    VoucherDeduplicationIdentityReturn,
};

pub(super) const fn expected_principal_for_namespace(
    namespace: Caip2ChainNamespace,
) -> PrincipalIdFormDescriptor {
    match namespace {
        Caip2ChainNamespace::Eip155 => PrincipalIdFormDescriptor::EvmBytes20,
        Caip2ChainNamespace::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
    }
}

pub(super) fn check_namespace_principal_coherence(
    namespace: Caip2ChainNamespace,
    principal_form: PrincipalIdFormDescriptor,
) -> InternalCheckReturn {
    if principal_form != expected_principal_for_namespace(namespace) {
        return Err(
            ClaimVerifierDeclarationError::NamespacePrincipalFormMismatch {
                namespace,
                principal_form,
            },
        );
    }
    Ok(())
}

pub(super) fn check_voucher_form_coherence(
    voucher_form: ClaimVoucherFormDescriptor,
    namespace: Caip2ChainNamespace,
    principal_form: PrincipalIdFormDescriptor,
) -> InternalCheckReturn {
    let (expected_ns, expected_principal) = match voucher_form {
        ClaimVoucherFormDescriptor::BaseDualSigned => (
            Caip2ChainNamespace::Eip155,
            PrincipalIdFormDescriptor::EvmBytes20,
        ),
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => (
            Caip2ChainNamespace::ChainPq,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
    };
    if namespace != expected_ns {
        return Err(
            ClaimVerifierDeclarationError::VoucherFormNamespaceMismatch {
                voucher_form,
                namespace,
            },
        );
    }
    if principal_form != expected_principal {
        return Err(
            ClaimVerifierDeclarationError::VoucherFormPrincipalMismatch {
                voucher_form,
                principal_form,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_proof_material_form(
    form_descriptor: SingleUseFormDescriptor,
    max_bytes: usize,
) -> InternalCheckReturn {
    if form_descriptor.scope() != SingleUseScope::Unscoped
        || form_descriptor.material_kind() != Some(SecretMaterialKind::VerificationSecret)
    {
        return Err(ClaimVerifierDeclarationError::InvalidProofMaterialForm { form_descriptor });
    }
    let declared = form_descriptor.declared_byte_length();
    if !(MIN_PROOF_MATERIAL_BYTES..=max_bytes).contains(&declared) {
        return Err(
            ClaimVerifierDeclarationError::ProofMaterialByteLimitOutOfBounds {
                actual_bytes: declared,
                min_bytes: MIN_PROOF_MATERIAL_BYTES,
                max_bytes,
            },
        );
    }
    Ok(())
}

impl VerifierKeyValidityWindow {
    /// Validates and constructs a non-empty closed Unix validity window (`PC-07`).
    pub fn try_new(
        params: VerifierKeyValidityWindowConstructorParams,
    ) -> VerifierKeyValidityWindowReturn {
        if params.valid_from_unix_seconds < MIN_UNIX_TIMESTAMP_SECONDS {
            return Err(ClaimVerifierDeclarationError::ZeroValidityWindowStart);
        }
        if params.valid_until_unix_seconds <= params.valid_from_unix_seconds {
            return Err(ClaimVerifierDeclarationError::InvalidValidityWindowRange {
                valid_from_unix_seconds: params.valid_from_unix_seconds,
                valid_until_unix_seconds: params.valid_until_unix_seconds,
            });
        }
        Ok(Self {
            valid_from_unix_seconds: params.valid_from_unix_seconds,
            valid_until_unix_seconds: params.valid_until_unix_seconds,
        })
    }

    /// Returns the inclusive validity-window start Unix timestamp in seconds.
    #[must_use]
    pub const fn valid_from_unix_seconds(self) -> u64 {
        self.valid_from_unix_seconds
    }

    /// Returns the inclusive validity-window end Unix timestamp in seconds.
    #[must_use]
    pub const fn valid_until_unix_seconds(self) -> u64 {
        self.valid_until_unix_seconds
    }

    /// Returns `true` when `unix_seconds` lies within `[valid_from_unix_seconds, valid_until_unix_seconds]`.
    #[must_use]
    pub const fn contains_timestamp(self, unix_seconds: u64) -> bool {
        self.valid_from_unix_seconds <= unix_seconds
            && unix_seconds <= self.valid_until_unix_seconds
    }

    /// Returns `true` when `[issued_at_unix_seconds, expires_at_unix_seconds]` is strictly ordered and contained wholly within this key window.
    #[must_use]
    pub const fn contains_voucher_window(
        self,
        issued_at_unix_seconds: u64,
        expires_at_unix_seconds: u64,
    ) -> bool {
        issued_at_unix_seconds < expires_at_unix_seconds
            && issued_at_unix_seconds >= self.valid_from_unix_seconds
            && expires_at_unix_seconds <= self.valid_until_unix_seconds
    }
}

impl VerifierKeyRecord {
    /// Validates and constructs a revocable on-chain `VerifierKeys` record (`PC-07`).
    pub fn try_new(params: VerifierKeyRecordConstructorParams) -> VerifierKeyRecordReturn {
        if params.verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ClaimVerifierDeclarationError::ZeroVerifierKeyId);
        }
        if params.key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ClaimVerifierDeclarationError::ZeroVerifierKeyCommitment);
        }
        if !params.key_form.admits_scheme(params.scheme_id) {
            return Err(ClaimVerifierDeclarationError::SchemeDisallowedForKeyForm {
                key_form: params.key_form,
                scheme_id: params.scheme_id,
            });
        }
        Ok(Self {
            verifier_key_id: params.verifier_key_id,
            key_form: params.key_form,
            scheme_id: params.scheme_id,
            key_commitment: params.key_commitment,
            status: params.status,
            validity_window: params.validity_window,
        })
    }

    /// Returns the `64`-byte verifier key identifier.
    #[must_use]
    pub const fn verifier_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.verifier_key_id
    }

    /// Returns the closed verifier key form descriptor.
    #[must_use]
    pub const fn key_form(self) -> VerifierKeyFormDescriptor {
        self.key_form
    }

    /// Returns the bound signature scheme identifier.
    #[must_use]
    pub const fn scheme_id(self) -> SignatureSchemeId {
        self.scheme_id
    }

    /// Returns the `64`-byte `CT-KEY-COMMIT-V1` public-key commitment.
    #[must_use]
    pub const fn key_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.key_commitment
    }

    /// Returns the current lifecycle status (`Active`, `Rotated`, or `Revoked`).
    #[must_use]
    pub const fn status(self) -> VerifierKeyStatus {
        self.status
    }

    /// Returns the validated closed validity window for this key.
    #[must_use]
    pub const fn validity_window(self) -> VerifierKeyValidityWindow {
        self.validity_window
    }

    /// Returns `true` solely when this key is `Active` and `unix_seconds` falls inside its validity window.
    #[must_use]
    pub const fn admits_issuance_at(self, unix_seconds: u64) -> bool {
        self.status.admits_issuance() && self.validity_window.contains_timestamp(unix_seconds)
    }

    /// Returns `true` solely for policy-admitted non-revoked keys whose validity window encloses the voucher window and contains `verification_unix_seconds` (`PC-07`).
    #[must_use]
    pub const fn admits_verification_at(
        self,
        issued_at_unix_seconds: u64,
        expires_at_unix_seconds: u64,
        verification_unix_seconds: u64,
        allow_rotated: bool,
    ) -> bool {
        self.status.admits_verification(allow_rotated)
            && self
                .validity_window
                .contains_voucher_window(issued_at_unix_seconds, expires_at_unix_seconds)
            && issued_at_unix_seconds <= verification_unix_seconds
            && verification_unix_seconds <= expires_at_unix_seconds
    }
}

impl VerifierKeySet {
    /// Validates bounded non-empty unique-ID records and constructs a deterministic `BTreeMap`-backed [`VerifierKeySet`] (`PC-07`).
    pub fn try_new(params: VerifierKeySetConstructorParams) -> VerifierKeySetReturn {
        if params.records.is_empty() {
            return Err(ClaimVerifierDeclarationError::EmptyVerifierKeySet);
        }
        let max_count = usize::from(MAX_VERIFIER_KEYS_PER_QUERY);
        if params.records.len() > max_count {
            return Err(
                ClaimVerifierDeclarationError::VerifierKeySetExceedsMaximum {
                    actual_count: params.records.len(),
                    max_count,
                },
            );
        }
        let mut records = BTreeMap::new();
        for record in params.records {
            if records.insert(*record.verifier_key_id(), record).is_some() {
                return Err(ClaimVerifierDeclarationError::DuplicateVerifierKeyId);
            }
        }
        Ok(Self { records })
    }

    /// Returns the deterministic `BTreeMap` of registered verifier key records keyed by `verifier_key_id`.
    #[must_use]
    pub fn records(&self) -> &BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], VerifierKeyRecord> {
        &self.records
    }

    /// Looks up a registered verifier key record by its `64`-byte `verifier_key_id`.
    #[must_use]
    pub fn get(
        &self,
        verifier_key_id: &[u8; BYTES64_IDENTIFIER_BYTES],
    ) -> Option<&VerifierKeyRecord> {
        self.records.get(verifier_key_id)
    }

    /// Returns the number of registered verifier key records (`1..=MAX_VERIFIER_KEYS_PER_QUERY`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if the set holds zero records (always `false` on a validated [`VerifierKeySet`]).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl VoucherDeduplicationIdentity {
    /// Validates namespace-to-principal width coherence and non-zero `verifier_key_id` to build a signature-byte-independent replay key (`PC-03`, `X33`).
    pub fn try_new(
        params: VoucherDeduplicationIdentityConstructorParams,
    ) -> VoucherDeduplicationIdentityReturn {
        check_namespace_principal_coherence(
            params.chain_id.namespace(),
            params.registry_contract.form_descriptor(),
        )?;
        if params.verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ClaimVerifierDeclarationError::ZeroVerifierKeyId);
        }
        Ok(Self {
            chain_id: params.chain_id,
            registry_contract: params.registry_contract,
            verifier_key_id: params.verifier_key_id,
            voucher_nonce: params.voucher_nonce,
        })
    }

    /// Returns the `CAIP-2` chain identifier.
    #[must_use]
    pub fn chain_id(&self) -> &Caip2ChainId {
        &self.chain_id
    }

    /// Returns the registry contract principal identifier.
    #[must_use]
    pub fn registry_contract(&self) -> &PrincipalId {
        &self.registry_contract
    }

    /// Returns the `64`-byte post-quantum attestor `verifier_key_id`.
    #[must_use]
    pub const fn verifier_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.verifier_key_id
    }

    /// Returns the explicit `X33` [`VoucherNonce`].
    #[must_use]
    pub const fn voucher_nonce(&self) -> VoucherNonce {
        self.voucher_nonce
    }
}

impl ClaimVerifierUpstreamTargetDescriptor {
    /// Validates printable-ASCII package identifier, non-zero digest, and bounded record count (`PC-04`).
    pub fn try_new(
        params: ClaimVerifierUpstreamTargetConstructorParams,
    ) -> ClaimVerifierUpstreamTargetReturn {
        if params.package_identifier.is_empty() {
            return Err(ClaimVerifierDeclarationError::EmptyUpstreamPackageIdentifier);
        }
        if params.package_identifier.len() > MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES {
            return Err(
                ClaimVerifierDeclarationError::UpstreamPackageIdentifierExceedsMaximum {
                    actual_bytes: params.package_identifier.len(),
                    max_bytes: MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES,
                },
            );
        }
        for (byte_offset, &byte) in params.package_identifier.as_bytes().iter().enumerate() {
            if !(0x21_u8..=0x7E_u8).contains(&byte) {
                return Err(
                    ClaimVerifierDeclarationError::InvalidUpstreamPackageIdentifierCharacter {
                        byte_offset,
                    },
                );
            }
        }
        if params.version_specifier_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ClaimVerifierDeclarationError::ZeroVersionSpecifierDigest);
        }
        if !(MIN_COVERED_ESCROW_RECORDS..=MAX_COVERED_ESCROW_RECORDS)
            .contains(&params.requested_max_covered_records)
        {
            return Err(
                ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                    actual_count: params.requested_max_covered_records,
                    min_count: MIN_COVERED_ESCROW_RECORDS,
                    max_count: MAX_COVERED_ESCROW_RECORDS,
                },
            );
        }
        Ok(Self {
            package_identifier: params.package_identifier,
            version_specifier_digest: params.version_specifier_digest,
            requested_max_covered_records: params.requested_max_covered_records,
        })
    }

    /// Returns the validated printable-ASCII upstream package identifier.
    #[must_use]
    pub fn package_identifier(&self) -> &str {
        &self.package_identifier
    }

    /// Returns the non-zero `64`-byte upstream version-specifier metadata digest.
    #[must_use]
    pub const fn version_specifier_digest(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.version_specifier_digest
    }

    /// Returns the requested maximum covered escrow record count.
    #[must_use]
    pub const fn requested_max_covered_records(&self) -> u32 {
        self.requested_max_covered_records
    }
}

impl CalldataVerifierPublicKey {
    /// Validates non-zero key ID and public-key bytes, and frames its `CT-KEY-COMMIT-V1` commitment preimage (`PC-07`).
    pub fn try_new(
        params: CalldataVerifierPublicKeyConstructorParams,
    ) -> CalldataVerifierPublicKeyReturn {
        if params.verifier_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(ClaimVerifierDeclarationError::ZeroVerifierKeyId);
        }
        if params.public_key_bytes.is_empty()
            || params.public_key_bytes.iter().all(|&byte| byte == 0_u8)
        {
            return Err(ClaimVerifierDeclarationError::ZeroCalldataPublicKeyBytes {
                scheme_id: params.scheme_id,
            });
        }
        let commitment_preimage = params
            .scheme_id
            .frame_commitment_preimage(&params.public_key_bytes)
            .map_err(ClaimVerifierDeclarationError::KeyCommitment)?;
        Ok(Self {
            verifier_key_id: params.verifier_key_id,
            scheme_id: params.scheme_id,
            public_key_bytes: params.public_key_bytes,
            commitment_preimage,
        })
    }

    /// Returns the `64`-byte registered verifier key identifier.
    #[must_use]
    pub const fn verifier_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.verifier_key_id
    }

    /// Returns the bound signature scheme identifier.
    #[must_use]
    pub const fn scheme_id(&self) -> SignatureSchemeId {
        self.scheme_id
    }

    /// Returns the validated canonical public-key calldata byte slice.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// Returns the pre-framed `CT-KEY-COMMIT-V1` public-key commitment preimage byte slice.
    #[must_use]
    pub fn commitment_preimage(&self) -> &[u8] {
        &self.commitment_preimage
    }
}
