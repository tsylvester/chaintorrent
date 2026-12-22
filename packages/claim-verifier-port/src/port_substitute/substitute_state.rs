//! Construction, proof-digest helper, stateful key-registry transitions, accessors, metadata-only `Debug`, and deterministic `KMAC256` substitute signature derivation for [`ClaimVerifierPortSubstitute`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::sync::{Mutex, PoisonError};

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretFormDescriptor, SecretWrapper,
    SecretWrapperError,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ClaimVerifierMemberDeclaration, MAX_COVERED_ESCROW_RECORDS, MIN_COVERED_ESCROW_RECORDS,
    VerifierKeyRecord, VerifierKeyRecordConstructorParams, VerifierKeyStatus,
    VoucherDeduplicationIdentity,
};

use super::interface::{
    ClaimVerifierPortSubstitute, ClaimVerifierPortSubstituteConstructorParams,
    ClaimVerifierPortSubstituteReturn, ClaimVerifierSubstituteConfigError,
    ClaimVerifierSubstituteServiceMode, ClaimVerifierSubstituteStateReturn,
    SUBSTITUTE_PROOF_DIGEST_CUSTOMIZATION, SUBSTITUTE_PROOF_DIGEST_KEY,
    SUBSTITUTE_SIGNING_SECRET_BYTES, SubstituteKeyScope, SubstituteProofDigestParams,
    SubstituteProofDigestReturn, SubstituteRegisterKeyParams, SubstituteRegisteredKey,
    SubstituteRevokeKeyParams, SubstituteRotateKeyParams, SubstituteState,
};

const fn expected_principal_for_namespace(
    namespace: Caip2ChainNamespace,
) -> PrincipalIdFormDescriptor {
    match namespace {
        Caip2ChainNamespace::Eip155 => PrincipalIdFormDescriptor::EvmBytes20,
        Caip2ChainNamespace::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
    }
}

fn validate_registered_key(
    key: &SubstituteRegisteredKey,
) -> Result<(), ClaimVerifierSubstituteConfigError> {
    let namespace = key.chain_id.namespace();
    let principal_form = key.registry_contract.form_descriptor();
    if principal_form != expected_principal_for_namespace(namespace) {
        return Err(
            ClaimVerifierSubstituteConfigError::NamespacePrincipalMismatch {
                namespace,
                principal_form,
            },
        );
    }
    if key.calldata_public_key.verifier_key_id() != key.record.verifier_key_id() {
        return Err(ClaimVerifierSubstituteConfigError::CalldataKeyIdMismatch);
    }
    if key.calldata_public_key.scheme_id() != key.record.scheme_id() {
        return Err(
            ClaimVerifierSubstituteConfigError::CalldataKeySchemeMismatch {
                record_scheme: key.record.scheme_id(),
                calldata_scheme: key.calldata_public_key.scheme_id(),
            },
        );
    }
    let expected_secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: SUBSTITUTE_SIGNING_SECRET_BYTES,
    };
    let actual_secret_form = key.signing_secret.form_descriptor();
    if actual_secret_form != expected_secret_form {
        return Err(
            ClaimVerifierSubstituteConfigError::InvalidSigningSecretForm {
                form_descriptor: actual_secret_form,
            },
        );
    }
    Ok(())
}

pub(super) fn scope_for_registered_key(key: &SubstituteRegisteredKey) -> SubstituteKeyScope {
    SubstituteKeyScope {
        chain_id: key.chain_id.clone(),
        registry_contract: key.registry_contract.clone(),
        verifier_key_id: *key.record.verifier_key_id(),
    }
}

pub(super) fn compute_deterministic_signature(
    signing_secret: &SecretWrapper,
    verifier_key_id: &[u8; BYTES64_IDENTIFIER_BYTES],
    scheme_id: SignatureSchemeId,
    signing_context: &[u8],
    unsigned_preimage: &[u8],
) -> Result<Vec<u8>, SecretWrapperError> {
    let target_len = signature_byte_bounds_for_scheme(scheme_id).min_bytes;
    let root_mac = signing_secret.keyed_digest(KeyedDigestParams {
        digest_key: verifier_key_id,
        customization: signing_context,
        context: unsigned_preimage,
    })?;
    if target_len <= KEYED_DIGEST_BYTE_LENGTH {
        let mut out = Vec::with_capacity(target_len);
        if let Some(prefix) = root_mac.bytes.get(..target_len) {
            out.extend_from_slice(prefix);
        }
        return Ok(out);
    }
    let mut out = Vec::with_capacity(target_len);
    let mut block_counter: u32 = 0;
    while out.len() < target_len {
        let block_mac = signing_secret.keyed_digest(KeyedDigestParams {
            digest_key: &root_mac.bytes,
            customization: signing_context,
            context: &block_counter.to_le_bytes(),
        })?;
        let remaining = target_len.saturating_sub(out.len());
        let copy_len = remaining.min(KEYED_DIGEST_BYTE_LENGTH);
        if let Some(chunk) = block_mac.bytes.get(..copy_len) {
            out.extend_from_slice(chunk);
        }
        block_counter = block_counter.saturating_add(1);
    }
    Ok(out)
}

impl ClaimVerifierPortSubstitute {
    /// Validates bound signature schemes, non-zero initial nonce, registered keys, and upstream claim-set catalog to construct a stateful [`ClaimVerifierPortSubstitute`] (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
    pub fn try_new(
        params: ClaimVerifierPortSubstituteConstructorParams,
    ) -> ClaimVerifierPortSubstituteReturn {
        let required_schemes = params.declaration.required_signature_schemes();
        if params.bound_signature_schemes != *required_schemes {
            let missing_schemes: BTreeSet<SignatureSchemeId> = required_schemes
                .difference(&params.bound_signature_schemes)
                .copied()
                .collect();
            let unexpected_schemes: BTreeSet<SignatureSchemeId> = params
                .bound_signature_schemes
                .difference(required_schemes)
                .copied()
                .collect();
            return Err(
                ClaimVerifierSubstituteConfigError::SignatureSchemeMismatch {
                    missing_schemes,
                    unexpected_schemes,
                },
            );
        }
        if params.initial_next_voucher_nonce == 0 {
            return Err(ClaimVerifierSubstituteConfigError::ZeroInitialVoucherNonce);
        }
        let mut registered_keys = BTreeMap::new();
        let mut next_voucher_nonces = BTreeMap::new();
        for key in params.registered_keys {
            validate_registered_key(&key)?;
            let scope = scope_for_registered_key(&key);
            if registered_keys.contains_key(&scope) {
                return Err(ClaimVerifierSubstituteConfigError::DuplicateRegisteredKey {
                    verifier_key_id: scope.verifier_key_id,
                });
            }
            next_voucher_nonces.insert(scope.clone(), params.initial_next_voucher_nonce);
            registered_keys.insert(scope, key);
        }
        for claim_set in params.upstream_catalog.values() {
            if !(MIN_COVERED_ESCROW_RECORDS..=MAX_COVERED_ESCROW_RECORDS)
                .contains(&claim_set.covered_record_count)
            {
                return Err(
                    ClaimVerifierSubstituteConfigError::CoveredRecordCountOutOfBounds {
                        actual_count: claim_set.covered_record_count,
                        min_count: MIN_COVERED_ESCROW_RECORDS,
                        max_count: MAX_COVERED_ESCROW_RECORDS,
                    },
                );
            }
            if claim_set.admitted_proof_classes.is_empty() {
                return Err(ClaimVerifierSubstituteConfigError::EmptyAdmittedProofClasses);
            }
        }
        Ok(Self {
            declaration: params.declaration,
            bound_signature_schemes: params.bound_signature_schemes,
            state: Mutex::new(SubstituteState {
                service_mode: params.service_mode,
                initial_next_voucher_nonce: params.initial_next_voucher_nonce,
                registered_keys,
                next_voucher_nonces,
                upstream_catalog: params.upstream_catalog,
                spent_vouchers: params.pre_spent_vouchers,
                issued_voucher_count: 0,
            }),
        })
    }

    /// Computes a deterministic domain-separated `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] over borrowed raw proof material, upstream target, and proof class without copying or exposing raw proof bytes (`PC-06`).
    pub fn compute_proof_digest(
        params: SubstituteProofDigestParams<'_>,
    ) -> SubstituteProofDigestReturn {
        let pkg_bytes = params.upstream_target.package_identifier().as_bytes();
        let mut context = Vec::with_capacity(
            1_usize
                .saturating_add(BYTES64_IDENTIFIER_BYTES)
                .saturating_add(pkg_bytes.len()),
        );
        context.push(params.proof_class.wire_code());
        context.extend_from_slice(params.upstream_target.version_specifier_digest());
        context.extend_from_slice(pkg_bytes);
        params
            .raw_proof_material
            .keyed_digest(KeyedDigestParams {
                digest_key: &SUBSTITUTE_PROOF_DIGEST_KEY,
                customization: SUBSTITUTE_PROOF_DIGEST_CUSTOMIZATION,
                context: &context,
            })
            .map_err(ClaimVerifierSubstituteConfigError::SingleUseWrapper)
    }

    /// Returns the immutable [`ClaimVerifierMemberDeclaration`] configured on this substitute.
    #[must_use]
    pub fn declaration(&self) -> &ClaimVerifierMemberDeclaration {
        &self.declaration
    }

    /// Returns the current [`ClaimVerifierSubstituteServiceMode`].
    #[must_use]
    pub fn service_mode(&self) -> ClaimVerifierSubstituteServiceMode {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.service_mode
    }

    /// Transitions the substitute's [`ClaimVerifierSubstituteServiceMode`] synchronously.
    pub fn set_service_mode(&self, mode: ClaimVerifierSubstituteServiceMode) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.service_mode = mode;
    }

    /// Validates and registers a new non-duplicate revocable verifier key (including `BoundSchemeAlternate` under a second bound scheme with zero storage-layout change per `PC-07`).
    pub fn register_verifier_key(
        &self,
        params: SubstituteRegisterKeyParams,
    ) -> ClaimVerifierSubstituteStateReturn {
        validate_registered_key(&params.key)?;
        let scope = scope_for_registered_key(&params.key);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.registered_keys.contains_key(&scope) {
            return Err(ClaimVerifierSubstituteConfigError::DuplicateRegisteredKey {
                verifier_key_id: scope.verifier_key_id,
            });
        }
        let initial_nonce = guard.initial_next_voucher_nonce;
        guard
            .next_voucher_nonces
            .entry(scope.clone())
            .or_insert(initial_nonce);
        guard.registered_keys.insert(scope, params.key);
        Ok(())
    }

    /// Atomically rotates an `Active` predecessor verifier key to `Rotated` and inserts its `Active` replacement key of matching scope and `key_form` (`PC-07`).
    pub fn rotate_verifier_key(
        &self,
        params: SubstituteRotateKeyParams,
    ) -> ClaimVerifierSubstituteStateReturn {
        validate_registered_key(&params.replacement_key)?;
        if params.replacement_key.chain_id != params.chain_id
            || params.replacement_key.registry_contract != params.registry_contract
        {
            return Err(ClaimVerifierSubstituteConfigError::ReplacementKeyScopeMismatch);
        }
        if params.replacement_key.record.status() != VerifierKeyStatus::Active {
            return Err(
                ClaimVerifierSubstituteConfigError::ReplacementKeyNotActive {
                    status: params.replacement_key.record.status(),
                },
            );
        }
        let predecessor_scope = SubstituteKeyScope {
            chain_id: params.chain_id,
            registry_contract: params.registry_contract,
            verifier_key_id: params.predecessor_verifier_key_id,
        };
        let replacement_scope = scope_for_registered_key(&params.replacement_key);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(predecessor) = guard.registered_keys.get(&predecessor_scope) else {
            return Err(ClaimVerifierSubstituteConfigError::UnregisteredKeyTarget {
                verifier_key_id: params.predecessor_verifier_key_id,
            });
        };
        if predecessor.record.status() != VerifierKeyStatus::Active {
            return Err(
                ClaimVerifierSubstituteConfigError::PredecessorKeyNotActive {
                    status: predecessor.record.status(),
                },
            );
        }
        if params.replacement_key.record.key_form() != predecessor.record.key_form() {
            return Err(
                ClaimVerifierSubstituteConfigError::ReplacementKeyFormMismatch {
                    expected_form: predecessor.record.key_form(),
                    actual_form: params.replacement_key.record.key_form(),
                },
            );
        }
        if guard.registered_keys.contains_key(&replacement_scope) {
            return Err(ClaimVerifierSubstituteConfigError::DuplicateRegisteredKey {
                verifier_key_id: replacement_scope.verifier_key_id,
            });
        }
        let rotated_record = VerifierKeyRecord::try_new(VerifierKeyRecordConstructorParams {
            verifier_key_id: *predecessor.record.verifier_key_id(),
            key_form: predecessor.record.key_form(),
            scheme_id: predecessor.record.scheme_id(),
            key_commitment: *predecessor.record.key_commitment(),
            status: VerifierKeyStatus::Rotated,
            validity_window: predecessor.record.validity_window(),
        })
        .map_err(ClaimVerifierSubstituteConfigError::DeclarationEnvelope)?;
        if let Some(predecessor_mut) = guard.registered_keys.get_mut(&predecessor_scope) {
            predecessor_mut.record = rotated_record;
        }
        let initial_nonce = guard.initial_next_voucher_nonce;
        guard
            .next_voucher_nonces
            .entry(replacement_scope.clone())
            .or_insert(initial_nonce);
        guard
            .registered_keys
            .insert(replacement_scope, params.replacement_key);
        Ok(())
    }

    /// Transitions a registered verifier key (`Active`, `Rotated`, or already `Revoked`) to `Revoked` in place (`PC-07`).
    pub fn revoke_verifier_key(
        &self,
        params: SubstituteRevokeKeyParams,
    ) -> ClaimVerifierSubstituteStateReturn {
        let scope = SubstituteKeyScope {
            chain_id: params.chain_id,
            registry_contract: params.registry_contract,
            verifier_key_id: params.verifier_key_id,
        };
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(existing) = guard.registered_keys.get(&scope) else {
            return Err(ClaimVerifierSubstituteConfigError::UnregisteredKeyTarget {
                verifier_key_id: params.verifier_key_id,
            });
        };
        let revoked_record = VerifierKeyRecord::try_new(VerifierKeyRecordConstructorParams {
            verifier_key_id: *existing.record.verifier_key_id(),
            key_form: existing.record.key_form(),
            scheme_id: existing.record.scheme_id(),
            key_commitment: *existing.record.key_commitment(),
            status: VerifierKeyStatus::Revoked,
            validity_window: existing.record.validity_window(),
        })
        .map_err(ClaimVerifierSubstituteConfigError::DeclarationEnvelope)?;
        if let Some(existing_mut) = guard.registered_keys.get_mut(&scope) {
            existing_mut.record = revoked_record;
        }
        Ok(())
    }

    /// Marks an explicit [`VoucherDeduplicationIdentity`] as spent (`X33`).
    pub fn mark_voucher_spent(&self, deduplication_identity: VoucherDeduplicationIdentity) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.spent_vouchers.insert(deduplication_identity);
    }

    /// Returns `true` when `deduplication_identity` has been marked spent (`X33`).
    #[must_use]
    pub fn is_voucher_spent(&self, deduplication_identity: &VoucherDeduplicationIdentity) -> bool {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.spent_vouchers.contains(deduplication_identity)
    }

    /// Returns the total number of vouchers issued by this substitute.
    #[must_use]
    pub fn issued_voucher_count(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.issued_voucher_count
    }
}

impl Debug for ClaimVerifierPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("ClaimVerifierPortSubstitute")
            .field("member_id", &self.declaration.member_id())
            .field("service_mode", &guard.service_mode)
            .field("registered_key_count", &guard.registered_keys.len())
            .field("upstream_catalog_count", &guard.upstream_catalog.len())
            .field("spent_voucher_count", &guard.spent_vouchers.len())
            .field("issued_voucher_count", &guard.issued_voucher_count)
            .finish()
    }
}
