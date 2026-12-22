//! Constructors, read accessors, move recovery, and secret-free `Debug`/`Display`/`Error` for [`ClaimVerifierCallContext`], [`ClaimVoucherRequestInput`], and [`VerifierKeyQueryInput`].

use std::error::Error;
use std::fmt;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptor;

use super::interface::{
    MAX_COVERED_ESCROW_RECORDS, MAX_PROOF_MATERIAL_BYTES, MAX_VERIFIER_KEYS_PER_QUERY,
    MIN_COVERED_ESCROW_RECORDS, MIN_UNIX_TIMESTAMP_SECONDS, MIN_VERIFIER_KEYS_PER_QUERY,
    VerifierKeyFormDescriptor, VerifierKeyQueryInputForm, VoucherRequestInputForm,
};
use super::interface_envelopes::{
    ClaimVerifierCallContext, ClaimVerifierCallContextConstructorParams,
    ClaimVerifierCallContextReturn, ClaimVoucherRequestInput,
    ClaimVoucherRequestInputConstructorParams, ClaimVoucherRequestInputError,
    ClaimVoucherRequestInputReturn, VerifierKeyQueryInput, VerifierKeyQueryInputConstructorParams,
    VerifierKeyQueryInputReturn,
};
use super::interface_error::{ClaimVerifierDeclarationError, InternalCheckReturn};
use super::interface_records::ClaimVerifierUpstreamTargetDescriptor;
use super::records::{
    check_namespace_principal_coherence, check_voucher_form_coherence, validate_proof_material_form,
};

pub(super) fn validate_verification_key_forms(
    voucher_form: ClaimVoucherFormDescriptor,
    pq_verifier_key_form: VerifierKeyFormDescriptor,
    classical_verifier_key_form: Option<VerifierKeyFormDescriptor>,
) -> InternalCheckReturn {
    if pq_verifier_key_form != VerifierKeyFormDescriptor::MlDsa87Primary {
        return Err(ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
            expected_form: VerifierKeyFormDescriptor::MlDsa87Primary,
            actual_form: pq_verifier_key_form,
        });
    }
    match voucher_form {
        ClaimVoucherFormDescriptor::BaseDualSigned => match classical_verifier_key_form {
            Some(VerifierKeyFormDescriptor::BaseDualClassical) => Ok(()),
            Some(actual_form) => Err(ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
                expected_form: VerifierKeyFormDescriptor::BaseDualClassical,
                actual_form,
            }),
            None => Err(ClaimVerifierDeclarationError::MissingClassicalDualKeyForm),
        },
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => match classical_verifier_key_form {
            None => Ok(()),
            Some(actual_form) => {
                Err(ClaimVerifierDeclarationError::UnexpectedClassicalDualKeyForm { actual_form })
            }
        },
    }
}

impl ClaimVerifierCallContext {
    /// Validates non-zero caller clock timestamp and constructs [`ClaimVerifierCallContext`].
    pub fn try_new(
        params: ClaimVerifierCallContextConstructorParams,
    ) -> ClaimVerifierCallContextReturn {
        if params.call_timestamp_unix_seconds < MIN_UNIX_TIMESTAMP_SECONDS {
            return Err(ClaimVerifierDeclarationError::ZeroCallTimestamp);
        }
        Ok(Self {
            idempotency_key: params.idempotency_key,
            call_timestamp_unix_seconds: params.call_timestamp_unix_seconds,
        })
    }

    /// Returns the narrowed non-`SagaRun` execution stage idempotency key.
    #[must_use]
    pub const fn idempotency_key(self) -> ExecutionStageIdempotencyKey {
        self.idempotency_key
    }

    /// Returns the caller-injected Unix call timestamp in seconds.
    #[must_use]
    pub const fn call_timestamp_unix_seconds(self) -> u64 {
        self.call_timestamp_unix_seconds
    }
}

impl ClaimVoucherRequestInputError {
    /// Returns the secret-free validation error explaining why [`ClaimVoucherRequestInput::try_new`] refused the request.
    #[must_use]
    pub fn reason(&self) -> &ClaimVerifierDeclarationError {
        &self.reason
    }

    /// Consumes this refusal error and returns the intact unconsumed [`SingleUseWrapper`] by move (`PC-06`).
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseWrapper {
        self.unconsumed
    }
}

impl fmt::Debug for ClaimVoucherRequestInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimVoucherRequestInputError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl fmt::Display for ClaimVoucherRequestInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "claim voucher request input refused ({}; unconsumed={})",
            self.reason, self.unconsumed
        )
    }
}

impl Error for ClaimVoucherRequestInputError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

fn validate_voucher_request_input(
    params: &ClaimVoucherRequestInputConstructorParams,
) -> InternalCheckReturn {
    check_voucher_form_coherence(
        params.input_form.voucher_form,
        params.input_form.caip2_namespace,
        params.input_form.principal_form,
    )?;
    if !(MIN_COVERED_ESCROW_RECORDS..=MAX_COVERED_ESCROW_RECORDS)
        .contains(&params.input_form.max_covered_records)
    {
        return Err(
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: params.input_form.max_covered_records,
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: MAX_COVERED_ESCROW_RECORDS,
            },
        );
    }
    validate_proof_material_form(
        params.input_form.proof_material_form,
        MAX_PROOF_MATERIAL_BYTES,
    )?;
    if params.chain_id.namespace() != params.input_form.caip2_namespace {
        return Err(ClaimVerifierDeclarationError::Caip2NamespaceMismatch {
            expected_namespace: params.input_form.caip2_namespace,
            actual_namespace: params.chain_id.namespace(),
        });
    }
    if params.registry_contract.form_descriptor() != params.input_form.principal_form {
        return Err(ClaimVerifierDeclarationError::PrincipalFormMismatch {
            expected_form: params.input_form.principal_form,
            actual_form: params.registry_contract.form_descriptor(),
        });
    }
    if params.claimant_identity.form_descriptor() != params.input_form.principal_form {
        return Err(ClaimVerifierDeclarationError::PrincipalFormMismatch {
            expected_form: params.input_form.principal_form,
            actual_form: params.claimant_identity.form_descriptor(),
        });
    }
    if params.claimant_identity == params.registry_contract {
        return Err(ClaimVerifierDeclarationError::ClaimantMatchesRegistryContract);
    }
    if params.claimant_pq_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(ClaimVerifierDeclarationError::ZeroClaimantPqCommitment);
    }
    if params.proof_class != params.input_form.proof_class {
        return Err(ClaimVerifierDeclarationError::ProofClassMismatch {
            expected_class: params.input_form.proof_class,
            actual_class: params.proof_class,
        });
    }
    if params.tls_profile.form_descriptor() != params.input_form.tls_profile_form {
        return Err(ClaimVerifierDeclarationError::TlsProfileFormMismatch {
            expected_form: params.input_form.tls_profile_form,
            actual_form: params.tls_profile.form_descriptor(),
        });
    }
    if params.raw_proof_material.form_descriptor() != params.input_form.proof_material_form {
        return Err(ClaimVerifierDeclarationError::ProofMaterialFormMismatch {
            expected_form: params.input_form.proof_material_form,
            actual_form: params.raw_proof_material.form_descriptor(),
        });
    }
    if params.upstream_target.requested_max_covered_records()
        > params.input_form.max_covered_records
    {
        return Err(
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: params.upstream_target.requested_max_covered_records(),
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: params.input_form.max_covered_records,
            },
        );
    }
    Ok(())
}

impl ClaimVoucherRequestInput {
    /// Validates request coherence without consuming `raw_proof_material`, returning [`ClaimVoucherRequestInputError`] on refusal (`PC-04`, `PC-06`, `XA-11`).
    pub fn try_new(
        params: ClaimVoucherRequestInputConstructorParams,
    ) -> ClaimVoucherRequestInputReturn {
        if let Err(reason) = validate_voucher_request_input(&params) {
            return Err(ClaimVoucherRequestInputError {
                reason,
                unconsumed: params.raw_proof_material,
            });
        }
        Ok(Self {
            input_form: params.input_form,
            chain_id: params.chain_id,
            registry_contract: params.registry_contract,
            claimant_identity: params.claimant_identity,
            claimant_pq_commitment: params.claimant_pq_commitment,
            claimant_param_set_digest: params.claimant_param_set_digest,
            proof_class: params.proof_class,
            upstream_target: params.upstream_target,
            tls_profile: params.tls_profile,
            raw_proof_material: params.raw_proof_material,
            evidence_fingerprint: params.evidence_fingerprint,
        })
    }

    /// Returns the closed voucher-request input form descriptor.
    #[must_use]
    pub const fn input_form(&self) -> VoucherRequestInputForm {
        self.input_form
    }

    /// Returns the target `CAIP-2` chain identifier.
    #[must_use]
    pub fn chain_id(&self) -> &Caip2ChainId {
        &self.chain_id
    }

    /// Returns the registry contract principal identifier.
    #[must_use]
    pub fn registry_contract(&self) -> &PrincipalId {
        &self.registry_contract
    }

    /// Returns the claimant principal identifier.
    #[must_use]
    pub fn claimant_identity(&self) -> &PrincipalId {
        &self.claimant_identity
    }

    /// Returns the `64`-byte claimant post-quantum anchor commitment.
    #[must_use]
    pub const fn claimant_pq_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.claimant_pq_commitment
    }

    /// Returns the claimant parameter-set digest boundary product.
    #[must_use]
    pub fn claimant_param_set_digest(&self) -> &ParameterSetDigest {
        &self.claimant_param_set_digest
    }

    /// Returns the publisher claim proof class identifier.
    #[must_use]
    pub const fn proof_class(&self) -> ClaimProofClassIdentifier {
        self.proof_class
    }

    /// Returns the First-Finder-independent upstream package target descriptor (`PC-04`).
    #[must_use]
    pub fn upstream_target(&self) -> &ClaimVerifierUpstreamTargetDescriptor {
        &self.upstream_target
    }

    /// Returns the `XA-11` TLS 1.3 profile descriptor.
    #[must_use]
    pub fn tls_profile(&self) -> &TlsProfileDescriptor {
        &self.tls_profile
    }

    /// Borrows the move-only single-use memory-only raw proof material without consuming it (`PC-06`).
    #[must_use]
    pub fn raw_proof_material(&self) -> &SingleUseWrapper {
        &self.raw_proof_material
    }

    /// Returns the secret-safe keyed evidence fingerprint.
    #[must_use]
    pub const fn evidence_fingerprint(&self) -> InputFingerprint {
        self.evidence_fingerprint
    }

    /// Consumes this validated request envelope and returns its owned fields, transferring single-use `raw_proof_material` custody by move (`PC-06`).
    #[must_use]
    pub fn into_parts(self) -> ClaimVoucherRequestInputConstructorParams {
        ClaimVoucherRequestInputConstructorParams {
            input_form: self.input_form,
            chain_id: self.chain_id,
            registry_contract: self.registry_contract,
            claimant_identity: self.claimant_identity,
            claimant_pq_commitment: self.claimant_pq_commitment,
            claimant_param_set_digest: self.claimant_param_set_digest,
            proof_class: self.proof_class,
            upstream_target: self.upstream_target,
            tls_profile: self.tls_profile,
            raw_proof_material: self.raw_proof_material,
            evidence_fingerprint: self.evidence_fingerprint,
        }
    }
}

impl fmt::Debug for ClaimVoucherRequestInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimVoucherRequestInput")
            .field("input_form", &self.input_form)
            .field("raw_proof_material", &self.raw_proof_material)
            .finish()
    }
}

impl fmt::Display for ClaimVoucherRequestInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClaimVoucherRequestInput(voucher_form={}, proof_class={}, raw_proof={})",
            self.input_form.voucher_form.name(),
            self.proof_class.name(),
            self.raw_proof_material
        )
    }
}

impl VerifierKeyQueryInput {
    /// Validates query form coherence, `XA-11` TLS profile agreement, key ceiling, and optional filter (`PC-07`, `XA-11`).
    pub fn try_new(params: VerifierKeyQueryInputConstructorParams) -> VerifierKeyQueryInputReturn {
        check_namespace_principal_coherence(
            params.input_form.caip2_namespace,
            params.input_form.principal_form,
        )?;
        if !(MIN_VERIFIER_KEYS_PER_QUERY..=MAX_VERIFIER_KEYS_PER_QUERY)
            .contains(&params.input_form.max_keys_returned)
        {
            return Err(
                ClaimVerifierDeclarationError::VerifierKeyQueryLimitOutOfBounds {
                    actual_limit: params.input_form.max_keys_returned,
                    min_limit: MIN_VERIFIER_KEYS_PER_QUERY,
                    max_limit: MAX_VERIFIER_KEYS_PER_QUERY,
                },
            );
        }
        if params.chain_id.namespace() != params.input_form.caip2_namespace {
            return Err(ClaimVerifierDeclarationError::Caip2NamespaceMismatch {
                expected_namespace: params.input_form.caip2_namespace,
                actual_namespace: params.chain_id.namespace(),
            });
        }
        if params.registry_contract.form_descriptor() != params.input_form.principal_form {
            return Err(ClaimVerifierDeclarationError::PrincipalFormMismatch {
                expected_form: params.input_form.principal_form,
                actual_form: params.registry_contract.form_descriptor(),
            });
        }
        if params.tls_profile.form_descriptor() != params.input_form.tls_profile_form {
            return Err(ClaimVerifierDeclarationError::TlsProfileFormMismatch {
                expected_form: params.input_form.tls_profile_form,
                actual_form: params.tls_profile.form_descriptor(),
            });
        }
        if params.filter_verifier_key_id == Some([0_u8; BYTES64_IDENTIFIER_BYTES]) {
            return Err(ClaimVerifierDeclarationError::ZeroFilterVerifierKeyId);
        }
        Ok(Self {
            input_form: params.input_form,
            chain_id: params.chain_id,
            registry_contract: params.registry_contract,
            tls_profile: params.tls_profile,
            filter_verifier_key_id: params.filter_verifier_key_id,
        })
    }

    /// Returns the closed verifier-key-query input form descriptor.
    #[must_use]
    pub const fn input_form(&self) -> VerifierKeyQueryInputForm {
        self.input_form
    }

    /// Returns the target `CAIP-2` chain identifier.
    #[must_use]
    pub fn chain_id(&self) -> &Caip2ChainId {
        &self.chain_id
    }

    /// Returns the registry contract principal identifier.
    #[must_use]
    pub fn registry_contract(&self) -> &PrincipalId {
        &self.registry_contract
    }

    /// Returns the `XA-11` TLS 1.3 profile descriptor.
    #[must_use]
    pub fn tls_profile(&self) -> &TlsProfileDescriptor {
        &self.tls_profile
    }

    /// Returns the optional non-zero `64`-byte verifier key filter.
    #[must_use]
    pub const fn filter_verifier_key_id(&self) -> Option<&[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.filter_verifier_key_id.as_ref()
    }
}
