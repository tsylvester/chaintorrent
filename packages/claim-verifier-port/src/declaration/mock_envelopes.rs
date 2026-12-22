//! Reusable `test-support` builders for call context, request/query/verification inputs and recovery errors, and `ClaimVerifierPayload`.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprint, InputFingerprintConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_input_fingerprint,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_parameter_set_digest, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ClaimProofClassIdentifier, ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    ClaimVoucherProduct, build_caip2_chain_id, build_claim_voucher_product,
};
use protocol_products::key_commitment::{
    ED25519_PUBLIC_KEY_BYTES, SignatureSchemeId, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
    build_tls_profile_descriptor,
};

use super::interface::{
    VerifierKeyFormDescriptor, VerifierKeyQueryInputForm, VoucherRequestInputForm,
    VoucherVerificationInputForm,
};
use super::interface_envelopes::{
    ClaimVerifierCallContext, ClaimVerifierCallContextConstructorParams, ClaimVerifierPayload,
    ClaimVerifierPayloadBody, ClaimVoucherRequestInput, ClaimVoucherRequestInputConstructorParams,
    ClaimVoucherRequestInputError, ClaimVoucherVerificationInput,
    ClaimVoucherVerificationInputConstructorParams, ClaimVoucherVerificationInputError,
    VerifierKeyQueryInput, VerifierKeyQueryInputConstructorParams,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::interface_records::{
    CalldataVerifierPublicKey, ClaimVerifierUpstreamTargetDescriptor, VerifierKeyRecord,
    VerifierKeySet,
};
use super::mock::{
    CalldataVerifierPublicKeyConstructorParamsOverrides,
    ClaimVerifierUpstreamTargetConstructorParamsOverrides, DEFAULT_CLASSICAL_KEY_COMMITMENT_BYTE,
    DEFAULT_CLASSICAL_KEY_ID_BYTE, DEFAULT_REGISTRY_EVM_BYTE, DEFAULT_VALID_FROM_UNIX_SECONDS,
    VerifierKeyRecordConstructorParamsOverrides, VerifierKeySetConstructorParamsOverrides,
    build_calldata_verifier_public_key, build_claim_verifier_upstream_target_descriptor,
    build_verifier_key_record, build_verifier_key_set, default_proof_material_form,
};
use super::mock_forms::{
    VerifierKeyQueryInputFormOverrides, VoucherRequestInputFormOverrides,
    VoucherVerificationInputFormOverrides, build_verifier_key_query_input_form,
    build_voucher_request_input_form, build_voucher_verification_input_form,
};

const DEFAULT_CLAIMANT_EVM_BYTE: u8 = 0x32;
const DEFAULT_CLAIMANT_PQ_COMMITMENT_BYTE: u8 = 0x42;

fn build_default_registry_principal() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([DEFAULT_REGISTRY_EVM_BYTE; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

fn build_default_claimant_principal() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([DEFAULT_CLAIMANT_EVM_BYTE; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

fn build_default_tls_profile() -> TlsProfileDescriptor {
    build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
        form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        view: None,
    })
}

pub(super) fn build_default_classical_verifier_record() -> VerifierKeyRecord {
    build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides {
        verifier_key_id: Some([DEFAULT_CLASSICAL_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        key_form: Some(VerifierKeyFormDescriptor::BaseDualClassical),
        scheme_id: Some(SignatureSchemeId::Ed25519),
        key_commitment: Some([DEFAULT_CLASSICAL_KEY_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        status: None,
        validity_window: None,
    })
}

fn build_default_classical_calldata_key() -> CalldataVerifierPublicKey {
    build_calldata_verifier_public_key(CalldataVerifierPublicKeyConstructorParamsOverrides {
        verifier_key_id: Some([DEFAULT_CLASSICAL_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        scheme_id: Some(SignatureSchemeId::Ed25519),
        public_key_bytes: Some(vec![0x6B_u8; ED25519_PUBLIC_KEY_BYTES]),
    })
}

/// Optional field overrides for [`build_claim_verifier_call_context_constructor_params`] and [`build_claim_verifier_call_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierCallContextConstructorParamsOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `call_timestamp_unix_seconds`.
    pub call_timestamp_unix_seconds: Option<u64>,
}

/// Builds valid [`ClaimVerifierCallContextConstructorParams`].
#[must_use]
pub fn build_claim_verifier_call_context_constructor_params(
    overrides: ClaimVerifierCallContextConstructorParamsOverrides,
) -> ClaimVerifierCallContextConstructorParams {
    ClaimVerifierCallContextConstructorParams {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        call_timestamp_unix_seconds: overrides
            .call_timestamp_unix_seconds
            .unwrap_or(DEFAULT_VALID_FROM_UNIX_SECONDS),
    }
}

/// Builds a real validated [`ClaimVerifierCallContext`].
#[must_use]
pub fn build_claim_verifier_call_context(
    overrides: ClaimVerifierCallContextConstructorParamsOverrides,
) -> ClaimVerifierCallContext {
    ClaimVerifierCallContext::try_new(build_claim_verifier_call_context_constructor_params(
        overrides,
    ))
    .expect("built ClaimVerifierCallContextConstructorParams satisfy non-zero timestamp invariant")
}

/// Optional field overrides for [`build_claim_voucher_request_input_constructor_params`] and [`build_claim_voucher_request_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVoucherRequestInputConstructorParamsOverrides {
    /// Optional replacement [`VoucherRequestInputForm`].
    pub input_form: Option<VoucherRequestInputForm>,
    /// Optional replacement [`Caip2ChainId`].
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement registry contract [`PrincipalId`].
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement claimant [`PrincipalId`].
    pub claimant_identity: Option<PrincipalId>,
    /// Optional replacement `64`-byte `claimant_pq_commitment`.
    pub claimant_pq_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`ParameterSetDigest`].
    pub claimant_param_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`ClaimProofClassIdentifier`].
    pub proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement [`ClaimVerifierUpstreamTargetDescriptor`].
    pub upstream_target: Option<ClaimVerifierUpstreamTargetDescriptor>,
    /// Optional replacement [`TlsProfileDescriptor`].
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Optional replacement move-only [`SingleUseWrapper`].
    pub raw_proof_material: Option<SingleUseWrapper>,
    /// Optional replacement [`InputFingerprint`].
    pub evidence_fingerprint: Option<InputFingerprint>,
}

/// Builds valid [`ClaimVoucherRequestInputConstructorParams`].
#[must_use]
pub fn build_claim_voucher_request_input_constructor_params(
    overrides: ClaimVoucherRequestInputConstructorParamsOverrides,
) -> ClaimVoucherRequestInputConstructorParams {
    ClaimVoucherRequestInputConstructorParams {
        input_form: overrides.input_form.unwrap_or_else(|| {
            build_voucher_request_input_form(VoucherRequestInputFormOverrides::default())
        }),
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(8_453),
            })
        }),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(build_default_registry_principal),
        claimant_identity: overrides
            .claimant_identity
            .unwrap_or_else(build_default_claimant_principal),
        claimant_pq_commitment: overrides
            .claimant_pq_commitment
            .unwrap_or([DEFAULT_CLAIMANT_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        claimant_param_set_digest: overrides.claimant_param_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        upstream_target: overrides.upstream_target.unwrap_or_else(|| {
            build_claim_verifier_upstream_target_descriptor(
                ClaimVerifierUpstreamTargetConstructorParamsOverrides::default(),
            )
        }),
        tls_profile: overrides
            .tls_profile
            .unwrap_or_else(build_default_tls_profile),
        raw_proof_material: overrides.raw_proof_material.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(default_proof_material_form()),
                material: None,
            })
        }),
        evidence_fingerprint: overrides.evidence_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a real validated move-only [`ClaimVoucherRequestInput`].
#[must_use]
pub fn build_claim_voucher_request_input(
    overrides: ClaimVoucherRequestInputConstructorParamsOverrides,
) -> ClaimVoucherRequestInput {
    ClaimVoucherRequestInput::try_new(build_claim_voucher_request_input_constructor_params(
        overrides,
    ))
    .expect("built ClaimVoucherRequestInputConstructorParams satisfy voucher-request invariants")
}

/// Optional field overrides for [`build_claim_voucher_request_input_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVoucherRequestInputErrorOverrides {
    /// Optional replacement [`ClaimVerifierDeclarationError`].
    pub reason: Option<ClaimVerifierDeclarationError>,
    /// Optional replacement unconsumed [`SingleUseWrapper`].
    pub unconsumed: Option<SingleUseWrapper>,
}

/// Builds a real move-only [`ClaimVoucherRequestInputError`].
#[must_use]
pub fn build_claim_voucher_request_input_error(
    overrides: ClaimVoucherRequestInputErrorOverrides,
) -> ClaimVoucherRequestInputError {
    ClaimVoucherRequestInputError {
        reason: overrides
            .reason
            .unwrap_or(ClaimVerifierDeclarationError::ZeroClaimantPqCommitment),
        unconsumed: overrides.unconsumed.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(default_proof_material_form()),
                material: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_verifier_key_query_input_constructor_params`] and [`build_verifier_key_query_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifierKeyQueryInputConstructorParamsOverrides {
    /// Optional replacement [`VerifierKeyQueryInputForm`].
    pub input_form: Option<VerifierKeyQueryInputForm>,
    /// Optional replacement [`Caip2ChainId`].
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement registry contract [`PrincipalId`].
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement [`TlsProfileDescriptor`].
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Optional replacement `Option<[u8; BYTES64_IDENTIFIER_BYTES]>` filter.
    pub filter_verifier_key_id: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds valid [`VerifierKeyQueryInputConstructorParams`].
#[must_use]
pub fn build_verifier_key_query_input_constructor_params(
    overrides: VerifierKeyQueryInputConstructorParamsOverrides,
) -> VerifierKeyQueryInputConstructorParams {
    VerifierKeyQueryInputConstructorParams {
        input_form: overrides.input_form.unwrap_or_else(|| {
            build_verifier_key_query_input_form(VerifierKeyQueryInputFormOverrides::default())
        }),
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(8_453),
            })
        }),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(build_default_registry_principal),
        tls_profile: overrides
            .tls_profile
            .unwrap_or_else(build_default_tls_profile),
        filter_verifier_key_id: overrides.filter_verifier_key_id.unwrap_or(None),
    }
}

/// Builds a real validated [`VerifierKeyQueryInput`].
#[must_use]
pub fn build_verifier_key_query_input(
    overrides: VerifierKeyQueryInputConstructorParamsOverrides,
) -> VerifierKeyQueryInput {
    VerifierKeyQueryInput::try_new(build_verifier_key_query_input_constructor_params(overrides))
        .expect("built VerifierKeyQueryInputConstructorParams satisfy key-query invariants")
}

/// Optional field overrides for [`build_claim_voucher_verification_input_constructor_params`] and [`build_claim_voucher_verification_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVoucherVerificationInputConstructorParamsOverrides {
    /// Optional replacement [`VoucherVerificationInputForm`].
    pub input_form: Option<VoucherVerificationInputForm>,
    /// Optional replacement move-only [`ClaimVoucherProduct`].
    pub voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement [`VerifierKeySet`].
    pub registered_keys: Option<VerifierKeySet>,
    /// Optional replacement PQ [`CalldataVerifierPublicKey`].
    pub pq_calldata_public_key: Option<CalldataVerifierPublicKey>,
    /// Optional replacement `Option<CalldataVerifierPublicKey>` for classical dual verification.
    pub classical_calldata_public_key: Option<Option<CalldataVerifierPublicKey>>,
}

/// Builds valid [`ClaimVoucherVerificationInputConstructorParams`].
#[must_use]
pub fn build_claim_voucher_verification_input_constructor_params(
    overrides: ClaimVoucherVerificationInputConstructorParamsOverrides,
) -> ClaimVoucherVerificationInputConstructorParams {
    ClaimVoucherVerificationInputConstructorParams {
        input_form: overrides.input_form.unwrap_or_else(|| {
            build_voucher_verification_input_form(VoucherVerificationInputFormOverrides::default())
        }),
        voucher: overrides.voucher.unwrap_or_else(|| {
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                view: None,
            })
        }),
        registered_keys: overrides.registered_keys.unwrap_or_else(|| {
            build_verifier_key_set(VerifierKeySetConstructorParamsOverrides {
                records: Some(vec![
                    build_verifier_key_record(
                        VerifierKeyRecordConstructorParamsOverrides::default(),
                    ),
                    build_default_classical_verifier_record(),
                ]),
            })
        }),
        pq_calldata_public_key: overrides.pq_calldata_public_key.unwrap_or_else(|| {
            build_calldata_verifier_public_key(
                CalldataVerifierPublicKeyConstructorParamsOverrides::default(),
            )
        }),
        classical_calldata_public_key: overrides
            .classical_calldata_public_key
            .unwrap_or_else(|| Some(build_default_classical_calldata_key())),
    }
}

/// Builds a real validated move-only [`ClaimVoucherVerificationInput`].
#[must_use]
pub fn build_claim_voucher_verification_input(
    overrides: ClaimVoucherVerificationInputConstructorParamsOverrides,
) -> ClaimVoucherVerificationInput {
    ClaimVoucherVerificationInput::try_new(
        build_claim_voucher_verification_input_constructor_params(overrides),
    )
    .expect("built ClaimVoucherVerificationInputConstructorParams satisfy verification invariants")
}

/// Optional field overrides for [`build_claim_voucher_verification_input_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVoucherVerificationInputErrorOverrides {
    /// Optional replacement [`ClaimVerifierDeclarationError`].
    pub reason: Option<ClaimVerifierDeclarationError>,
    /// Optional replacement unconsumed [`ClaimVoucherProduct`].
    pub unconsumed: Option<ClaimVoucherProduct>,
}

/// Builds a real move-only [`ClaimVoucherVerificationInputError`].
#[must_use]
pub fn build_claim_voucher_verification_input_error(
    overrides: ClaimVoucherVerificationInputErrorOverrides,
) -> ClaimVoucherVerificationInputError {
    ClaimVoucherVerificationInputError {
        reason: overrides
            .reason
            .unwrap_or(ClaimVerifierDeclarationError::MissingClassicalCalldataPublicKey),
        unconsumed: Box::new(overrides.unconsumed.unwrap_or_else(|| {
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default())
        })),
    }
}

/// Optional field overrides for [`build_claim_verifier_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierPayloadOverrides {
    /// Optional replacement [`ClaimVerifierCallContext`].
    pub context: Option<ClaimVerifierCallContext>,
    /// Optional replacement [`ClaimVerifierPayloadBody`].
    pub body: Option<ClaimVerifierPayloadBody>,
}

/// Builds a real move-only [`ClaimVerifierPayload`] defaulting to a `VoucherRequest` body.
#[must_use]
pub fn build_claim_verifier_payload(
    overrides: ClaimVerifierPayloadOverrides,
) -> ClaimVerifierPayload {
    ClaimVerifierPayload {
        context: overrides.context.unwrap_or_else(|| {
            build_claim_verifier_call_context(
                ClaimVerifierCallContextConstructorParamsOverrides::default(),
            )
        }),
        body: overrides.body.unwrap_or_else(|| {
            ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
                ClaimVoucherRequestInputConstructorParamsOverrides::default(),
            ))
        }),
    }
}
