//! Reusable `test-support` builders for the six closed input and output operation form-descriptor structs.

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use super::interface::{
    ClaimSetEstablishmentPolicy, ClaimVerifierVoucherVersion, IssuedVoucherOutputForm,
    QueriedVerifierKeysOutputForm, VerifiedVoucherOutputForm, VerifierKeyFormDescriptor,
    VerifierKeyQueryInputForm, VoucherReplayKeyingPolicy, VoucherRequestInputForm,
    VoucherVerificationInputForm,
};
use super::mock::{
    DEFAULT_MAX_COVERED_RECORDS, DEFAULT_MAX_KEYS_RETURNED, default_proof_material_form,
};

/// Optional field overrides for [`build_voucher_request_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VoucherRequestInputFormOverrides {
    /// Optional replacement [`ClaimVerifierVoucherVersion`].
    pub voucher_version: Option<ClaimVerifierVoucherVersion>,
    /// Optional replacement [`ClaimVoucherFormDescriptor`].
    pub voucher_form: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement [`Caip2ChainNamespace`].
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`ClaimProofClassIdentifier`].
    pub proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement [`TlsProfileDescriptorFormDescriptor`].
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement [`SingleUseFormDescriptor`].
    pub proof_material_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement [`VoucherReplayKeyingPolicy`].
    pub replay_keying_policy: Option<VoucherReplayKeyingPolicy>,
    /// Optional replacement [`ClaimSetEstablishmentPolicy`].
    pub claim_set_policy: Option<ClaimSetEstablishmentPolicy>,
    /// Optional replacement `max_covered_records`.
    pub max_covered_records: Option<u32>,
}

/// Builds a valid [`VoucherRequestInputForm`] defaulting to `BaseDualSigned` / `Eip155` / `EvmBytes20`.
#[must_use]
pub fn build_voucher_request_input_form(
    overrides: VoucherRequestInputFormOverrides,
) -> VoucherRequestInputForm {
    VoucherRequestInputForm {
        voucher_version: overrides
            .voucher_version
            .unwrap_or(ClaimVerifierVoucherVersion::CtClaimVoucherV1),
        voucher_form: overrides
            .voucher_form
            .unwrap_or(ClaimVoucherFormDescriptor::BaseDualSigned),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::Eip155),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        proof_material_form: overrides
            .proof_material_form
            .unwrap_or_else(default_proof_material_form),
        replay_keying_policy: overrides
            .replay_keying_policy
            .unwrap_or(VoucherReplayKeyingPolicy::ExplicitVoucherNonce),
        claim_set_policy: overrides
            .claim_set_policy
            .unwrap_or(ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification),
        max_covered_records: overrides
            .max_covered_records
            .unwrap_or(DEFAULT_MAX_COVERED_RECORDS),
    }
}

/// Optional field overrides for [`build_verifier_key_query_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifierKeyQueryInputFormOverrides {
    /// Optional replacement [`Caip2ChainNamespace`].
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`TlsProfileDescriptorFormDescriptor`].
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement [`VerifierKeyFormDescriptor`].
    pub verifier_key_form: Option<VerifierKeyFormDescriptor>,
    /// Optional replacement `max_keys_returned`.
    pub max_keys_returned: Option<u16>,
}

/// Builds a valid [`VerifierKeyQueryInputForm`] defaulting to `Eip155` / `EvmBytes20` / `MlDsa87Primary`.
#[must_use]
pub fn build_verifier_key_query_input_form(
    overrides: VerifierKeyQueryInputFormOverrides,
) -> VerifierKeyQueryInputForm {
    VerifierKeyQueryInputForm {
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::Eip155),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        verifier_key_form: overrides
            .verifier_key_form
            .unwrap_or(VerifierKeyFormDescriptor::MlDsa87Primary),
        max_keys_returned: overrides
            .max_keys_returned
            .unwrap_or(DEFAULT_MAX_KEYS_RETURNED),
    }
}

/// Optional field overrides for [`build_voucher_verification_input_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VoucherVerificationInputFormOverrides {
    /// Optional replacement [`ClaimVerifierVoucherVersion`].
    pub voucher_version: Option<ClaimVerifierVoucherVersion>,
    /// Optional replacement [`ClaimVoucherFormDescriptor`].
    pub voucher_form: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement [`Caip2ChainNamespace`].
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement PQ [`VerifierKeyFormDescriptor`].
    pub pq_verifier_key_form: Option<VerifierKeyFormDescriptor>,
    /// Optional replacement `Option<VerifierKeyFormDescriptor>` for classical dual signing.
    pub classical_verifier_key_form: Option<Option<VerifierKeyFormDescriptor>>,
    /// Optional replacement [`VoucherReplayKeyingPolicy`].
    pub replay_keying_policy: Option<VoucherReplayKeyingPolicy>,
}

/// Builds a valid [`VoucherVerificationInputForm`] defaulting to `BaseDualSigned` with `MlDsa87Primary` and `Some(BaseDualClassical)`.
#[must_use]
pub fn build_voucher_verification_input_form(
    overrides: VoucherVerificationInputFormOverrides,
) -> VoucherVerificationInputForm {
    VoucherVerificationInputForm {
        voucher_version: overrides
            .voucher_version
            .unwrap_or(ClaimVerifierVoucherVersion::CtClaimVoucherV1),
        voucher_form: overrides
            .voucher_form
            .unwrap_or(ClaimVoucherFormDescriptor::BaseDualSigned),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::Eip155),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        pq_verifier_key_form: overrides
            .pq_verifier_key_form
            .unwrap_or(VerifierKeyFormDescriptor::MlDsa87Primary),
        classical_verifier_key_form: overrides
            .classical_verifier_key_form
            .unwrap_or(Some(VerifierKeyFormDescriptor::BaseDualClassical)),
        replay_keying_policy: overrides
            .replay_keying_policy
            .unwrap_or(VoucherReplayKeyingPolicy::ExplicitVoucherNonce),
    }
}

/// Optional field overrides for [`build_issued_voucher_output_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IssuedVoucherOutputFormOverrides {
    /// Optional replacement [`ClaimVerifierVoucherVersion`].
    pub voucher_version: Option<ClaimVerifierVoucherVersion>,
    /// Optional replacement [`ClaimVoucherFormDescriptor`].
    pub voucher_form: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement [`Caip2ChainNamespace`].
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`ClaimProofClassIdentifier`].
    pub proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement [`VoucherReplayKeyingPolicy`].
    pub replay_keying_policy: Option<VoucherReplayKeyingPolicy>,
    /// Optional replacement [`ClaimSetEstablishmentPolicy`].
    pub claim_set_policy: Option<ClaimSetEstablishmentPolicy>,
    /// Optional replacement `max_covered_records`.
    pub max_covered_records: Option<u32>,
    /// Optional replacement `exposes_raw_proof_material` flag (`false` by default).
    pub exposes_raw_proof_material: Option<bool>,
}

/// Builds a valid [`IssuedVoucherOutputForm`] with `exposes_raw_proof_material == false`.
#[must_use]
pub fn build_issued_voucher_output_form(
    overrides: IssuedVoucherOutputFormOverrides,
) -> IssuedVoucherOutputForm {
    IssuedVoucherOutputForm {
        voucher_version: overrides
            .voucher_version
            .unwrap_or(ClaimVerifierVoucherVersion::CtClaimVoucherV1),
        voucher_form: overrides
            .voucher_form
            .unwrap_or(ClaimVoucherFormDescriptor::BaseDualSigned),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::Eip155),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        replay_keying_policy: overrides
            .replay_keying_policy
            .unwrap_or(VoucherReplayKeyingPolicy::ExplicitVoucherNonce),
        claim_set_policy: overrides
            .claim_set_policy
            .unwrap_or(ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification),
        max_covered_records: overrides
            .max_covered_records
            .unwrap_or(DEFAULT_MAX_COVERED_RECORDS),
        exposes_raw_proof_material: overrides.exposes_raw_proof_material.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_queried_verifier_keys_output_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QueriedVerifierKeysOutputFormOverrides {
    /// Optional replacement [`Caip2ChainNamespace`].
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`VerifierKeyFormDescriptor`].
    pub verifier_key_form: Option<VerifierKeyFormDescriptor>,
    /// Optional replacement `max_keys_returned`.
    pub max_keys_returned: Option<u16>,
}

/// Builds a valid [`QueriedVerifierKeysOutputForm`].
#[must_use]
pub fn build_queried_verifier_keys_output_form(
    overrides: QueriedVerifierKeysOutputFormOverrides,
) -> QueriedVerifierKeysOutputForm {
    QueriedVerifierKeysOutputForm {
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::Eip155),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        verifier_key_form: overrides
            .verifier_key_form
            .unwrap_or(VerifierKeyFormDescriptor::MlDsa87Primary),
        max_keys_returned: overrides
            .max_keys_returned
            .unwrap_or(DEFAULT_MAX_KEYS_RETURNED),
    }
}

/// Optional field overrides for [`build_verified_voucher_output_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedVoucherOutputFormOverrides {
    /// Optional replacement [`ClaimVerifierVoucherVersion`].
    pub voucher_version: Option<ClaimVerifierVoucherVersion>,
    /// Optional replacement [`ClaimVoucherFormDescriptor`].
    pub voucher_form: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement [`Caip2ChainNamespace`].
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement PQ [`VerifierKeyFormDescriptor`].
    pub pq_verifier_key_form: Option<VerifierKeyFormDescriptor>,
    /// Optional replacement `Option<VerifierKeyFormDescriptor>` for classical dual signing.
    pub classical_verifier_key_form: Option<Option<VerifierKeyFormDescriptor>>,
    /// Optional replacement [`VoucherReplayKeyingPolicy`].
    pub replay_keying_policy: Option<VoucherReplayKeyingPolicy>,
}

/// Builds a valid [`VerifiedVoucherOutputForm`].
#[must_use]
pub fn build_verified_voucher_output_form(
    overrides: VerifiedVoucherOutputFormOverrides,
) -> VerifiedVoucherOutputForm {
    VerifiedVoucherOutputForm {
        voucher_version: overrides
            .voucher_version
            .unwrap_or(ClaimVerifierVoucherVersion::CtClaimVoucherV1),
        voucher_form: overrides
            .voucher_form
            .unwrap_or(ClaimVoucherFormDescriptor::BaseDualSigned),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::Eip155),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        pq_verifier_key_form: overrides
            .pq_verifier_key_form
            .unwrap_or(VerifierKeyFormDescriptor::MlDsa87Primary),
        classical_verifier_key_form: overrides
            .classical_verifier_key_form
            .unwrap_or(Some(VerifierKeyFormDescriptor::BaseDualClassical)),
        replay_keying_policy: overrides
            .replay_keying_policy
            .unwrap_or(VoucherReplayKeyingPolicy::ExplicitVoucherNonce),
    }
}
