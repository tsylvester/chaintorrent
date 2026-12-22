//! Structural and constant-time equality (`PartialEq`, `Eq`) on move-only request, verification, output, and recovery-error envelopes behind `#[cfg(any(test, feature = "test-support"))]`.

use super::interface_envelopes::{
    ClaimVerifierOutput, ClaimVerifierOutputBody, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVoucherRequestInput, ClaimVoucherRequestInputError, ClaimVoucherVerificationInput,
    ClaimVoucherVerificationInputError, IssuedClaimVoucherOutput, IssuedClaimVoucherOutputError,
    VerifiedClaimVoucherOutput, VerifiedClaimVoucherOutputError,
};

impl PartialEq for ClaimVoucherRequestInput {
    fn eq(&self, other: &Self) -> bool {
        self.input_form == other.input_form
            && self.chain_id == other.chain_id
            && self.registry_contract == other.registry_contract
            && self.claimant_identity == other.claimant_identity
            && self.claimant_pq_commitment == other.claimant_pq_commitment
            && self.claimant_param_set_digest == other.claimant_param_set_digest
            && self.proof_class == other.proof_class
            && self.upstream_target == other.upstream_target
            && self.tls_profile == other.tls_profile
            && self.raw_proof_material == other.raw_proof_material
            && self.evidence_fingerprint == other.evidence_fingerprint
    }
}

impl Eq for ClaimVoucherRequestInput {}

impl PartialEq for ClaimVoucherRequestInputError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

impl Eq for ClaimVoucherRequestInputError {}

impl PartialEq for ClaimVoucherVerificationInput {
    fn eq(&self, other: &Self) -> bool {
        self.input_form == other.input_form
            && self.voucher == other.voucher
            && self.registered_keys == other.registered_keys
            && self.pq_calldata_public_key == other.pq_calldata_public_key
            && self.classical_calldata_public_key == other.classical_calldata_public_key
    }
}

impl Eq for ClaimVoucherVerificationInput {}

impl PartialEq for ClaimVoucherVerificationInputError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

impl Eq for ClaimVoucherVerificationInputError {}

impl PartialEq for ClaimVerifierPayloadBody {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::VoucherRequest(a), Self::VoucherRequest(b)) => a == b,
            (Self::KeyQuery(a), Self::KeyQuery(b)) => a == b,
            (Self::VoucherVerification(a), Self::VoucherVerification(b)) => a == b,
            (
                Self::VoucherRequest(_) | Self::KeyQuery(_) | Self::VoucherVerification(_),
                Self::VoucherRequest(_) | Self::KeyQuery(_) | Self::VoucherVerification(_),
            ) => false,
        }
    }
}

impl Eq for ClaimVerifierPayloadBody {}

impl PartialEq for ClaimVerifierPayload {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context && self.body == other.body
    }
}

impl Eq for ClaimVerifierPayload {}

impl PartialEq for IssuedClaimVoucherOutput {
    fn eq(&self, other: &Self) -> bool {
        self.output_form == other.output_form
            && self.voucher == other.voucher
            && self.deduplication_identity == other.deduplication_identity
            && self.claim_set_root == other.claim_set_root
            && self.covered_record_count == other.covered_record_count
            && self.signing_pq_key == other.signing_pq_key
            && self.signing_classical_key == other.signing_classical_key
            && self.proof_material_commit_receipt == other.proof_material_commit_receipt
    }
}

impl Eq for IssuedClaimVoucherOutput {}

impl PartialEq for IssuedClaimVoucherOutputError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

impl Eq for IssuedClaimVoucherOutputError {}

impl PartialEq for VerifiedClaimVoucherOutput {
    fn eq(&self, other: &Self) -> bool {
        self.output_form == other.output_form
            && self.voucher == other.voucher
            && self.deduplication_identity == other.deduplication_identity
            && self.proof_class == other.proof_class
            && self.claim_set_root == other.claim_set_root
            && self.verified_pq_key == other.verified_pq_key
            && self.verified_classical_key == other.verified_classical_key
    }
}

impl Eq for VerifiedClaimVoucherOutput {}

impl PartialEq for VerifiedClaimVoucherOutputError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

impl Eq for VerifiedClaimVoucherOutputError {}

impl PartialEq for ClaimVerifierOutputBody {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::IssuedVoucher(a), Self::IssuedVoucher(b)) => a == b,
            (Self::QueriedKeys(a), Self::QueriedKeys(b)) => a == b,
            (Self::VerifiedVoucher(a), Self::VerifiedVoucher(b)) => a == b,
            (
                Self::IssuedVoucher(_) | Self::QueriedKeys(_) | Self::VerifiedVoucher(_),
                Self::IssuedVoucher(_) | Self::QueriedKeys(_) | Self::VerifiedVoucher(_),
            ) => false,
        }
    }
}

impl Eq for ClaimVerifierOutputBody {}

impl PartialEq for ClaimVerifierOutput {
    fn eq(&self, other: &Self) -> bool {
        self.body == other.body
    }
}

impl Eq for ClaimVerifierOutput {}
