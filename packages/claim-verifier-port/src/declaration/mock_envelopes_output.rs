//! Reusable `test-support` builders for issued/queried/verified output envelopes, output recovery errors, `ClaimVerifierOutput`, and regression cases.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    ClaimVoucherProduct, build_claim_voucher_product,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use super::interface::{
    IssuedVoucherOutputForm, QueriedVerifierKeysOutputForm, VerifiedVoucherOutputForm,
};
use super::interface_envelopes::{
    ClaimVerifierOutput, ClaimVerifierOutputBody, IssuedClaimVoucherOutput,
    IssuedClaimVoucherOutputConstructorParams, IssuedClaimVoucherOutputError,
    VerifiedClaimVoucherOutput, VerifiedClaimVoucherOutputConstructorParams,
    VerifiedClaimVoucherOutputError, VerifierKeyQueryOutput,
    VerifierKeyQueryOutputConstructorParams,
};
use super::interface_error::{
    ClaimVerifierDeclarationError, ClaimVerifierDeclarationRegressionCase,
};
use super::interface_records::{VerifierKeyRecord, VerifierKeySet, VoucherDeduplicationIdentity};
use super::mock::{
    VerifierKeyRecordConstructorParamsOverrides, VerifierKeySetConstructorParamsOverrides,
    VoucherDeduplicationIdentityConstructorParamsOverrides, build_verifier_key_record,
    build_verifier_key_set, build_voucher_deduplication_identity, default_proof_material_form,
};
use super::mock_envelopes::build_default_classical_verifier_record;
use super::mock_forms::{
    IssuedVoucherOutputFormOverrides, QueriedVerifierKeysOutputFormOverrides,
    VerifiedVoucherOutputFormOverrides, build_issued_voucher_output_form,
    build_queried_verifier_keys_output_form, build_verified_voucher_output_form,
};

const DEFAULT_COVERED_RECORD_COUNT: u32 = 12;

/// Optional field overrides for [`build_issued_claim_voucher_output_constructor_params`] and [`build_issued_claim_voucher_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IssuedClaimVoucherOutputConstructorParamsOverrides {
    /// Optional replacement [`IssuedVoucherOutputForm`].
    pub output_form: Option<IssuedVoucherOutputForm>,
    /// Optional replacement move-only [`ClaimVoucherProduct`].
    pub voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement [`VoucherDeduplicationIdentity`].
    pub deduplication_identity: Option<VoucherDeduplicationIdentity>,
    /// Optional replacement [`CtMerkle512Root`].
    pub claim_set_root: Option<CtMerkle512Root>,
    /// Optional replacement `covered_record_count`.
    pub covered_record_count: Option<u32>,
    /// Optional replacement PQ [`VerifierKeyRecord`].
    pub signing_pq_key: Option<VerifierKeyRecord>,
    /// Optional replacement `Option<VerifierKeyRecord>` for classical dual signing.
    pub signing_classical_key: Option<Option<VerifierKeyRecord>>,
    /// Optional replacement [`SingleUseCommitReceipt`].
    pub proof_material_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds valid [`IssuedClaimVoucherOutputConstructorParams`].
#[must_use]
pub fn build_issued_claim_voucher_output_constructor_params(
    overrides: IssuedClaimVoucherOutputConstructorParamsOverrides,
) -> IssuedClaimVoucherOutputConstructorParams {
    IssuedClaimVoucherOutputConstructorParams {
        output_form: overrides.output_form.unwrap_or_else(|| {
            build_issued_voucher_output_form(IssuedVoucherOutputFormOverrides::default())
        }),
        voucher: overrides.voucher.unwrap_or_else(|| {
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                view: None,
            })
        }),
        deduplication_identity: overrides.deduplication_identity.unwrap_or_else(|| {
            build_voucher_deduplication_identity(
                VoucherDeduplicationIdentityConstructorParamsOverrides::default(),
            )
        }),
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        covered_record_count: overrides
            .covered_record_count
            .unwrap_or(DEFAULT_COVERED_RECORD_COUNT),
        signing_pq_key: overrides.signing_pq_key.unwrap_or_else(|| {
            build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides::default())
        }),
        signing_classical_key: overrides
            .signing_classical_key
            .unwrap_or_else(|| Some(build_default_classical_verifier_record())),
        proof_material_commit_receipt: overrides.proof_material_commit_receipt.unwrap_or_else(
            || {
                build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                    form_descriptor: Some(default_proof_material_form()),
                    commit_mode: Some(SingleUseCommitMode::OutputEmission),
                })
            },
        ),
    }
}

/// Builds a real validated move-only [`IssuedClaimVoucherOutput`].
#[must_use]
pub fn build_issued_claim_voucher_output(
    overrides: IssuedClaimVoucherOutputConstructorParamsOverrides,
) -> IssuedClaimVoucherOutput {
    IssuedClaimVoucherOutput::try_new(build_issued_claim_voucher_output_constructor_params(
        overrides,
    ))
    .expect("built IssuedClaimVoucherOutputConstructorParams satisfy issuance output invariants")
}

/// Optional field overrides for [`build_issued_claim_voucher_output_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IssuedClaimVoucherOutputErrorOverrides {
    /// Optional replacement [`ClaimVerifierDeclarationError`].
    pub reason: Option<ClaimVerifierDeclarationError>,
    /// Optional replacement unconsumed [`ClaimVoucherProduct`].
    pub unconsumed: Option<ClaimVoucherProduct>,
}

/// Builds a real move-only [`IssuedClaimVoucherOutputError`].
#[must_use]
pub fn build_issued_claim_voucher_output_error(
    overrides: IssuedClaimVoucherOutputErrorOverrides,
) -> IssuedClaimVoucherOutputError {
    IssuedClaimVoucherOutputError {
        reason: overrides
            .reason
            .unwrap_or(ClaimVerifierDeclarationError::RawProofExposureDisallowed),
        unconsumed: Box::new(overrides.unconsumed.unwrap_or_else(|| {
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default())
        })),
    }
}

/// Optional field overrides for [`build_verifier_key_query_output_constructor_params`] and [`build_verifier_key_query_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifierKeyQueryOutputConstructorParamsOverrides {
    /// Optional replacement [`QueriedVerifierKeysOutputForm`].
    pub output_form: Option<QueriedVerifierKeysOutputForm>,
    /// Optional replacement [`VerifierKeySet`].
    pub keys: Option<VerifierKeySet>,
}

/// Builds valid [`VerifierKeyQueryOutputConstructorParams`].
#[must_use]
pub fn build_verifier_key_query_output_constructor_params(
    overrides: VerifierKeyQueryOutputConstructorParamsOverrides,
) -> VerifierKeyQueryOutputConstructorParams {
    VerifierKeyQueryOutputConstructorParams {
        output_form: overrides.output_form.unwrap_or_else(|| {
            build_queried_verifier_keys_output_form(
                QueriedVerifierKeysOutputFormOverrides::default(),
            )
        }),
        keys: overrides.keys.unwrap_or_else(|| {
            build_verifier_key_set(VerifierKeySetConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a real validated [`VerifierKeyQueryOutput`].
#[must_use]
pub fn build_verifier_key_query_output(
    overrides: VerifierKeyQueryOutputConstructorParamsOverrides,
) -> VerifierKeyQueryOutput {
    VerifierKeyQueryOutput::try_new(build_verifier_key_query_output_constructor_params(
        overrides,
    ))
    .expect("built VerifierKeyQueryOutputConstructorParams satisfy query output invariants")
}

/// Optional field overrides for [`build_verified_claim_voucher_output_constructor_params`] and [`build_verified_claim_voucher_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct VerifiedClaimVoucherOutputConstructorParamsOverrides {
    /// Optional replacement [`VerifiedVoucherOutputForm`].
    pub output_form: Option<VerifiedVoucherOutputForm>,
    /// Optional replacement move-only [`ClaimVoucherProduct`].
    pub voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement [`VoucherDeduplicationIdentity`].
    pub deduplication_identity: Option<VoucherDeduplicationIdentity>,
    /// Optional replacement [`ClaimProofClassIdentifier`].
    pub proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement [`CtMerkle512Root`].
    pub claim_set_root: Option<CtMerkle512Root>,
    /// Optional replacement PQ [`VerifierKeyRecord`].
    pub verified_pq_key: Option<VerifierKeyRecord>,
    /// Optional replacement `Option<VerifierKeyRecord>` for classical dual verification.
    pub verified_classical_key: Option<Option<VerifierKeyRecord>>,
}

/// Builds valid [`VerifiedClaimVoucherOutputConstructorParams`].
#[must_use]
pub fn build_verified_claim_voucher_output_constructor_params(
    overrides: VerifiedClaimVoucherOutputConstructorParamsOverrides,
) -> VerifiedClaimVoucherOutputConstructorParams {
    VerifiedClaimVoucherOutputConstructorParams {
        output_form: overrides.output_form.unwrap_or_else(|| {
            build_verified_voucher_output_form(VerifiedVoucherOutputFormOverrides::default())
        }),
        voucher: overrides.voucher.unwrap_or_else(|| {
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                view: None,
            })
        }),
        deduplication_identity: overrides.deduplication_identity.unwrap_or_else(|| {
            build_voucher_deduplication_identity(
                VoucherDeduplicationIdentityConstructorParamsOverrides::default(),
            )
        }),
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        claim_set_root: overrides.claim_set_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        verified_pq_key: overrides.verified_pq_key.unwrap_or_else(|| {
            build_verifier_key_record(VerifierKeyRecordConstructorParamsOverrides::default())
        }),
        verified_classical_key: overrides
            .verified_classical_key
            .unwrap_or_else(|| Some(build_default_classical_verifier_record())),
    }
}

/// Builds a real validated move-only [`VerifiedClaimVoucherOutput`].
#[must_use]
pub fn build_verified_claim_voucher_output(
    overrides: VerifiedClaimVoucherOutputConstructorParamsOverrides,
) -> VerifiedClaimVoucherOutput {
    VerifiedClaimVoucherOutput::try_new(build_verified_claim_voucher_output_constructor_params(
        overrides,
    ))
    .expect(
        "built VerifiedClaimVoucherOutputConstructorParams satisfy verification output invariants",
    )
}

/// Optional field overrides for [`build_verified_claim_voucher_output_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct VerifiedClaimVoucherOutputErrorOverrides {
    /// Optional replacement [`ClaimVerifierDeclarationError`].
    pub reason: Option<ClaimVerifierDeclarationError>,
    /// Optional replacement unconsumed [`ClaimVoucherProduct`].
    pub unconsumed: Option<ClaimVoucherProduct>,
}

/// Builds a real move-only [`VerifiedClaimVoucherOutputError`].
#[must_use]
pub fn build_verified_claim_voucher_output_error(
    overrides: VerifiedClaimVoucherOutputErrorOverrides,
) -> VerifiedClaimVoucherOutputError {
    VerifiedClaimVoucherOutputError {
        reason: overrides
            .reason
            .unwrap_or(ClaimVerifierDeclarationError::VerifiedKeyRevoked),
        unconsumed: Box::new(overrides.unconsumed.unwrap_or_else(|| {
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default())
        })),
    }
}

/// Optional field overrides for [`build_claim_verifier_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierOutputOverrides {
    /// Optional replacement [`ClaimVerifierOutputBody`].
    pub body: Option<ClaimVerifierOutputBody>,
}

/// Builds a real move-only [`ClaimVerifierOutput`] defaulting to an `IssuedVoucher` body.
#[must_use]
pub fn build_claim_verifier_output(overrides: ClaimVerifierOutputOverrides) -> ClaimVerifierOutput {
    ClaimVerifierOutput {
        body: overrides.body.unwrap_or_else(|| {
            ClaimVerifierOutputBody::IssuedVoucher(build_issued_claim_voucher_output(
                IssuedClaimVoucherOutputConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_declaration_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierDeclarationRegressionCaseOverrides {
    /// Optional replacement raw untrusted boundary bytes.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a [`ClaimVerifierDeclarationRegressionCase`] fixture.
#[must_use]
pub fn build_claim_verifier_declaration_regression_case(
    overrides: ClaimVerifierDeclarationRegressionCaseOverrides,
) -> ClaimVerifierDeclarationRegressionCase {
    ClaimVerifierDeclarationRegressionCase {
        raw_input: overrides
            .raw_input
            .unwrap_or_else(|| vec![0_u8, 0xFF_u8, b' ', b'm', b'o', b'c', b'k']),
    }
}
