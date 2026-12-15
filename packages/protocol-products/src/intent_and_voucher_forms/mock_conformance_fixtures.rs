//! Reusable `test-support` conformance builders, function mock [`mock_run_intent_and_voucher_form_conformance`], and persisted regression and deterministic boundary fixtures.

#![allow(clippy::expect_used)]

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use crate::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::interface::{
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, ED25519_SIGNATURE_BYTES,
    IntentActionKind, IntentAndVoucherEncodingVersion, MAX_ECDSA_P384_SIGNATURE_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES, SignedIntentFormDescriptor,
};
use super::interface_error::{
    IntentAndVoucherFormsRegressionCase, IntentVoucherConformanceCheck,
    IntentVoucherConformanceDeps, IntentVoucherConformanceParams, IntentVoucherConformancePayload,
    IntentVoucherConformanceReturn, IntentVoucherConformanceSuccessReturn,
    IntentVoucherProductSample, IntentVoucherRegressionCase, MalformedClaimVoucherSample,
    MalformedSignedIntentSample,
};
use super::interface_products::{ClaimVoucherView, SignedIntentView};
use super::mock::{
    EvmSignedIntentViewOverrides, IntentNonceConstructorParamsOverrides,
    PqSignedIntentViewOverrides, VoucherNonceConstructorParamsOverrides,
    build_evm_signed_intent_view, build_intent_nonce, build_pq_signed_intent_view,
    build_voucher_nonce,
};
use super::mock_claim_voucher::{
    BaseDualSignedClaimVoucherViewOverrides, PqClaimVoucherViewOverrides,
    build_base_dual_signed_claim_voucher_view, build_pq_claim_voucher_view,
};

const DEFAULT_CONFORMANCE_CASES: u32 = 16;
const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x4D_u8; 32];

/// Optional field overrides for [`build_malformed_signed_intent_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MalformedSignedIntentSampleOverrides {
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub form_descriptor: Option<SignedIntentFormDescriptor>,
    /// Optional replacement non-empty `raw_encoding`.
    pub raw_encoding: Option<Vec<u8>>,
}

/// Builds a [`MalformedSignedIntentSample`] defaulting to a truncated `32`-byte zero word under `EvmEip712`.
pub fn build_malformed_signed_intent_sample(
    overrides: MalformedSignedIntentSampleOverrides,
) -> MalformedSignedIntentSample {
    MalformedSignedIntentSample {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712),
        raw_encoding: overrides.raw_encoding.unwrap_or_else(|| vec![0_u8; 32]),
    }
}

/// Optional field overrides for [`build_malformed_claim_voucher_sample`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MalformedClaimVoucherSampleOverrides {
    /// Optional replacement [`ClaimVoucherFormDescriptor`].
    pub form_descriptor: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement non-empty `raw_encoding`.
    pub raw_encoding: Option<Vec<u8>>,
}

/// Builds a [`MalformedClaimVoucherSample`] defaulting to a truncated `32`-byte zero word under `BaseDualSigned`.
pub fn build_malformed_claim_voucher_sample(
    overrides: MalformedClaimVoucherSampleOverrides,
) -> MalformedClaimVoucherSample {
    MalformedClaimVoucherSample {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(ClaimVoucherFormDescriptor::BaseDualSigned),
        raw_encoding: overrides.raw_encoding.unwrap_or_else(|| vec![0_u8; 32]),
    }
}

/// Optional field overrides for [`build_intent_voucher_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntentVoucherRegressionCaseOverrides {
    /// Optional replacement [`IntentVoucherConformanceCheck`].
    pub check: Option<IntentVoucherConformanceCheck>,
    /// Optional replacement [`IntentVoucherProductSample`].
    pub sample: Option<IntentVoucherProductSample>,
}

/// Builds a valid [`IntentVoucherRegressionCase`] aligning the default sample with `check`.
pub fn build_intent_voucher_regression_case(
    overrides: IntentVoucherRegressionCaseOverrides,
) -> IntentVoucherRegressionCase {
    let check = overrides
        .check
        .unwrap_or(IntentVoucherConformanceCheck::SignedIntentValidRoundTrip);
    let sample = overrides.sample.unwrap_or_else(|| match check {
        IntentVoucherConformanceCheck::SignedIntentValidRoundTrip
        | IntentVoucherConformanceCheck::SignedIntentUnsignedFrameInvariance => {
            IntentVoucherProductSample::ValidSignedIntent(Box::new(SignedIntentView::EvmEip712(
                build_evm_signed_intent_view(EvmSignedIntentViewOverrides::default()),
            )))
        }
        IntentVoucherConformanceCheck::SignedIntentMalformedRefusal => {
            IntentVoucherProductSample::MalformedSignedIntent(build_malformed_signed_intent_sample(
                MalformedSignedIntentSampleOverrides::default(),
            ))
        }
        IntentVoucherConformanceCheck::ClaimVoucherValidRoundTrip
        | IntentVoucherConformanceCheck::ClaimVoucherUnsignedPreimageInvariance => {
            IntentVoucherProductSample::ValidClaimVoucher(Box::new(
                ClaimVoucherView::BaseDualSigned(build_base_dual_signed_claim_voucher_view(
                    BaseDualSignedClaimVoucherViewOverrides::default(),
                )),
            ))
        }
        IntentVoucherConformanceCheck::ClaimVoucherMalformedRefusal => {
            IntentVoucherProductSample::MalformedClaimVoucher(build_malformed_claim_voucher_sample(
                MalformedClaimVoucherSampleOverrides::default(),
            ))
        }
    });
    IntentVoucherRegressionCase { check, sample }
}

/// Fieldless overrides struct for [`build_intent_voucher_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntentVoucherConformanceDepsOverrides;

/// Builds [`IntentVoucherConformanceDeps`].
pub fn build_intent_voucher_conformance_deps(
    _overrides: IntentVoucherConformanceDepsOverrides,
) -> IntentVoucherConformanceDeps {
    IntentVoucherConformanceDeps
}

/// Optional field overrides for [`build_intent_voucher_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntentVoucherConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`IntentVoucherConformanceParams`] with deterministic defaults.
pub fn build_intent_voucher_conformance_params(
    overrides: IntentVoucherConformanceParamsOverrides,
) -> IntentVoucherConformanceParams {
    IntentVoucherConformanceParams {
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(DEFAULT_CONFORMANCE_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Optional field overrides for [`build_intent_voucher_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntentVoucherConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<IntentVoucherRegressionCase>>,
}

/// Builds [`IntentVoucherConformancePayload`] populated with persisted in-package regression cases.
pub fn build_intent_voucher_conformance_payload(
    overrides: IntentVoucherConformancePayloadOverrides,
) -> IntentVoucherConformancePayload {
    IntentVoucherConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_persisted_regressions),
    }
}

/// Optional field overrides for [`build_intent_voucher_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntentVoucherConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`IntentVoucherConformanceSuccessReturn`].
pub fn build_intent_voucher_conformance_success_return(
    overrides: IntentVoucherConformanceSuccessReturnOverrides,
) -> IntentVoucherConformanceSuccessReturn {
    IntentVoucherConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(216),
    }
}

/// Optional field overrides for [`build_intent_and_voucher_forms_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntentAndVoucherFormsRegressionCaseOverrides {
    /// Optional replacement reduced fuzz `raw_input` byte vector.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds an [`IntentAndVoucherFormsRegressionCase`] defaulting to a non-empty malformed `CAIP-2` and `V1`-header probe vector.
pub fn build_intent_and_voucher_forms_regression_case(
    overrides: IntentAndVoucherFormsRegressionCaseOverrides,
) -> IntentAndVoucherFormsRegressionCase {
    IntentAndVoucherFormsRegressionCase {
        raw_input: overrides.raw_input.unwrap_or_else(|| b"eip155:00".to_vec()),
    }
}

/// Production-typed standalone function mock for [`super::run_intent_and_voucher_form_conformance`].
pub fn mock_run_intent_and_voucher_form_conformance(
    _deps: &IntentVoucherConformanceDeps,
    params: IntentVoucherConformanceParams,
    payload: IntentVoucherConformancePayload,
) -> IntentVoucherConformanceReturn {
    let proptest_total = usize::try_from(params.proptest_cases)
        .expect("u32 proptest_cases fits in usize")
        .saturating_mul(12);
    let total = payload
        .regression_cases
        .len()
        .saturating_add(in_folder_boundary_cases().len())
        .saturating_add(proptest_total);
    Ok(build_intent_voucher_conformance_success_return(
        IntentVoucherConformanceSuccessReturnOverrides {
            cases_verified: Some(total),
        },
    ))
}

fn flip_non_zero_byte(bytes: &mut [u8]) {
    if let Some(first) = bytes.first_mut() {
        *first = if *first == 0xAA { 0x55 } else { 0xAA };
    }
}

pub(super) fn mutate_signed_intent_signature(view: &SignedIntentView) -> SignedIntentView {
    let mut mutated = view.clone();
    match &mut mutated {
        SignedIntentView::EvmEip712(evm) => {
            evm.signer_key_commitment[0] ^= 0x0F;
            if evm.signer_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                evm.signer_key_commitment[0] = 0xAA;
            }
            flip_non_zero_byte(&mut evm.signature_bytes);
        }
        SignedIntentView::PqNativeMlDsa87(pq) => {
            pq.signer_key_commitment[0] ^= 0x0F;
            if pq.signer_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                pq.signer_key_commitment[0] = 0xAA;
            }
            flip_non_zero_byte(&mut pq.signature_bytes);
        }
    }
    mutated
}

pub(super) fn mutate_claim_voucher_signatures(view: &ClaimVoucherView) -> ClaimVoucherView {
    let mut mutated = view.clone();
    match &mut mutated {
        ClaimVoucherView::BaseDualSigned(dual) => {
            flip_non_zero_byte(&mut dual.mldsa87_signature);
            flip_non_zero_byte(&mut dual.classical_signature);
        }
        ClaimVoucherView::PqPureMlDsa87(pq) => {
            flip_non_zero_byte(&mut pq.mldsa87_signature);
        }
    }
    mutated
}

pub(super) fn default_persisted_regressions() -> Vec<IntentVoucherRegressionCase> {
    let evm_view = SignedIntentView::EvmEip712(build_evm_signed_intent_view(
        EvmSignedIntentViewOverrides::default(),
    ));
    let pq_intent_view = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides::default(),
    ));
    let dual_voucher_view =
        ClaimVoucherView::BaseDualSigned(build_base_dual_signed_claim_voucher_view(
            BaseDualSignedClaimVoucherViewOverrides::default(),
        ));
    let pq_voucher_view = ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(
        PqClaimVoucherViewOverrides::default(),
    ));
    vec![
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentValidRoundTrip,
            sample: IntentVoucherProductSample::ValidSignedIntent(Box::new(evm_view.clone())),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentValidRoundTrip,
            sample: IntentVoucherProductSample::ValidSignedIntent(Box::new(pq_intent_view.clone())),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentUnsignedFrameInvariance,
            sample: IntentVoucherProductSample::ValidSignedIntent(Box::new(evm_view)),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentUnsignedFrameInvariance,
            sample: IntentVoucherProductSample::ValidSignedIntent(Box::new(pq_intent_view)),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentMalformedRefusal,
            sample: IntentVoucherProductSample::MalformedSignedIntent(
                MalformedSignedIntentSample {
                    form_descriptor: SignedIntentFormDescriptor::EvmEip712,
                    raw_encoding: vec![IntentAndVoucherEncodingVersion::V1.wire_code()],
                },
            ),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentMalformedRefusal,
            sample: IntentVoucherProductSample::MalformedSignedIntent(
                MalformedSignedIntentSample {
                    form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
                    raw_encoding: vec![2_u8; 64],
                },
            ),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherValidRoundTrip,
            sample: IntentVoucherProductSample::ValidClaimVoucher(Box::new(
                dual_voucher_view.clone(),
            )),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherValidRoundTrip,
            sample: IntentVoucherProductSample::ValidClaimVoucher(Box::new(
                pq_voucher_view.clone(),
            )),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherUnsignedPreimageInvariance,
            sample: IntentVoucherProductSample::ValidClaimVoucher(Box::new(dual_voucher_view)),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherUnsignedPreimageInvariance,
            sample: IntentVoucherProductSample::ValidClaimVoucher(Box::new(pq_voucher_view)),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherMalformedRefusal,
            sample: IntentVoucherProductSample::MalformedClaimVoucher(
                MalformedClaimVoucherSample {
                    form_descriptor: ClaimVoucherFormDescriptor::BaseDualSigned,
                    raw_encoding: vec![IntentAndVoucherEncodingVersion::V1.wire_code()],
                },
            ),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherMalformedRefusal,
            sample: IntentVoucherProductSample::MalformedClaimVoucher(
                MalformedClaimVoucherSample {
                    form_descriptor: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    raw_encoding: vec![2_u8; 64],
                },
            ),
        },
    ]
}

pub(super) fn in_folder_boundary_cases() -> Vec<IntentVoucherRegressionCase> {
    let min_evm_intent =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            chain_id: Some(1),
            action_kind: Some(IntentActionKind::BindHandshakeKey),
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
                counter: Some(0),
            })),
            expires_at_unix_seconds: Some(1),
            call_payload: Some(vec![0x01_u8; MIN_INTENT_CALL_PAYLOAD_BYTES]),
            signer_scheme: Some(SignatureSchemeId::Ed25519),
            signature_bytes: Some(vec![0xAB_u8; ED25519_SIGNATURE_BYTES]),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let max_pq_intent = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            chain_id: Some(u64::MAX),
            action_kind: Some(IntentActionKind::RevokeVerifierKey),
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
                counter: Some(u64::MAX),
            })),
            expires_at_unix_seconds: Some(u64::MAX),
            signature_bytes: Some(vec![0xFF_u8; ML_DSA_87_SIGNATURE_BYTES]),
            ..PqSignedIntentViewOverrides::default()
        },
    ));
    let max_dual_voucher = ClaimVoucherView::BaseDualSigned(
        build_base_dual_signed_claim_voucher_view(BaseDualSignedClaimVoucherViewOverrides {
            chain_id: Some(u64::MAX),
            registry_contract: Some([0xFE_u8; EVM_PRINCIPAL_ID_BYTES]),
            claimant_identity: Some([0xFD_u8; EVM_PRINCIPAL_ID_BYTES]),
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
                    nonce: Some(u64::MAX),
                },
            )),
            proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
            issued_at_unix_seconds: Some(u64::MAX - 1),
            expires_at_unix_seconds: Some(u64::MAX),
            classical_verifier_scheme: Some(SignatureSchemeId::EcdsaP384),
            classical_signature: Some(vec![0xCC_u8; MAX_ECDSA_P384_SIGNATURE_BYTES]),
            ..BaseDualSignedClaimVoucherViewOverrides::default()
        }),
    );
    let min_pq_voucher =
        ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
            chain_id: Some(1),
            registry_contract: Some([0x10_u8; BYTES64_IDENTIFIER_BYTES]),
            claimant_identity: Some([0x20_u8; BYTES64_IDENTIFIER_BYTES]),
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
                    nonce: Some(1),
                },
            )),
            issued_at_unix_seconds: Some(1),
            expires_at_unix_seconds: Some(2),
            ..PqClaimVoucherViewOverrides::default()
        }));
    vec![
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentValidRoundTrip,
            sample: IntentVoucherProductSample::ValidSignedIntent(Box::new(min_evm_intent.clone())),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentValidRoundTrip,
            sample: IntentVoucherProductSample::ValidSignedIntent(Box::new(max_pq_intent.clone())),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentUnsignedFrameInvariance,
            sample: IntentVoucherProductSample::ValidSignedIntent(Box::new(min_evm_intent)),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentUnsignedFrameInvariance,
            sample: IntentVoucherProductSample::ValidSignedIntent(Box::new(max_pq_intent)),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentMalformedRefusal,
            sample: IntentVoucherProductSample::MalformedSignedIntent(
                MalformedSignedIntentSample {
                    form_descriptor: SignedIntentFormDescriptor::EvmEip712,
                    raw_encoding: vec![0xFF_u8; 17],
                },
            ),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::SignedIntentMalformedRefusal,
            sample: IntentVoucherProductSample::MalformedSignedIntent(
                MalformedSignedIntentSample {
                    form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
                    raw_encoding: vec![0xFF_u8; 17],
                },
            ),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherValidRoundTrip,
            sample: IntentVoucherProductSample::ValidClaimVoucher(Box::new(
                max_dual_voucher.clone(),
            )),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherValidRoundTrip,
            sample: IntentVoucherProductSample::ValidClaimVoucher(Box::new(min_pq_voucher.clone())),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherUnsignedPreimageInvariance,
            sample: IntentVoucherProductSample::ValidClaimVoucher(Box::new(max_dual_voucher)),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherUnsignedPreimageInvariance,
            sample: IntentVoucherProductSample::ValidClaimVoucher(Box::new(min_pq_voucher)),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherMalformedRefusal,
            sample: IntentVoucherProductSample::MalformedClaimVoucher(
                MalformedClaimVoucherSample {
                    form_descriptor: ClaimVoucherFormDescriptor::BaseDualSigned,
                    raw_encoding: vec![0xFF_u8; 17],
                },
            ),
        },
        IntentVoucherRegressionCase {
            check: IntentVoucherConformanceCheck::ClaimVoucherMalformedRefusal,
            sample: IntentVoucherProductSample::MalformedClaimVoucher(
                MalformedClaimVoucherSample {
                    form_descriptor: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    raw_encoding: vec![0xFF_u8; 17],
                },
            ),
        },
    ]
}
