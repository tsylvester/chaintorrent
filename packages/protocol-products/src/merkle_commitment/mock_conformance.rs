//! Four-slot product-form conformance runner `run_merkle_commitment_form_conformance` with persisted regression replay
//! and `FileFailurePersistence::SourceParallel("proptest-regressions")`.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind, MerkleCommitmentError,
};
use super::interface_products::{
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct, MerkleCustodyChallengeView,
    MerkleOutboardForm, MerkleOutboardProduct, MerkleRootForm, MerkleRootProduct,
    MerkleVerificationSecretForm, MerkleVerificationSecretProduct, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct,
};
use super::mock::{
    MerkleRootProductConstructorParamsOverrides,
    MerkleVerificationSecretProductConstructorParamsOverrides, build_merkle_root_product,
    build_merkle_verification_secret_product,
};
use super::mock_proptest::{
    RelatedMerkleCustodyChallengePair, build_related_merkle_custody_challenge_pair,
};
use super::mock_streaming::{
    MerkleCustodyChallengeProductConstructorParamsOverrides,
    MerkleCustodyChallengeRequestViewOverrides, MerkleOutboardProductConstructorParamsOverrides,
    MerkleVerifiedSliceProductConstructorParamsOverrides, build_merkle_custody_challenge_product,
    build_merkle_custody_challenge_request_view, build_merkle_outboard_product,
    build_merkle_verified_slice_product,
};

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x6D_u8; 32];

/// Closed check identifier naming each product-form conformance obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MerkleFormConformanceCheck {
    /// Valid [`MerkleRootProduct`] round-trip check.
    RootValidRoundTrip,
    /// Malformed [`MerkleRootProduct`] refusal check.
    RootMalformedRefusal,
    /// Valid [`MerkleVerificationSecretProduct`] round-trip check.
    VerificationSecretValidRoundTrip,
    /// Malformed [`MerkleVerificationSecretProduct`] refusal check.
    VerificationSecretMalformedRefusal,
    /// Valid [`MerkleOutboardProduct`] round-trip check.
    OutboardValidRoundTrip,
    /// Malformed [`MerkleOutboardProduct`] refusal check.
    OutboardMalformedRefusal,
    /// Valid [`MerkleVerifiedSliceProduct`] round-trip check.
    VerifiedSliceValidRoundTrip,
    /// Malformed [`MerkleVerifiedSliceProduct`] refusal check.
    VerifiedSliceMalformedRefusal,
    /// Valid standalone [`MerkleCustodyChallengeProduct`] round-trip check.
    CustodyChallengeValidRoundTrip,
    /// Malformed standalone [`MerkleCustodyChallengeProduct`] refusal check.
    CustodyChallengeMalformedRefusal,
    /// Valid relational `(Request, AuditPacket)` custody-challenge check.
    CustodyChallengeRelatedPairValid,
    /// Mismatched relational `(Request, AuditPacket)` refusal check.
    CustodyChallengeMismatchedPairRefusal,
}

impl MerkleFormConformanceCheck {
    /// Complete ordered list of all twelve closed [`MerkleFormConformanceCheck`] variants.
    pub const ALL: [Self; 12] = [
        Self::RootValidRoundTrip,
        Self::RootMalformedRefusal,
        Self::VerificationSecretValidRoundTrip,
        Self::VerificationSecretMalformedRefusal,
        Self::OutboardValidRoundTrip,
        Self::OutboardMalformedRefusal,
        Self::VerifiedSliceValidRoundTrip,
        Self::VerifiedSliceMalformedRefusal,
        Self::CustodyChallengeValidRoundTrip,
        Self::CustodyChallengeMalformedRefusal,
        Self::CustodyChallengeRelatedPairValid,
        Self::CustodyChallengeMismatchedPairRefusal,
    ];

    /// Total canonical lowercase ASCII spelling for this conformance check.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RootValidRoundTrip => "root_valid_round_trip",
            Self::RootMalformedRefusal => "root_malformed_refusal",
            Self::VerificationSecretValidRoundTrip => "verification_secret_valid_round_trip",
            Self::VerificationSecretMalformedRefusal => "verification_secret_malformed_refusal",
            Self::OutboardValidRoundTrip => "outboard_valid_round_trip",
            Self::OutboardMalformedRefusal => "outboard_malformed_refusal",
            Self::VerifiedSliceValidRoundTrip => "verified_slice_valid_round_trip",
            Self::VerifiedSliceMalformedRefusal => "verified_slice_malformed_refusal",
            Self::CustodyChallengeValidRoundTrip => "custody_challenge_valid_round_trip",
            Self::CustodyChallengeMalformedRefusal => "custody_challenge_malformed_refusal",
            Self::CustodyChallengeRelatedPairValid => "custody_challenge_related_pair_valid",
            Self::CustodyChallengeMismatchedPairRefusal => {
                "custody_challenge_mismatched_pair_refusal"
            }
        }
    }
}

/// Closed subject carried inside a [`MerkleFormConformanceRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MerkleFormConformanceCaseSubject {
    /// [`MerkleRootProduct`] replayed against `accepted_form`.
    Root {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: MerkleRootForm,
        /// Candidate product wrapper.
        product: MerkleRootProduct,
    },
    /// [`MerkleVerificationSecretProduct`] replayed against `accepted_form`.
    VerificationSecret {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: MerkleVerificationSecretForm,
        /// Candidate product wrapper.
        product: MerkleVerificationSecretProduct,
    },
    /// [`MerkleOutboardProduct`] replayed against `accepted_form`.
    Outboard {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: MerkleOutboardForm,
        /// Candidate product wrapper.
        product: MerkleOutboardProduct,
    },
    /// [`MerkleVerifiedSliceProduct`] replayed against `accepted_form`.
    VerifiedSlice {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: MerkleVerifiedSliceForm,
        /// Candidate product wrapper.
        product: MerkleVerifiedSliceProduct,
    },
    /// Standalone [`MerkleCustodyChallengeProduct`] replayed against `accepted_form`.
    CustodyChallenge {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: MerkleCustodyChallengeForm,
        /// Candidate product wrapper.
        product: MerkleCustodyChallengeProduct,
    },
    /// Relational [`RelatedMerkleCustodyChallengePair`] replayed against `accepted_audit_form`.
    CustodyChallengePair {
        /// `AuditPacket` form descriptor passed to `decode_receipt`.
        accepted_audit_form: MerkleCustodyChallengeForm,
        /// Candidate `(Request, AuditPacket)` pair.
        pair: RelatedMerkleCustodyChallengePair,
    },
}

/// Persisted regression fixture replayed ahead of seeded `proptest` samples in
/// [`super::run_merkle_commitment_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleFormConformanceRegressionCase {
    /// Diagnostic label identifying this regression fixture.
    pub case_label: String,
    /// `true` when `subject` must pass `decode_receipt` round-trip; `false` when `subject` must be refused.
    pub expect_valid: bool,
    /// Product wrapper or relational pair under test.
    pub subject: MerkleFormConformanceCaseSubject,
}

/// Optional field overrides for [`build_merkle_form_conformance_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleFormConformanceRegressionCaseOverrides {
    /// Optional replacement `case_label`.
    pub case_label: Option<String>,
    /// Optional replacement `expect_valid`.
    pub expect_valid: Option<bool>,
    /// Optional replacement `subject`.
    pub subject: Option<MerkleFormConformanceCaseSubject>,
}

/// Builds a valid [`MerkleFormConformanceRegressionCase`] with documented defaults.
pub fn build_merkle_form_conformance_regression_case(
    overrides: MerkleFormConformanceRegressionCaseOverrides,
) -> MerkleFormConformanceRegressionCase {
    let default_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    MerkleFormConformanceRegressionCase {
        case_label: overrides
            .case_label
            .unwrap_or_else(|| String::from("default_root_valid_regression")),
        expect_valid: overrides.expect_valid.unwrap_or(true),
        subject: overrides
            .subject
            .unwrap_or_else(|| MerkleFormConformanceCaseSubject::Root {
                accepted_form: default_form,
                product: build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                    form: Some(default_form),
                    view: None,
                }),
            }),
    }
}

/// Collaborator dependencies slot for [`super::run_merkle_commitment_form_conformance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleFormConformanceDeps;

/// Optional field overrides for [`build_merkle_form_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleFormConformanceDepsOverrides;

/// Builds [`MerkleFormConformanceDeps`].
pub fn build_merkle_form_conformance_deps(
    _overrides: MerkleFormConformanceDepsOverrides,
) -> MerkleFormConformanceDeps {
    MerkleFormConformanceDeps
}

/// Control parameters slot for [`super::run_merkle_commitment_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleFormConformanceParams {
    /// Number of seeded `proptest` samples executed per closed form variant check.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_merkle_form_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleFormConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`MerkleFormConformanceParams`] with documented defaults (`2` seeded cases per form check).
pub fn build_merkle_form_conformance_params(
    overrides: MerkleFormConformanceParamsOverrides,
) -> MerkleFormConformanceParams {
    MerkleFormConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(2),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Runtime payload slot for [`super::run_merkle_commitment_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleFormConformancePayload {
    /// Persisted regression fixtures replayed ahead of new seeded `proptest` samples.
    pub regression_cases: Vec<MerkleFormConformanceRegressionCase>,
}

/// Optional field overrides for [`build_merkle_form_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleFormConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<MerkleFormConformanceRegressionCase>>,
}

/// Builds [`MerkleFormConformancePayload`] populated with persisted valid and malformed regression fixtures.
pub fn build_merkle_form_conformance_payload(
    overrides: MerkleFormConformancePayloadOverrides,
) -> MerkleFormConformancePayload {
    MerkleFormConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_persisted_regression_cases),
    }
}

/// Success return value of [`super::run_merkle_commitment_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleFormConformanceSuccessReturn {
    /// Total count of regression fixtures, boundary samples, and seeded `proptest` cases verified.
    pub cases_verified: usize,
}

/// Optional field overrides for [`build_merkle_form_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleFormConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`MerkleFormConformanceSuccessReturn`] with documented defaults.
pub fn build_merkle_form_conformance_success_return(
    overrides: MerkleFormConformanceSuccessReturnOverrides,
) -> MerkleFormConformanceSuccessReturn {
    MerkleFormConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Secret-free typed conformance failure returned by [`super::run_merkle_commitment_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleFormConformanceError {
    /// Closed conformance check that failed.
    pub check: MerkleFormConformanceCheck,
    /// Secret-free diagnostic summary naming the case or form descriptor that violated conformance.
    pub detail: String,
    /// Underlying [`MerkleCommitmentError`] when an expected-valid sample failed `decode_receipt`.
    pub decode_error: Option<MerkleCommitmentError>,
}

impl Display for MerkleFormConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.decode_error {
            Some(err) => write!(
                f,
                "merkle form conformance check {} failed ({}): {err}",
                self.check.name(),
                self.detail
            ),
            None => write!(
                f,
                "merkle form conformance check {} failed ({})",
                self.check.name(),
                self.detail
            ),
        }
    }
}

impl Error for MerkleFormConformanceError {}

/// Optional field overrides for [`build_merkle_form_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleFormConformanceErrorOverrides {
    /// Optional replacement `check`.
    pub check: Option<MerkleFormConformanceCheck>,
    /// Optional replacement `detail`.
    pub detail: Option<String>,
    /// Optional replacement `decode_error`.
    pub decode_error: Option<Option<MerkleCommitmentError>>,
}

/// Builds [`MerkleFormConformanceError`] with documented defaults.
pub fn build_merkle_form_conformance_error(
    overrides: MerkleFormConformanceErrorOverrides,
) -> MerkleFormConformanceError {
    MerkleFormConformanceError {
        check: overrides
            .check
            .unwrap_or(MerkleFormConformanceCheck::RootValidRoundTrip),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("conformance_violation")),
        decode_error: overrides
            .decode_error
            .unwrap_or(Some(MerkleCommitmentError::FormDescriptorMismatch)),
    }
}

/// Two-arm outcome returned by [`super::run_merkle_commitment_form_conformance`].
pub type MerkleFormConformanceReturn =
    Result<MerkleFormConformanceSuccessReturn, MerkleFormConformanceError>;

/// Four-slot standalone function type for [`super::run_merkle_commitment_form_conformance`].
pub type MerkleFormConformanceFn = fn(
    &MerkleFormConformanceDeps,
    MerkleFormConformanceParams,
    MerkleFormConformancePayload,
) -> MerkleFormConformanceReturn;

/// Production-typed four-slot function mock for [`MerkleFormConformanceFn`].
pub fn mock_run_merkle_commitment_form_conformance(
    _deps: &MerkleFormConformanceDeps,
    _params: MerkleFormConformanceParams,
    _payload: MerkleFormConformancePayload,
) -> MerkleFormConformanceReturn {
    Ok(build_merkle_form_conformance_success_return(
        Default::default(),
    ))
}

fn default_persisted_regression_cases() -> Vec<MerkleFormConformanceRegressionCase> {
    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let wrong_root_form = MerkleRootForm::ClaimSet {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let secret_form = MerkleVerificationSecretForm {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let outboard_form = MerkleOutboardForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let slice_form = MerkleVerifiedSliceForm::Sidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let valid_pair = build_related_merkle_custody_challenge_pair(Default::default());
    let mismatched_req = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: Some(MerkleCustodyChallengeView::Request(
                build_merkle_custody_challenge_request_view(
                    MerkleCustodyChallengeRequestViewOverrides {
                        challenge_nonce: Some([0x12_u8; CUSTODY_CHALLENGE_NONCE_BYTES]),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    vec![
        MerkleFormConformanceRegressionCase {
            case_label: String::from("persisted_root_valid"),
            expect_valid: true,
            subject: MerkleFormConformanceCaseSubject::Root {
                accepted_form: root_form,
                product: build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                    form: Some(root_form),
                    view: None,
                }),
            },
        },
        MerkleFormConformanceRegressionCase {
            case_label: String::from("persisted_root_form_mismatch_refusal"),
            expect_valid: false,
            subject: MerkleFormConformanceCaseSubject::Root {
                accepted_form: wrong_root_form,
                product: build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                    form: Some(root_form),
                    view: None,
                }),
            },
        },
        MerkleFormConformanceRegressionCase {
            case_label: String::from("persisted_secret_valid"),
            expect_valid: true,
            subject: MerkleFormConformanceCaseSubject::VerificationSecret {
                accepted_form: secret_form,
                product: build_merkle_verification_secret_product(
                    MerkleVerificationSecretProductConstructorParamsOverrides {
                        form: Some(secret_form),
                        view: None,
                    },
                ),
            },
        },
        MerkleFormConformanceRegressionCase {
            case_label: String::from("persisted_outboard_valid"),
            expect_valid: true,
            subject: MerkleFormConformanceCaseSubject::Outboard {
                accepted_form: outboard_form,
                product: build_merkle_outboard_product(
                    MerkleOutboardProductConstructorParamsOverrides {
                        form: Some(outboard_form),
                        view: None,
                    },
                ),
            },
        },
        MerkleFormConformanceRegressionCase {
            case_label: String::from("persisted_slice_valid"),
            expect_valid: true,
            subject: MerkleFormConformanceCaseSubject::VerifiedSlice {
                accepted_form: slice_form,
                product: build_merkle_verified_slice_product(
                    MerkleVerifiedSliceProductConstructorParamsOverrides {
                        form: Some(slice_form),
                        view: None,
                    },
                ),
            },
        },
        MerkleFormConformanceRegressionCase {
            case_label: String::from("persisted_challenge_pair_valid"),
            expect_valid: true,
            subject: MerkleFormConformanceCaseSubject::CustodyChallengePair {
                accepted_audit_form: audit_form,
                pair: valid_pair.clone(),
            },
        },
        MerkleFormConformanceRegressionCase {
            case_label: String::from("persisted_challenge_pair_mismatched_refusal"),
            expect_valid: false,
            subject: MerkleFormConformanceCaseSubject::CustodyChallengePair {
                accepted_audit_form: audit_form,
                pair: RelatedMerkleCustodyChallengePair {
                    request: mismatched_req,
                    audit_packet: valid_pair.audit_packet,
                },
            },
        },
    ]
}
