//! Reusable four-slot [`super::IC12MpKemCapability`] conformance runner verifying all `7` `[MP12]` `C12-MP`
//! setup/`R_Z`-erasure, `I_ν` `a_head` reconstruction, multi-hop 1D coset `reissue` (`R09`), `CD-08` grant scope
//! gating, `0`-byte `FO` cross-holder `KMAC256` agreement and capsule tamper rejection (`CR-08`, `E93`, `E94`),
//! single-use pre-effect move recovery, and boundary-component packing/redaction laws.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::credential_forms::CredentialForm;

use crate::mp12_trapdoor::Mp12HintColumnKind;

use super::interface::{C12MpKemError, C12MpParameterDescriptor};
use super::interface_ops::IC12MpKemCapability;
use super::mock::{
    DEFAULT_C12_MP_CAPSULE_CONTEXT, DEFAULT_C12_MP_DOMAIN_TAG, DEFAULT_C12_MP_TEST_SEED,
    DEFAULT_C12_MP_TRANSCRIPT_CONTEXT,
};
use super::mock_conformance_laws::verify_all_conformance_laws_for_case;

/// Persisted regression fixture replayed ahead of `SHAKE256`-seeded samples in [`run_c12_mp_kem_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpKemConformanceRegressionCase {
    /// Validated `C12-MP` parameter descriptor under test.
    pub descriptor: C12MpParameterDescriptor,
    /// `32`-byte deterministic case seed used to derive single-use coins for setup, issuance, reissuance, and FO encapsulation.
    pub seed: [u8; 32],
    /// Non-empty caller `domain_tag` bytes (`1..=256`).
    pub domain_tag: Vec<u8>,
    /// Public `transcript_context` bytes (`0..=65_536`).
    pub transcript_context: Vec<u8>,
    /// Public `capsule_context` bytes (`0..=65_536`).
    pub capsule_context: Vec<u8>,
}

/// Collaborator dependency slot for [`run_c12_mp_kem_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct C12MpKemConformanceDeps<'a, C> {
    /// Algebraic capability implementation under conformance verification.
    pub capability: &'a C,
}

/// Control parameters slot for [`run_c12_mp_kem_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct C12MpKemConformanceParams {
    /// Number of deterministic `SHAKE256`-seeded sample chains verified per descriptor.
    pub sample_count: u32,
    /// `32`-byte deterministic `SHAKE256` master seed.
    pub seed: [u8; 32],
}

/// Runtime payload of `C12-MP` parameter descriptors and persisted regression cases for [`run_c12_mp_kem_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpKemConformancePayload {
    /// `E93` `ErasedRzLinearHint` and `E94` `PlantedBezoutHint` parameter descriptors across Category 3, Category 5, and `Alternative D`.
    pub descriptors: Vec<C12MpParameterDescriptor>,
    /// Persisted regression cases replayed ahead of seeded sample generation.
    pub regression_cases: Vec<C12MpKemConformanceRegressionCase>,
}

/// Success return value of [`run_c12_mp_kem_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct C12MpKemConformanceSuccessReturn {
    /// Total number of persisted, boundary, and seeded law checks verified.
    pub cases_verified: usize,
}

/// Closed identifier enumerating all `7` `C12-MP` credential-KEM algebraic, scope, FO, recovery, and packing laws.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpKemConformanceCheck {
    /// Setup determinism, `A * z_pub ≡ 0 (mod p)` / `A * d_pub ≡ 0 (mod p)` kernel verification, and `R_Z` / `z_{rand}` erasure.
    SetupHintKernelAndRzErasure,
    /// `I_ν` `a_head = (u - A_{rest} * e_{rest}) mod^± p` reconstruction, `A * e ≡ u (mod p)` syndrome check, and norm thresholds.
    INuAHeadReconstructionAndCheckCredential,
    /// Multi-hop 1D coset `reissue` (`R09`) with exact integer conservation of `(Φ_1, Φ_2)` (`E93`) and `w_⊥` (`E94`).
    MultiHopCosetReissueExactInvariants,
    /// `CD-08` `HolderAssistedGrant` refusal on `IdentityScope::Entitlement` (`AlternativeDDualEntitlement`) and admission on `IdentityScope::Asset`.
    Cd08EntitlementGrantRefusalAndAssetAdmission,
    /// `0`-byte `FO` cross-holder `64`-byte `KMAC256` shared-key agreement and constant-time tamper/context rejection (`CR-08`).
    FoCrossHolderSharedKeyAgreementAndTamperRejection,
    /// Pre-effect move recovery of unconsumed `SingleUseWrapper` coins and credentials plus single-use commit receipts.
    SingleUsePreEffectMoveRecoveryAndCommit,
    /// Public/secret/single-use boundary-component packing round-trips, header validation, and diagnostic redaction safety.
    BoundaryComponentPackingAndRedactionSafety,
}

impl C12MpKemConformanceCheck {
    /// Complete ordered array of all `7` closed [`C12MpKemConformanceCheck`] variants in ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::SetupHintKernelAndRzErasure,
        Self::INuAHeadReconstructionAndCheckCredential,
        Self::MultiHopCosetReissueExactInvariants,
        Self::Cd08EntitlementGrantRefusalAndAssetAdmission,
        Self::FoCrossHolderSharedKeyAgreementAndTamperRejection,
        Self::SingleUsePreEffectMoveRecoveryAndCommit,
        Self::BoundaryComponentPackingAndRedactionSafety,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SetupHintKernelAndRzErasure => "setup_hint_kernel_and_rz_erasure",
            Self::INuAHeadReconstructionAndCheckCredential => {
                "i_nu_a_head_reconstruction_and_check_credential"
            }
            Self::MultiHopCosetReissueExactInvariants => "multi_hop_coset_reissue_exact_invariants",
            Self::Cd08EntitlementGrantRefusalAndAssetAdmission => {
                "cd08_entitlement_grant_refusal_and_asset_admission"
            }
            Self::FoCrossHolderSharedKeyAgreementAndTamperRejection => {
                "fo_cross_holder_shared_key_agreement_and_tamper_rejection"
            }
            Self::SingleUsePreEffectMoveRecoveryAndCommit => {
                "single_use_pre_effect_move_recovery_and_commit"
            }
            Self::BoundaryComponentPackingAndRedactionSafety => {
                "boundary_component_packing_and_redaction_safety"
            }
        }
    }
}

/// Typed conformance violation returned by [`run_c12_mp_kem_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum C12MpKemConformanceError {
    /// Capability returned an unexpected `Err(C12MpKemError)` on a valid conformance case.
    OperationFailed {
        /// Violated conformance check identifier.
        check: C12MpKemConformanceCheck,
        /// Credential form of the failing descriptor.
        credential_form: CredentialForm,
        /// Hint-column construction of the failing descriptor.
        hint_kind: Mp12HintColumnKind,
        /// Prime modulus `p` of the failing descriptor.
        modulus: u64,
        /// Module rank `ν` of the failing descriptor.
        module_rank: usize,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Underlying [`C12MpKemError`] surfaced by the capability.
        error: C12MpKemError,
    },
    /// Capability output violated the setup, `a_head`, multi-hop invariant, `CD-08`, `FO`, recovery, or packing law under test.
    LawViolated {
        /// Violated conformance check identifier.
        check: C12MpKemConformanceCheck,
        /// Credential form of the failing descriptor.
        credential_form: CredentialForm,
        /// Hint-column construction of the failing descriptor.
        hint_kind: Mp12HintColumnKind,
        /// Prime modulus `p` of the failing descriptor.
        modulus: u64,
        /// Module rank `ν` of the failing descriptor.
        module_rank: usize,
        /// Regression or seeded sample index.
        sample_index: u64,
    },
    /// Capability failed to refuse an invalid input or leaked secret data in diagnostic text.
    RefusalContractBroken {
        /// Violated conformance check identifier.
        check: C12MpKemConformanceCheck,
        /// Credential form of the failing descriptor.
        credential_form: CredentialForm,
        /// Hint-column construction of the failing descriptor.
        hint_kind: Mp12HintColumnKind,
        /// Prime modulus `p` of the failing descriptor.
        modulus: u64,
        /// Module rank `ν` of the failing descriptor.
        module_rank: usize,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Error returned by the capability, or `None` when it unexpectedly returned `Ok`.
        actual_error: Option<C12MpKemError>,
    },
}

impl Display for C12MpKemConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationFailed {
                check,
                credential_form,
                hint_kind,
                modulus,
                module_rank,
                sample_index,
                error,
            } => write!(
                f,
                "conformance check {} failed on ({}, {}, p={}, rank={}, sample={}): {}",
                check.name(),
                credential_form.name(),
                hint_kind.name(),
                modulus,
                module_rank,
                sample_index,
                error
            ),
            Self::LawViolated {
                check,
                credential_form,
                hint_kind,
                modulus,
                module_rank,
                sample_index,
            } => write!(
                f,
                "conformance check {} law violated on ({}, {}, p={}, rank={}, sample={})",
                check.name(),
                credential_form.name(),
                hint_kind.name(),
                modulus,
                module_rank,
                sample_index
            ),
            Self::RefusalContractBroken {
                check,
                credential_form,
                hint_kind,
                modulus,
                module_rank,
                sample_index,
                actual_error,
            } => write!(
                f,
                "conformance check {} refusal contract broken on ({}, {}, p={}, rank={}, sample={}): {:?}",
                check.name(),
                credential_form.name(),
                hint_kind.name(),
                modulus,
                module_rank,
                sample_index,
                actual_error
            ),
        }
    }
}

impl Error for C12MpKemConformanceError {}

/// Two-arm return type for [`run_c12_mp_kem_conformance`].
pub type C12MpKemConformanceReturn =
    Result<C12MpKemConformanceSuccessReturn, C12MpKemConformanceError>;

/// Optional overrides for [`build_c12_mp_kem_conformance_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpKemConformanceRegressionCaseOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<C12MpParameterDescriptor>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `domain_tag`.
    pub domain_tag: Option<Vec<u8>>,
    /// Optional replacement `transcript_context`.
    pub transcript_context: Option<Vec<u8>>,
    /// Optional replacement `capsule_context`.
    pub capsule_context: Option<Vec<u8>>,
}

/// Builds [`C12MpKemConformanceRegressionCase`].
pub fn build_c12_mp_kem_conformance_regression_case(
    overrides: C12MpKemConformanceRegressionCaseOverrides,
) -> C12MpKemConformanceRegressionCase {
    let descriptor = overrides
        .descriptor
        .unwrap_or_else(super::mock_kem_ops::build_compact_e93_cat3_descriptor);
    C12MpKemConformanceRegressionCase {
        descriptor,
        seed: overrides.seed.unwrap_or(DEFAULT_C12_MP_TEST_SEED),
        domain_tag: overrides
            .domain_tag
            .unwrap_or_else(|| DEFAULT_C12_MP_DOMAIN_TAG.to_vec()),
        transcript_context: overrides
            .transcript_context
            .unwrap_or_else(|| DEFAULT_C12_MP_TRANSCRIPT_CONTEXT.to_vec()),
        capsule_context: overrides
            .capsule_context
            .unwrap_or_else(|| DEFAULT_C12_MP_CAPSULE_CONTEXT.to_vec()),
    }
}

/// Optional overrides for [`build_c12_mp_kem_conformance_deps`].
pub struct C12MpKemConformanceDepsOverrides<'a, C> {
    /// Optional replacement `capability` reference.
    pub capability: Option<&'a C>,
}

impl<C> Default for C12MpKemConformanceDepsOverrides<'_, C> {
    fn default() -> Self {
        Self { capability: None }
    }
}

/// Builds [`C12MpKemConformanceDeps`], taking `capability` ahead of `overrides`.
pub fn build_c12_mp_kem_conformance_deps<'a, C: IC12MpKemCapability>(
    capability: &'a C,
    overrides: C12MpKemConformanceDepsOverrides<'a, C>,
) -> C12MpKemConformanceDeps<'a, C> {
    C12MpKemConformanceDeps {
        capability: overrides.capability.unwrap_or(capability),
    }
}

/// Optional overrides for [`build_c12_mp_kem_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct C12MpKemConformanceParamsOverrides {
    /// Optional replacement `sample_count` (`1` by default).
    pub sample_count: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`C12MpKemConformanceParams`].
pub fn build_c12_mp_kem_conformance_params(
    overrides: C12MpKemConformanceParamsOverrides,
) -> C12MpKemConformanceParams {
    C12MpKemConformanceParams {
        sample_count: overrides.sample_count.unwrap_or(1),
        seed: overrides.seed.unwrap_or(DEFAULT_C12_MP_TEST_SEED),
    }
}

/// Optional overrides for [`build_c12_mp_kem_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpKemConformancePayloadOverrides {
    /// Optional replacement `descriptors`.
    pub descriptors: Option<Vec<C12MpParameterDescriptor>>,
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<C12MpKemConformanceRegressionCase>>,
}

/// Builds [`C12MpKemConformancePayload`] spanning `E93` `ErasedRzLinearHint` (`C12MpCat3Asset`, `Alternative D`
/// entitlement) and `E94` `PlantedBezoutHint` (`C12MpCat3Asset`).
pub fn build_c12_mp_kem_conformance_payload(
    overrides: C12MpKemConformancePayloadOverrides,
) -> C12MpKemConformancePayload {
    let descriptors = overrides.descriptors.unwrap_or_else(|| {
        let e93_cat3 = super::mock_kem_ops::build_compact_e93_cat3_descriptor();
        let e94_cat3 = super::mock_kem_ops::build_compact_e94_cat3_descriptor();
        let alt_d = super::mock_kem_ops::build_compact_cat5_descriptor(
            CredentialForm::AlternativeDDualEntitlement,
        );
        vec![e93_cat3, e94_cat3, alt_d]
    });
    let regression_cases = overrides.regression_cases.unwrap_or_else(|| {
        vec![build_c12_mp_kem_conformance_regression_case(
            C12MpKemConformanceRegressionCaseOverrides::default(),
        )]
    });
    C12MpKemConformancePayload {
        descriptors,
        regression_cases,
    }
}

/// Optional overrides for [`build_c12_mp_kem_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct C12MpKemConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` (`7` by default).
    pub cases_verified: Option<usize>,
}

/// Builds [`C12MpKemConformanceSuccessReturn`].
pub fn build_c12_mp_kem_conformance_success_return(
    overrides: C12MpKemConformanceSuccessReturnOverrides,
) -> C12MpKemConformanceSuccessReturn {
    C12MpKemConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(7),
    }
}

/// Verifies all `7` [`C12MpKemConformanceCheck`] laws over `deps.capability` across `payload.regression_cases`
/// and `params.sample_count` `SHAKE256`-seeded samples per descriptor in `payload.descriptors`.
pub fn run_c12_mp_kem_conformance<C: IC12MpKemCapability>(
    deps: &C12MpKemConformanceDeps<'_, C>,
    params: C12MpKemConformanceParams,
    payload: C12MpKemConformancePayload,
) -> C12MpKemConformanceReturn {
    let mut cases_verified: usize = 0;

    for (reg_idx, reg_case) in payload.regression_cases.iter().enumerate() {
        let sample_index = u64::try_from(reg_idx).expect("regression index fits in u64");
        let verified_here =
            verify_all_conformance_laws_for_case(deps.capability, reg_case, sample_index)?;
        cases_verified = cases_verified.saturating_add(verified_here);
    }

    for (desc_idx, descriptor) in payload.descriptors.iter().enumerate() {
        let desc_u64 = u64::try_from(desc_idx).expect("descriptor index fits in u64");
        for sample_offset in 0..params.sample_count {
            let sample_index = desc_u64
                .saturating_mul(1_000)
                .saturating_add(u64::from(sample_offset));
            let case_seed = super::mock_conformance_laws::derive_conformance_case_seed(
                &params.seed,
                sample_index,
            );
            let seeded_case = C12MpKemConformanceRegressionCase {
                descriptor: descriptor.clone(),
                seed: case_seed,
                domain_tag: DEFAULT_C12_MP_DOMAIN_TAG.to_vec(),
                transcript_context: DEFAULT_C12_MP_TRANSCRIPT_CONTEXT.to_vec(),
                capsule_context: DEFAULT_C12_MP_CAPSULE_CONTEXT.to_vec(),
            };
            let verified_here =
                verify_all_conformance_laws_for_case(deps.capability, &seeded_case, sample_index)?;
            cases_verified = cases_verified.saturating_add(verified_here);
        }
    }

    Ok(C12MpKemConformanceSuccessReturn { cases_verified })
}
