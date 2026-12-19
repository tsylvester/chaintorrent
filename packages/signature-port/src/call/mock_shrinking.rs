//! Shared contract-runner precondition and keypair-fixture validation, synchronous `ChaCha` `proptest` `ValueTree` drawing and `simplify`/`complicate` shrinking, and output/refusal conformance helpers (`CR-03`, `S40`, `X33`).

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    build_execution_stage_idempotency_key,
};
use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::declaration::{
    SignatureMessageFormDescriptor, SignatureOperationKind, SignatureStagePlanParams,
    SignatureStagePlanParamsInputOverrides, SigningKeyFormDescriptor, SigningKeyProduct,
    SigningKeyReceiptParams, SingleUseSigningMaterial, VerifyingKeyFormDescriptor,
    VerifyingKeyReceiptParams, build_signature_stage_plan_params,
};

use super::interface::SignatureCallDeps;
use super::interface_contract::{
    BoxedContractViolation, InternalKeypairEntryRefReturn, InternalSigningKeyContractReturn,
    InternalSingleUseContractReturn, InternalValidatedKeypairsReturn,
    MAX_SIGNATURE_CONTRACT_PROPTEST_CASES, SignatureContractKeypairFixture,
    SignatureContractRegressionCase, SignatureContractRunnerParams, SignatureContractViolation,
    ValidatedKeypairEntry, ValidatedKeypairMap,
};
pub(super) use super::mock_eval::{
    ExpectedRefusalParams, PositiveSignEvalParams, PositiveVerifyEvalParams,
    evaluate_positive_sign_sample, evaluate_positive_verify_sample, verify_expected_call_refusal,
};

pub(super) fn lookup_keypair_entry(
    validated: &ValidatedKeypairMap,
    signing_key_form: SigningKeyFormDescriptor,
) -> InternalKeypairEntryRefReturn<'_> {
    validated.get(&signing_key_form).ok_or_else(|| {
        Box::new(SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form,
            reason: None,
        })
    })
}

pub(super) fn mint_single_use_from_entry(
    signing_key_form: SigningKeyFormDescriptor,
    entry: &ValidatedKeypairEntry,
) -> InternalSingleUseContractReturn {
    SingleUseSigningMaterial::try_new(entry.fixture.signing_key_params.clone()).map_err(|reason| {
        Box::new(SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form,
            reason: Some(reason),
        })
    })
}

pub(super) fn mint_persistent_from_entry(
    signing_key_form: SigningKeyFormDescriptor,
    entry: &ValidatedKeypairEntry,
) -> InternalSigningKeyContractReturn {
    SigningKeyProduct::try_new(entry.fixture.signing_key_params.clone()).map_err(|reason| {
        Box::new(SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form,
            reason: Some(reason),
        })
    })
}

pub(super) fn validate_runner_preconditions_and_fixtures(
    deps: &SignatureCallDeps,
    params: &SignatureContractRunnerParams,
    keypair_fixtures: &BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture>,
) -> InternalValidatedKeypairsReturn {
    if params.proptest_cases_per_form == 0
        || params.proptest_cases_per_form > MAX_SIGNATURE_CONTRACT_PROPTEST_CASES
    {
        return Err(Box::new(
            SignatureContractViolation::InvalidProptestCasesPerForm {
                requested_cases: params.proptest_cases_per_form,
                max_cases: MAX_SIGNATURE_CONTRACT_PROPTEST_CASES,
            },
        ));
    }

    let member_id = params.declaration.member_identifier();
    if !deps.members.contains_key(&member_id) {
        return Err(Box::new(
            SignatureContractViolation::UnregisteredTargetMember {
                identifier: member_id,
            },
        ));
    }

    let expected_forms: BTreeSet<SigningKeyFormDescriptor> =
        params.declaration.accepted_signing_key_forms().clone();
    let supplied_forms: BTreeSet<SigningKeyFormDescriptor> =
        keypair_fixtures.keys().copied().collect();
    if supplied_forms != expected_forms {
        return Err(Box::new(
            SignatureContractViolation::KeypairFixtureSetMismatch {
                expected_forms,
                supplied_forms,
            },
        ));
    }

    let mut validated = ValidatedKeypairMap::new();
    for (&signing_key_form, fixture) in keypair_fixtures {
        let sk_product =
            SigningKeyProduct::try_new(fixture.signing_key_params.clone()).map_err(|reason| {
                Box::new(SignatureContractViolation::InvalidKeypairFixture {
                    signing_key_form,
                    reason: Some(reason),
                })
            })?;
        let signing_key_view = sk_product
            .decode_receipt(SigningKeyReceiptParams {
                accepted_form: signing_key_form,
            })
            .map_err(|reason| {
                Box::new(SignatureContractViolation::InvalidKeypairFixture {
                    signing_key_form,
                    reason: Some(reason),
                })
            })?;
        let _single_use = SingleUseSigningMaterial::try_new(fixture.signing_key_params.clone())
            .map_err(|reason| {
                Box::new(SignatureContractViolation::InvalidKeypairFixture {
                    signing_key_form,
                    reason: Some(reason),
                })
            })?;
        let expected_vk_form = VerifyingKeyFormDescriptor::for_scheme(signing_key_form.scheme_id());
        let verifying_key_view = fixture
            .verifying_key
            .decode_receipt(VerifyingKeyReceiptParams {
                accepted_form: expected_vk_form,
            })
            .map_err(|reason| {
                Box::new(SignatureContractViolation::InvalidKeypairFixture {
                    signing_key_form,
                    reason: Some(reason),
                })
            })?;

        let declared_scheme = params.declaration.scheme_id();
        if signing_key_view.scheme_id != declared_scheme
            || verifying_key_view.scheme_id != declared_scheme
            || signing_key_view.usage_isolation != verifying_key_view.usage_isolation
            || signing_key_view.public_key_commitment != verifying_key_view.key_commitment
            || signing_key_view.composite_component_commitments
                != verifying_key_view.composite_component_commitments
        {
            return Err(Box::new(
                SignatureContractViolation::InvalidKeypairFixture {
                    signing_key_form,
                    reason: None,
                },
            ));
        }

        validated.insert(
            signing_key_form,
            ValidatedKeypairEntry {
                fixture: fixture.clone(),
                signing_key_view,
                verifying_key_view,
            },
        );
    }

    Ok(validated)
}

pub(super) fn derive_case_seed(
    base_seed: [u8; 32],
    phase_tag: u8,
    form_tag: u8,
    sub_tag: u8,
    case_index: u32,
) -> [u8; 32] {
    let mut derived = base_seed;
    derived[0] ^= phase_tag.wrapping_mul(0x9E_u8).wrapping_add(0x37_u8);
    derived[1] ^= form_tag.wrapping_mul(0x85_u8).wrapping_add(0x29_u8);
    derived[2] ^= sub_tag.wrapping_mul(0xC2_u8).wrapping_add(0xB3_u8);
    let idx_bytes = case_index.to_le_bytes();
    derived[3] ^= idx_bytes[0];
    derived[4] ^= idx_bytes[1];
    derived[5] ^= idx_bytes[2];
    derived[6] ^= idx_bytes[3];
    for pos in 7_usize..32_usize {
        if let Some(&prev) = derived.get(pos.saturating_sub(7))
            && let Some(slot) = derived.get_mut(pos)
        {
            *slot = slot.wrapping_add(prev.rotate_left(3)) ^ 0xA5_u8;
        }
    }
    derived
}

pub(super) fn draw_seeded_value<T: std::fmt::Debug>(
    case_seed: [u8; 32],
    make_strategy: impl FnOnce() -> BoxedStrategy<T>,
) -> Option<T> {
    let strategy = make_strategy();
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &case_seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let tree = strategy.new_tree(&mut runner).ok()?;
    Some(tree.current())
}

pub(super) fn next_shrunk_value<T: std::fmt::Debug>(
    case_seed: [u8; 32],
    shrink_history: &[bool],
    make_strategy: impl FnOnce() -> BoxedStrategy<T>,
) -> Option<T> {
    let strategy = make_strategy();
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &case_seed);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let mut tree = strategy.new_tree(&mut runner).ok()?;
    if !tree.simplify() {
        return None;
    }
    for &step_failed in shrink_history {
        if step_failed {
            if !tree.simplify() {
                return None;
            }
        } else if !tree.complicate() && !tree.simplify() {
            return None;
        }
    }
    Some(tree.current())
}

pub(super) fn attach_shrunk_regression(
    violation: BoxedContractViolation,
    regression: SignatureContractRegressionCase,
) -> BoxedContractViolation {
    let updated = match *violation {
        SignatureContractViolation::UnexpectedCallFailure {
            check_kind, error, ..
        } => SignatureContractViolation::UnexpectedCallFailure {
            check_kind,
            error,
            shrunk_regression: Some(regression),
        },
        SignatureContractViolation::EmittedOutputConformanceFailed {
            check_kind,
            expected_form,
            actual_form,
            reason,
            ..
        } => SignatureContractViolation::EmittedOutputConformanceFailed {
            check_kind,
            expected_form,
            actual_form,
            reason,
            shrunk_regression: Some(regression),
        },
        SignatureContractViolation::ExpectedRefusalSucceeded {
            check_kind,
            operation,
            emitted_form,
            ..
        } => SignatureContractViolation::ExpectedRefusalSucceeded {
            check_kind,
            operation,
            emitted_form,
            shrunk_regression: Some(regression),
        },
        SignatureContractViolation::RefusalContractMismatch {
            check_kind,
            expected_disposition,
            expected_refusal_detail,
            expected_single_use_recovery,
            single_use_recovered,
            actual_error,
            ..
        } => SignatureContractViolation::RefusalContractMismatch {
            check_kind,
            expected_disposition,
            expected_refusal_detail,
            expected_single_use_recovery,
            single_use_recovered,
            actual_error,
            shrunk_regression: Some(regression),
        },
        SignatureContractViolation::InvalidProptestCasesPerForm {
            requested_cases,
            max_cases,
        } => SignatureContractViolation::InvalidProptestCasesPerForm {
            requested_cases,
            max_cases,
        },
        SignatureContractViolation::UnregisteredTargetMember { identifier } => {
            SignatureContractViolation::UnregisteredTargetMember { identifier }
        }
        SignatureContractViolation::KeypairFixtureSetMismatch {
            expected_forms,
            supplied_forms,
        } => SignatureContractViolation::KeypairFixtureSetMismatch {
            expected_forms,
            supplied_forms,
        },
        SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form,
            reason,
        } => SignatureContractViolation::InvalidKeypairFixture {
            signing_key_form,
            reason,
        },
        SignatureContractViolation::UnexpectedAcceptanceRefusal {
            check_kind,
            refusal,
        } => SignatureContractViolation::UnexpectedAcceptanceRefusal {
            check_kind,
            refusal,
        },
        SignatureContractViolation::ExpectedAcceptanceRefusalSucceeded {
            check_kind,
            accepted,
        } => SignatureContractViolation::ExpectedAcceptanceRefusalSucceeded {
            check_kind,
            accepted,
        },
    };
    Box::new(updated)
}

pub(super) fn stage_plan_for_message(
    message_form: SignatureMessageFormDescriptor,
    operation: SignatureOperationKind,
) -> SignatureStagePlanParams {
    build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(operation),
        layer_role: Some(message_form.layer_role()),
        context_policy: Some(message_form.context_policy()),
        declared_context_bounds: Some(message_form.context_byte_bounds()),
        required_replay_mode: Some(message_form.required_replay_keying_mode()),
        disallowed_component_commitments: None,
    })
}

pub(super) fn contract_exec_key(sequence_tag: u8) -> ExecutionStageIdempotencyKey {
    let fill = sequence_tag.max(1_u8);
    build_execution_stage_idempotency_key(ExecutionStageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
        correlation_id: Some([fill; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some(
            [fill.wrapping_add(0x11_u8).max(1_u8); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        ),
        issued_at_unix_millis: Some(1_700_000_100_000),
    })
}
