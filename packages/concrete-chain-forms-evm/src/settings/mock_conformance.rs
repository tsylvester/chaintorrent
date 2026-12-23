//! Four-slot conformance runner [`run_evm_chain_forms_settings_conformance`] replaying persisted regression fixtures strictly ahead of deterministic seeded `proptest` samples across [`super::malformed_evm_chain_forms_settings_strategy`] (`CR-09`, `LC-13`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::num::NonZeroUsize;

use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::admit_evm_chain_forms_settings;
use super::interface::{
    AdmitEvmChainFormsSettingsFn, EvmChainFormsSettingsConformanceCheck,
    EvmChainFormsSettingsConformanceDeps, EvmChainFormsSettingsConformanceError,
    EvmChainFormsSettingsConformanceParams, EvmChainFormsSettingsConformancePayload,
    EvmChainFormsSettingsConformanceReturn, EvmChainFormsSettingsConformanceSuccessReturn,
    EvmChainFormsSettingsError, MAX_REPORTED_KEY_BYTES, MAX_REPORTED_UNEXPECTED_KEYS,
    NonObjectJsonKind, RunEvmChainFormsSettingsConformanceFn,
};
use super::mock::{
    EvmChainFormsSettingsDepsOverrides, EvmChainFormsSettingsParamsOverrides,
    build_evm_chain_forms_settings_deps, build_evm_chain_forms_settings_params,
    build_valid_evm_chain_forms_settings_document, malformed_evm_chain_forms_settings_strategy,
};

impl EvmChainFormsSettingsConformanceCheck {
    /// Complete ordered array of all `4` closed [`EvmChainFormsSettingsConformanceCheck`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::EmptyObject,
        Self::MemberMismatch,
        Self::NonObjectDocument,
        Self::UnexpectedKeys,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EmptyObject => "empty_object",
            Self::MemberMismatch => "member_mismatch",
            Self::NonObjectDocument => "non_object_document",
            Self::UnexpectedKeys => "unexpected_keys",
        }
    }
}

impl fmt::Display for EvmChainFormsSettingsConformanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRegressionJson { case_index } => write!(
                formatter,
                "evm chain-forms settings conformance regression case {case_index} failed JSON parsing",
            ),
            Self::ValidEmptyObjectRejected { source } => write!(
                formatter,
                "evm chain-forms settings conformance rejected valid empty object: {source}",
            ),
            Self::AdmittedSettingsInvariantViolated {
                actual_member,
                actual_layout,
            } => write!(
                formatter,
                "evm chain-forms settings conformance observed unexpected admitted projection member={} layout={}",
                actual_member.name(),
                actual_layout.name(),
            ),
            Self::MalformedDocumentAccepted {
                check,
                expected_member,
            } => write!(
                formatter,
                "evm chain-forms settings conformance check {} unexpectedly accepted document for member {}",
                check.name(),
                expected_member.name(),
            ),
            Self::RefusalMismatch {
                check,
                expected,
                actual,
            } => write!(
                formatter,
                "evm chain-forms settings conformance check {} refusal mismatch: expected ({expected}), actual ({actual})",
                check.name(),
            ),
            Self::CaseCountOverflow {
                accumulated_cases,
                added_cases,
            } => write!(
                formatter,
                "evm chain-forms settings conformance case count overflow adding {added_cases} to {accumulated_cases}",
            ),
        }
    }
}

impl Error for EvmChainFormsSettingsConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidEmptyObjectRejected { source } => Some(source),
            Self::InvalidRegressionJson { .. }
            | Self::AdmittedSettingsInvariantViolated { .. }
            | Self::MalformedDocumentAccepted { .. }
            | Self::RefusalMismatch { .. }
            | Self::CaseCountOverflow { .. } => None,
        }
    }
}

/// Optional field overrides for [`build_evm_chain_forms_settings_conformance_deps`].
#[derive(Clone, Copy, Debug, Default)]
pub struct EvmChainFormsSettingsConformanceDepsOverrides {
    /// Optional replacement settings admission entrypoint (defaults to [`admit_evm_chain_forms_settings`]).
    pub admit_settings: Option<AdmitEvmChainFormsSettingsFn>,
}

/// Builds a valid [`EvmChainFormsSettingsConformanceDeps`] value defaulting to [`admit_evm_chain_forms_settings`].
#[must_use]
pub fn build_evm_chain_forms_settings_conformance_deps(
    overrides: EvmChainFormsSettingsConformanceDepsOverrides,
) -> EvmChainFormsSettingsConformanceDeps {
    EvmChainFormsSettingsConformanceDeps {
        admit_settings: overrides
            .admit_settings
            .unwrap_or(admit_evm_chain_forms_settings),
    }
}

fn truncate_key_for_reference(key: &str) -> (&str, bool) {
    if key.len() <= MAX_REPORTED_KEY_BYTES {
        return (key, false);
    }
    let boundary = key.floor_char_boundary(MAX_REPORTED_KEY_BYTES);
    (key.get(..boundary).unwrap_or(""), true)
}

fn reference_expected_error(
    expected_member: ChainFormsIdentifier,
    payload: &serde_json::Value,
) -> Option<(
    EvmChainFormsSettingsConformanceCheck,
    EvmChainFormsSettingsError,
)> {
    match expected_member {
        ChainFormsIdentifier::Pq => Some((
            EvmChainFormsSettingsConformanceCheck::MemberMismatch,
            EvmChainFormsSettingsError::MemberMismatch {
                actual: ChainFormsIdentifier::Pq,
            },
        )),
        ChainFormsIdentifier::Evm => match payload {
            serde_json::Value::Null => Some((
                EvmChainFormsSettingsConformanceCheck::NonObjectDocument,
                EvmChainFormsSettingsError::NonObjectDocument {
                    actual_kind: NonObjectJsonKind::Null,
                },
            )),
            serde_json::Value::Bool(_) => Some((
                EvmChainFormsSettingsConformanceCheck::NonObjectDocument,
                EvmChainFormsSettingsError::NonObjectDocument {
                    actual_kind: NonObjectJsonKind::Bool,
                },
            )),
            serde_json::Value::Number(_) => Some((
                EvmChainFormsSettingsConformanceCheck::NonObjectDocument,
                EvmChainFormsSettingsError::NonObjectDocument {
                    actual_kind: NonObjectJsonKind::Number,
                },
            )),
            serde_json::Value::String(_) => Some((
                EvmChainFormsSettingsConformanceCheck::NonObjectDocument,
                EvmChainFormsSettingsError::NonObjectDocument {
                    actual_kind: NonObjectJsonKind::String,
                },
            )),
            serde_json::Value::Array(_) => Some((
                EvmChainFormsSettingsConformanceCheck::NonObjectDocument,
                EvmChainFormsSettingsError::NonObjectDocument {
                    actual_kind: NonObjectJsonKind::Array,
                },
            )),
            serde_json::Value::Object(map) => {
                let total_key_count = NonZeroUsize::new(map.len())?;
                let mut bounded: BTreeMap<String, bool> = BTreeMap::new();
                for key in map.keys() {
                    let (truncated, was_truncated) = truncate_key_for_reference(key);
                    if let Some(flag) = bounded.get_mut(truncated) {
                        *flag |= was_truncated;
                    } else if bounded.len() < MAX_REPORTED_UNEXPECTED_KEYS {
                        bounded.insert(truncated.to_owned(), was_truncated);
                    } else if let Some((largest, _)) = bounded.last_key_value()
                        && truncated < largest.as_str()
                    {
                        let _ = bounded.pop_last();
                        bounded.insert(truncated.to_owned(), was_truncated);
                    }
                }
                let truncated_key_names = bounded.values().any(|&flag| flag);
                let reported_keys: BTreeSet<String> = bounded.into_keys().collect();
                Some((
                    EvmChainFormsSettingsConformanceCheck::UnexpectedKeys,
                    EvmChainFormsSettingsError::UnexpectedKeys {
                        reported_keys,
                        total_key_count,
                        truncated_key_names,
                    },
                ))
            }
        },
    }
}

fn verify_single_case(
    deps: &EvmChainFormsSettingsConformanceDeps,
    expected_member: ChainFormsIdentifier,
    payload: serde_json::Value,
) -> Result<(), EvmChainFormsSettingsConformanceError> {
    let settings_deps =
        build_evm_chain_forms_settings_deps(EvmChainFormsSettingsDepsOverrides::default());
    let settings_params =
        build_evm_chain_forms_settings_params(EvmChainFormsSettingsParamsOverrides {
            expected_member: Some(expected_member),
        });
    let expected = reference_expected_error(expected_member, &payload);
    let outcome = (deps.admit_settings)(&settings_deps, settings_params, payload);

    match (expected, outcome) {
        (None, Ok(admitted)) => {
            let actual_member = admitted.member_identifier();
            let actual_layout = admitted.word_layout();
            if actual_member != ChainFormsIdentifier::Evm
                || actual_layout != ChainWordLayout::EvmWords256
            {
                return Err(
                    EvmChainFormsSettingsConformanceError::AdmittedSettingsInvariantViolated {
                        actual_member,
                        actual_layout,
                    },
                );
            }
            Ok(())
        }
        (None, Err(source)) => {
            Err(EvmChainFormsSettingsConformanceError::ValidEmptyObjectRejected { source })
        }
        (Some((check, _)), Ok(_)) => Err(
            EvmChainFormsSettingsConformanceError::MalformedDocumentAccepted {
                check,
                expected_member,
            },
        ),
        (Some((check, expected_error)), Err(actual_error)) => {
            if actual_error != expected_error {
                return Err(EvmChainFormsSettingsConformanceError::RefusalMismatch {
                    check,
                    expected: expected_error,
                    actual: actual_error,
                });
            }
            Ok(())
        }
    }
}

fn add_verified_case(accumulated: usize) -> Result<usize, EvmChainFormsSettingsConformanceError> {
    accumulated
        .checked_add(1)
        .ok_or(EvmChainFormsSettingsConformanceError::CaseCountOverflow {
            accumulated_cases: accumulated,
            added_cases: 1,
        })
}

/// Runs four-slot conformance verification over [`EvmChainFormsSettingsConformanceDeps::admit_settings`], replaying every persisted regression fixture ahead of deterministic seeded `proptest` malformed-document samples (`CR-09`, `LC-13`).
pub fn run_evm_chain_forms_settings_conformance(
    deps: &EvmChainFormsSettingsConformanceDeps,
    params: EvmChainFormsSettingsConformanceParams,
    payload: EvmChainFormsSettingsConformancePayload,
) -> EvmChainFormsSettingsConformanceReturn {
    let mut cases_verified: usize = 0;

    // 1. Replay persisted regression fixtures strictly before generating new seeded samples.
    for (case_index, regression) in payload.regression_cases.iter().enumerate() {
        let document: serde_json::Value = serde_json::from_slice(&regression.raw_json_bytes)
            .map_err(
                |_| EvmChainFormsSettingsConformanceError::InvalidRegressionJson { case_index },
            )?;
        verify_single_case(deps, regression.expected_member, document)?;
        cases_verified = add_verified_case(cases_verified)?;
    }

    // 2. Verify valid empty-object baseline and non-Evm routing boundary.
    verify_single_case(
        deps,
        ChainFormsIdentifier::Evm,
        build_valid_evm_chain_forms_settings_document(),
    )?;
    cases_verified = add_verified_case(cases_verified)?;

    verify_single_case(
        deps,
        ChainFormsIdentifier::Pq,
        build_valid_evm_chain_forms_settings_document(),
    )?;
    cases_verified = add_verified_case(cases_verified)?;

    // 3. Generate deterministic seeded malformed-settings samples across all 5 NonObjectJsonKind variants and 1..=MAX_REPORTED_UNEXPECTED_KEYS + 8 keys.
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: params.seeded_cases,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );
    let strategy = malformed_evm_chain_forms_settings_strategy();
    for _ in 0..params.seeded_cases {
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            let malformed = tree.current();
            verify_single_case(deps, ChainFormsIdentifier::Evm, malformed)?;
            cases_verified = add_verified_case(cases_verified)?;
        }
    }

    Ok(EvmChainFormsSettingsConformanceSuccessReturn { cases_verified })
}

const _: RunEvmChainFormsSettingsConformanceFn = run_evm_chain_forms_settings_conformance;
