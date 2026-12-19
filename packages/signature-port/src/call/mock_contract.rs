//! Reusable `test-support` `Overrides` structs, `build_signature_*_contract_*` builders, and standalone `mock_run_signature_*_contract` function mocks for [`super`] (`CR-03`).

use std::collections::BTreeMap;
use std::future;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    CompositeComponentKeyCommitments, SignatureIdentifier, SignatureKeyUsageIsolation,
    SignatureMemberDeclaration, SignatureMemberDeclarationParamsOverrides,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureOperationKind, SignatureStagePlanParams, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParams, SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    SigningKeyViewOverrides, VerifyingKeyConstructorParamsOverrides, VerifyingKeyFormDescriptor,
    VerifyingKeyProduct, VerifyingKeyReceiptParams, VerifyingKeyViewOverrides,
    build_signature_member_declaration, build_signature_message_product,
    build_signature_stage_plan_params, build_signing_key_constructor_params,
    build_signing_key_view, build_verifying_key_product, build_verifying_key_view,
};

use super::interface::SignatureCallDeps;
use super::interface_contract::{
    DEFAULT_SIGNATURE_CONTRACT_PROPTEST_CASES, SignatureConsumerContractFuture,
    SignatureConsumerContractPayload, SignatureConsumerContractSuccessReturn,
    SignatureConsumerRegressionCase, SignatureConsumerRegressionSample,
    SignatureContractKeypairFixture, SignatureContractRunnerParams,
    SignatureProducerContractFuture, SignatureProducerContractPayload,
    SignatureProducerContractSuccessReturn, SignatureProducerRegressionCase,
    SignatureProducerRegressionSample,
};

const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x5A_u8; 32];

fn default_signing_key_form_for_scheme(scheme_id: SignatureSchemeId) -> SigningKeyFormDescriptor {
    SigningKeyFormDescriptor::ALL
        .into_iter()
        .find(|candidate| candidate.scheme_id() == scheme_id)
        .unwrap_or(SigningKeyFormDescriptor::MlDsa87IdentitySeed)
}

struct DistinctFormCommitments {
    outer: [u8; BYTES64_IDENTIFIER_BYTES],
    components: Option<CompositeComponentKeyCommitments>,
}

fn distinct_commitments_for_form(form: SigningKeyFormDescriptor) -> DistinctFormCommitments {
    let base = form.wire_code().saturating_add(0x30_u8);
    let outer = [base; BYTES64_IDENTIFIER_BYTES];
    let components = match form.usage_isolation() {
        SignatureKeyUsageIsolation::SingleSchemeIsolated => None,
        SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse => {
            let mldsa_byte = base.wrapping_add(0x21_u8).max(1_u8);
            let p384_byte = base.wrapping_add(0x42_u8).max(2_u8);
            Some(CompositeComponentKeyCommitments {
                mldsa_component_commitment: [mldsa_byte; BYTES64_IDENTIFIER_BYTES],
                p384_component_commitment: [p384_byte; BYTES64_IDENTIFIER_BYTES],
            })
        }
    };
    DistinctFormCommitments { outer, components }
}

fn secret_material_for_signing_key_form(
    form: SigningKeyFormDescriptor,
) -> boundary_wrappers::secret_wrapper::SecretWrapper {
    let fill = form.wire_code().saturating_add(0x61_u8).max(1_u8);
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(form.raw_key_secret_form_descriptor()),
        secret_bytes: Some(vec![fill; form.key_byte_length()]),
    })
}

pub(super) fn build_keypair_fixture_for_form(
    form: SigningKeyFormDescriptor,
) -> SignatureContractKeypairFixture {
    let commitments = distinct_commitments_for_form(form);
    let outer = commitments.outer;
    let components = commitments.components;
    let scheme_id = form.scheme_id();
    let signing_key_params =
        build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(scheme_id),
                usage_isolation: Some(form.usage_isolation()),
                public_key_commitment: Some(outer),
                composite_component_commitments: Some(components),
                signing_key_material: Some(secret_material_for_signing_key_form(form)),
            })),
        });
    let verifying_key = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::for_scheme(scheme_id)),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(scheme_id),
            usage_isolation: Some(form.usage_isolation()),
            key_commitment: Some(outer),
            composite_component_commitments: Some(components),
            public_key_bytes: None,
        })),
    });
    SignatureContractKeypairFixture {
        signing_key_params,
        verifying_key,
    }
}

/// Optional field overrides for [`build_signature_contract_keypair_fixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureContractKeypairFixtureOverrides {
    /// Optional replacement [`SigningKeyConstructorParams`].
    pub signing_key_params: Option<SigningKeyConstructorParams>,
    /// Optional replacement [`VerifyingKeyProduct`].
    pub verifying_key: Option<VerifyingKeyProduct>,
}

/// Builds a valid commitment-aligned [`SignatureContractKeypairFixture`].
#[must_use]
pub fn build_signature_contract_keypair_fixture(
    overrides: SignatureContractKeypairFixtureOverrides,
) -> SignatureContractKeypairFixture {
    match (overrides.signing_key_params, overrides.verifying_key) {
        (Some(signing_key_params), Some(verifying_key)) => SignatureContractKeypairFixture {
            signing_key_params,
            verifying_key,
        },
        (Some(signing_key_params), None) => {
            let scheme_id = signing_key_params.form_descriptor.scheme_id();
            let verifying_key =
                build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
                    form_descriptor: Some(VerifyingKeyFormDescriptor::for_scheme(scheme_id)),
                    view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                        scheme_id: Some(signing_key_params.view.scheme_id),
                        usage_isolation: Some(signing_key_params.view.usage_isolation),
                        key_commitment: Some(signing_key_params.view.public_key_commitment),
                        composite_component_commitments: Some(
                            signing_key_params.view.composite_component_commitments,
                        ),
                        public_key_bytes: None,
                    })),
                });
            SignatureContractKeypairFixture {
                signing_key_params,
                verifying_key,
            }
        }
        (None, Some(verifying_key)) => {
            let vk_form = verifying_key.form_descriptor();
            let key_form = default_signing_key_form_for_scheme(vk_form.scheme_id());
            let signing_key_params = if let Ok(vk_view) =
                verifying_key.decode_receipt(VerifyingKeyReceiptParams {
                    accepted_form: vk_form,
                }) {
                build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(key_form),
                    view: Some(build_signing_key_view(SigningKeyViewOverrides {
                        scheme_id: Some(vk_view.scheme_id),
                        usage_isolation: Some(vk_view.usage_isolation),
                        public_key_commitment: Some(vk_view.key_commitment),
                        composite_component_commitments: Some(
                            vk_view.composite_component_commitments,
                        ),
                        signing_key_material: Some(secret_material_for_signing_key_form(key_form)),
                    })),
                })
            } else {
                build_signing_key_constructor_params(SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(key_form),
                    view: None,
                })
            };
            SignatureContractKeypairFixture {
                signing_key_params,
                verifying_key,
            }
        }
        (None, None) => {
            build_keypair_fixture_for_form(SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        }
    }
}

fn plan_params_for_message_and_operation(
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

/// Optional field overrides for [`build_signature_producer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureProducerRegressionCaseOverrides {
    /// Optional replacement [`SignatureStagePlanParams`].
    pub plan_params: Option<SignatureStagePlanParams>,
    /// Optional replacement [`SignatureProducerRegressionSample`].
    pub sample: Option<SignatureProducerRegressionSample>,
}

/// Builds a valid [`SignatureProducerRegressionCase`] aligning `plan_params` with `sample`.
#[must_use]
pub fn build_signature_producer_regression_case(
    overrides: SignatureProducerRegressionCaseOverrides,
) -> SignatureProducerRegressionCase {
    let sample = overrides
        .sample
        .unwrap_or_else(|| SignatureProducerRegressionSample::Sign {
            signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
            use_single_use_custody: false,
            message: build_signature_message_product(
                SignatureMessageConstructorParamsOverrides::default(),
            ),
        });
    let plan_params = overrides.plan_params.unwrap_or_else(|| match &sample {
        SignatureProducerRegressionSample::Sign { message, .. } => {
            plan_params_for_message_and_operation(
                message.form_descriptor(),
                SignatureOperationKind::Sign,
            )
        }
        SignatureProducerRegressionSample::Verify { message, .. } => {
            plan_params_for_message_and_operation(
                message.form_descriptor(),
                SignatureOperationKind::Verify,
            )
        }
    });
    SignatureProducerRegressionCase {
        plan_params,
        sample,
    }
}

/// Optional field overrides for [`build_signature_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureConsumerRegressionCaseOverrides {
    /// Optional replacement [`SignatureStagePlanParams`].
    pub plan_params: Option<SignatureStagePlanParams>,
    /// Optional replacement [`SignatureConsumerRegressionSample`].
    pub sample: Option<SignatureConsumerRegressionSample>,
}

/// Builds a valid [`SignatureConsumerRegressionCase`] aligning `plan_params` with `sample`.
#[must_use]
pub fn build_signature_consumer_regression_case(
    overrides: SignatureConsumerRegressionCaseOverrides,
) -> SignatureConsumerRegressionCase {
    let sample =
        overrides
            .sample
            .unwrap_or_else(|| SignatureConsumerRegressionSample::AcceptedSign {
                signing_key_form: SigningKeyFormDescriptor::MlDsa87IdentitySeed,
                use_single_use_custody: false,
                message: build_signature_message_product(
                    SignatureMessageConstructorParamsOverrides::default(),
                ),
            });
    let plan_params = overrides.plan_params.unwrap_or_else(|| match &sample {
        SignatureConsumerRegressionSample::AcceptedSign { message, .. }
        | SignatureConsumerRegressionSample::OutsideBoundsSign { message, .. }
        | SignatureConsumerRegressionSample::MalformedSigningKey { message, .. }
        | SignatureConsumerRegressionSample::MalformedMessageOnSign { message, .. } => {
            plan_params_for_message_and_operation(
                message.form_descriptor(),
                SignatureOperationKind::Sign,
            )
        }
        SignatureConsumerRegressionSample::AcceptedVerify { message, .. }
        | SignatureConsumerRegressionSample::OutsideBoundsVerify { message, .. }
        | SignatureConsumerRegressionSample::MalformedVerifyingKey { message, .. }
        | SignatureConsumerRegressionSample::MalformedMessageOnVerify { message, .. }
        | SignatureConsumerRegressionSample::MalformedOrInvalidSignature { message, .. } => {
            plan_params_for_message_and_operation(
                message.form_descriptor(),
                SignatureOperationKind::Verify,
            )
        }
    });
    SignatureConsumerRegressionCase {
        plan_params,
        sample,
    }
}

/// Optional field overrides for [`build_signature_contract_runner_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureContractRunnerParamsOverrides {
    /// Optional replacement [`SignatureMemberDeclaration`].
    pub declaration: Option<SignatureMemberDeclaration>,
    /// Optional replacement bounded per-form `proptest` sample count.
    pub proptest_cases_per_form: Option<u32>,
    /// Optional replacement `32`-byte deterministic `ChaCha` PRNG seed.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds valid [`SignatureContractRunnerParams`] defaulting to `MlDsa87`, [`DEFAULT_SIGNATURE_CONTRACT_PROPTEST_CASES`], and a constant `32`-byte seed.
#[must_use]
pub fn build_signature_contract_runner_params(
    overrides: SignatureContractRunnerParamsOverrides,
) -> SignatureContractRunnerParams {
    SignatureContractRunnerParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides::default())
        }),
        proptest_cases_per_form: overrides
            .proptest_cases_per_form
            .unwrap_or(DEFAULT_SIGNATURE_CONTRACT_PROPTEST_CASES),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CONTRACT_SEED),
    }
}

fn default_keypair_fixtures_for_default_declaration()
-> BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture> {
    let decl =
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides::default());
    decl.accepted_signing_key_forms()
        .iter()
        .copied()
        .map(|form| (form, build_keypair_fixture_for_form(form)))
        .collect()
}

/// Optional field overrides for [`build_signature_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureProducerContractPayloadOverrides {
    /// Optional replacement keypair fixture map.
    pub keypair_fixtures:
        Option<BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture>>,
    /// Optional replacement ordered producer regression sequence.
    pub regression_cases: Option<Vec<SignatureProducerRegressionCase>>,
}

/// Builds a valid [`SignatureProducerContractPayload`] aligned with default `MlDsa87` runner parameters.
#[must_use]
pub fn build_signature_producer_contract_payload(
    overrides: SignatureProducerContractPayloadOverrides,
) -> SignatureProducerContractPayload {
    SignatureProducerContractPayload {
        keypair_fixtures: overrides
            .keypair_fixtures
            .unwrap_or_else(default_keypair_fixtures_for_default_declaration),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_signature_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureConsumerContractPayloadOverrides {
    /// Optional replacement keypair fixture map.
    pub keypair_fixtures:
        Option<BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture>>,
    /// Optional replacement ordered consumer regression sequence.
    pub regression_cases: Option<Vec<SignatureConsumerRegressionCase>>,
}

/// Builds a valid [`SignatureConsumerContractPayload`] aligned with default `MlDsa87` runner parameters.
#[must_use]
pub fn build_signature_consumer_contract_payload(
    overrides: SignatureConsumerContractPayloadOverrides,
) -> SignatureConsumerContractPayload {
    SignatureConsumerContractPayload {
        keypair_fixtures: overrides
            .keypair_fixtures
            .unwrap_or_else(default_keypair_fixtures_for_default_declaration),
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_signature_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureProducerContractSuccessReturnOverrides {
    /// Optional replacement [`SignatureIdentifier`].
    pub member_identifier: Option<SignatureIdentifier>,
    /// Optional replacement replayed regression count.
    pub replayed_regressions: Option<usize>,
    /// Optional replacement verified `Sign` output count.
    pub verified_sign_outputs: Option<usize>,
    /// Optional replacement verified `Verify` receipt count.
    pub verified_verification_receipts: Option<usize>,
}

/// Builds a valid [`SignatureProducerContractSuccessReturn`].
#[must_use]
pub fn build_signature_producer_contract_success_return(
    overrides: SignatureProducerContractSuccessReturnOverrides,
) -> SignatureProducerContractSuccessReturn {
    SignatureProducerContractSuccessReturn {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(SignatureIdentifier::MlDsa87),
        replayed_regressions: overrides.replayed_regressions.unwrap_or(0),
        verified_sign_outputs: overrides.verified_sign_outputs.unwrap_or(32),
        verified_verification_receipts: overrides.verified_verification_receipts.unwrap_or(16),
    }
}

/// Optional field overrides for [`build_signature_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureConsumerContractSuccessReturnOverrides {
    /// Optional replacement [`SignatureIdentifier`].
    pub member_identifier: Option<SignatureIdentifier>,
    /// Optional replacement replayed regression count.
    pub replayed_regressions: Option<usize>,
    /// Optional replacement verified accepted-case count.
    pub verified_accepted_cases: Option<usize>,
    /// Optional replacement verified unaccepted-descriptor refusal count.
    pub verified_unaccepted_descriptor_refusals: Option<usize>,
    /// Optional replacement verified bound-check count.
    pub verified_bound_checks: Option<usize>,
    /// Optional replacement verified malformed/invalid refusal count.
    pub verified_malformed_and_invalid_refusals: Option<usize>,
}

/// Builds a valid [`SignatureConsumerContractSuccessReturn`].
#[must_use]
pub fn build_signature_consumer_contract_success_return(
    overrides: SignatureConsumerContractSuccessReturnOverrides,
) -> SignatureConsumerContractSuccessReturn {
    SignatureConsumerContractSuccessReturn {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(SignatureIdentifier::MlDsa87),
        replayed_regressions: overrides.replayed_regressions.unwrap_or(0),
        verified_accepted_cases: overrides.verified_accepted_cases.unwrap_or(48),
        verified_unaccepted_descriptor_refusals: overrides
            .verified_unaccepted_descriptor_refusals
            .unwrap_or(24),
        verified_bound_checks: overrides.verified_bound_checks.unwrap_or(16),
        verified_malformed_and_invalid_refusals: overrides
            .verified_malformed_and_invalid_refusals
            .unwrap_or(32),
    }
}

/// Standalone function mock matching [`super::RunSignatureProducerContractFn`] with zero extra parameters.
pub fn mock_run_signature_producer_contract<'a>(
    _deps: &'a SignatureCallDeps,
    _params: SignatureContractRunnerParams,
    _payload: SignatureProducerContractPayload,
) -> SignatureProducerContractFuture<'a> {
    Box::pin(future::ready(Ok(
        build_signature_producer_contract_success_return(
            SignatureProducerContractSuccessReturnOverrides::default(),
        ),
    )))
}

/// Standalone function mock matching [`super::RunSignatureConsumerContractFn`] with zero extra parameters.
pub fn mock_run_signature_consumer_contract<'a>(
    _deps: &'a SignatureCallDeps,
    _params: SignatureContractRunnerParams,
    _payload: SignatureConsumerContractPayload,
) -> SignatureConsumerContractFuture<'a> {
    Box::pin(future::ready(Ok(
        build_signature_consumer_contract_success_return(
            SignatureConsumerContractSuccessReturnOverrides::default(),
        ),
    )))
}
