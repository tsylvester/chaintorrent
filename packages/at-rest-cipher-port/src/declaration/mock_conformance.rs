//! Reusable four-slot declaration conformance runner [`run_at_rest_cipher_declaration_conformance`] with persisted regression replay and `proptest` shrinking.

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use super::interface::{
    AtRestCipherDeclaration, AtRestCipherIdentifier, AtRestCipherSuiteIdentifier,
    AtRestCiphertextFormDescriptor, AtRestContextFormDescriptor, AtRestDeclarationConformanceCheck,
    AtRestDeclarationConformanceDeps, AtRestDeclarationConformanceError,
    AtRestDeclarationConformanceParams, AtRestDeclarationConformancePayload,
    AtRestDeclarationConformanceReturn, AtRestDeclarationConformanceSuccessReturn,
    AtRestDeclarationProductSample, AtRestDeclarationRegressionCase,
    AtRestErasureReceiptFormDescriptor, AtRestPlaintextFormDescriptor,
    InternalConformanceUnitReturn,
};
use super::mock_conformance_verifiers::{
    increment_verified, persisted_regression_fixtures, replay_regression_case,
    verify_ciphertext_malformed, verify_ciphertext_round_trip, verify_context_aad,
    verify_context_malformed, verify_context_round_trip, verify_custody_subject_round_trip,
    verify_erasure_malformed, verify_erasure_round_trip, verify_policy_pair_refusal,
};
use super::mock_malformed::{
    arb_malformed_at_rest_associated_data_context, arb_malformed_at_rest_ciphertext_product,
    arb_malformed_at_rest_erasure_receipt_product,
};
use super::mock_plan_and_decl::build_at_rest_cipher_declaration_constructor_params;
use super::mock_products::default_plaintext_form_for_context;
use super::mock_proptest::{
    arb_at_rest_associated_data_context_for_form, arb_at_rest_erasure_receipt_product_for_form,
};
use super::mock_proptest_ciphertext_and_custody::{
    arb_admitted_custody_subject_for_context_form, arb_at_rest_ciphertext_product_for_form,
};

impl AtRestDeclarationConformanceCheck {
    /// Complete ordered array of all ten closed [`AtRestDeclarationConformanceCheck`] variants.
    pub const ALL: [Self; 10] = [
        Self::ContextValidRoundTrip,
        Self::ContextAadTranscriptDeterminism,
        Self::ContextMalformedRefusal,
        Self::CiphertextValidRoundTrip,
        Self::CiphertextMalformedRefusal,
        Self::ErasureReceiptValidRoundTrip,
        Self::ErasureReceiptMalformedRefusal,
        Self::CustodySubjectStagingRoundTrip,
        Self::MemoryOnlyAndRolePolicyRefusal,
        Self::MemberDeclarationValidation,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ContextValidRoundTrip => "context_valid_round_trip",
            Self::ContextAadTranscriptDeterminism => "context_aad_transcript_determinism",
            Self::ContextMalformedRefusal => "context_malformed_refusal",
            Self::CiphertextValidRoundTrip => "ciphertext_valid_round_trip",
            Self::CiphertextMalformedRefusal => "ciphertext_malformed_refusal",
            Self::ErasureReceiptValidRoundTrip => "erasure_receipt_valid_round_trip",
            Self::ErasureReceiptMalformedRefusal => "erasure_receipt_malformed_refusal",
            Self::CustodySubjectStagingRoundTrip => "custody_subject_staging_round_trip",
            Self::MemoryOnlyAndRolePolicyRefusal => "memory_only_and_role_policy_refusal",
            Self::MemberDeclarationValidation => "member_declaration_validation",
        }
    }
}

impl Display for AtRestDeclarationConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleRejected { check, error, .. } => {
                write!(
                    f,
                    "conformance check {} rejected valid sample: {error}",
                    check.name()
                )
            }
            Self::NonDeterministicEncoding {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "conformance check {} non-deterministic encoding ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::InvalidSampleAccepted { check, .. } => {
                write!(
                    f,
                    "conformance check {} accepted invalid or malformed sample",
                    check.name()
                )
            }
            Self::CaseCounterOverflow {
                verified_before_overflow,
            } => write!(
                f,
                "conformance case counter overflowed after {verified_before_overflow} cases"
            ),
        }
    }
}

impl Error for AtRestDeclarationConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleRejected { error, .. } => Some(error.as_ref()),
            Self::NonDeterministicEncoding { .. }
            | Self::InvalidSampleAccepted { .. }
            | Self::CaseCounterOverflow { .. } => None,
        }
    }
}

fn run_shrinking_strategy<T, F>(
    runner: &mut TestRunner,
    cases: u32,
    strategy: &BoxedStrategy<T>,
    check_fn: F,
    verified: &mut usize,
) -> InternalConformanceUnitReturn
where
    T: std::fmt::Debug,
    F: Fn(T) -> InternalConformanceUnitReturn,
{
    for _ in 0..cases {
        let Ok(mut tree) = strategy.new_tree(runner) else {
            break;
        };
        if let Err(mut last_err) = check_fn(tree.current()) {
            while tree.simplify() {
                match check_fn(tree.current()) {
                    Ok(()) => {
                        let _ = tree.complicate();
                    }
                    Err(shrunk_err) => {
                        last_err = shrunk_err;
                    }
                }
            }
            return Err(last_err);
        }
        increment_verified(verified)?;
    }
    Ok(())
}

/// Runs all ten [`AtRestDeclarationConformanceCheck`] invariants over persisted regression fixtures and seeded `proptest` samples.
pub fn run_at_rest_cipher_declaration_conformance(
    _deps: &AtRestDeclarationConformanceDeps,
    params: AtRestDeclarationConformanceParams,
    payload: AtRestDeclarationConformancePayload,
) -> AtRestDeclarationConformanceReturn {
    let mut cases_verified: usize = 0;

    for reg in &payload.regression_cases {
        replay_regression_case(reg)?;
        increment_verified(&mut cases_verified)?;
    }
    for reg in persisted_regression_fixtures() {
        replay_regression_case(&reg)?;
        increment_verified(&mut cases_verified)?;
    }

    let mut runner = TestRunner::new_with_rng(
        Config::with_cases(params.proptest_cases),
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );
    let suite = AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag;

    for context_form in AtRestContextFormDescriptor::ALL {
        let valid_ctx = arb_at_rest_associated_data_context_for_form(context_form);
        run_shrinking_strategy(
            &mut runner,
            params.proptest_cases,
            &valid_ctx,
            |ctx| {
                verify_context_round_trip(&ctx)?;
                verify_context_aad(&ctx)
            },
            &mut cases_verified,
        )?;
        let malformed_ctx = arb_malformed_at_rest_associated_data_context(context_form);
        run_shrinking_strategy(
            &mut runner,
            params.proptest_cases,
            &malformed_ctx,
            |ctx| verify_context_malformed(&ctx),
            &mut cases_verified,
        )?;

        let pt_form = default_plaintext_form_for_context(context_form);
        if let Ok(ct_form) = AtRestCiphertextFormDescriptor::resolve(suite, context_form, pt_form) {
            let valid_ct = arb_at_rest_ciphertext_product_for_form(ct_form);
            run_shrinking_strategy(
                &mut runner,
                params.proptest_cases,
                &valid_ct,
                |ct| verify_ciphertext_round_trip(&ct),
                &mut cases_verified,
            )?;
            let malformed_ct = arb_malformed_at_rest_ciphertext_product(ct_form);
            run_shrinking_strategy(
                &mut runner,
                params.proptest_cases,
                &malformed_ct,
                |ct| verify_ciphertext_malformed(&ct),
                &mut cases_verified,
            )?;
        }

        let er_form = AtRestErasureReceiptFormDescriptor::resolve(suite, context_form);
        let valid_er = arb_at_rest_erasure_receipt_product_for_form(er_form);
        run_shrinking_strategy(
            &mut runner,
            params.proptest_cases,
            &valid_er,
            |er| verify_erasure_round_trip(&er),
            &mut cases_verified,
        )?;
        let malformed_er = arb_malformed_at_rest_erasure_receipt_product(er_form);
        run_shrinking_strategy(
            &mut runner,
            params.proptest_cases,
            &malformed_er,
            |er| verify_erasure_malformed(&er),
            &mut cases_verified,
        )?;

        let subject_strat = arb_admitted_custody_subject_for_context_form(context_form);
        run_shrinking_strategy(
            &mut runner,
            params.proptest_cases.min(2),
            &subject_strat,
            |subj| verify_custody_subject_round_trip(context_form, subj),
            &mut cases_verified,
        )?;
    }

    let policy_pairs = [
        (
            AtRestContextFormDescriptor::HolderKeyringRootEvm,
            AtRestPlaintextFormDescriptor::DecryptedCredential {
                credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
                single_use: false,
            },
        ),
        (
            AtRestContextFormDescriptor::InFlightLeaseEvm,
            AtRestPlaintextFormDescriptor::ReissueWitness {
                witness_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
            },
        ),
        (
            AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
            AtRestPlaintextFormDescriptor::EncapsulatedKey {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
                single_use: false,
            },
        ),
        (
            AtRestContextFormDescriptor::HolderKeyringReaderPq,
            AtRestPlaintextFormDescriptor::PieceGroupKey {
                piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                single_use: true,
            },
        ),
        (
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderEvm,
            AtRestPlaintextFormDescriptor::WrapCoins {
                wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            },
        ),
        (
            AtRestContextFormDescriptor::PairwiseMlKem1024ReaderPq,
            AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
                key_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            },
        ),
        (
            AtRestContextFormDescriptor::HolderKeyringReaderEvm,
            AtRestPlaintextFormDescriptor::IssuanceSecret {
                issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
            },
        ),
    ];
    for (cf, pf) in policy_pairs {
        verify_policy_pair_refusal(cf, pf)?;
        increment_verified(&mut cases_verified)?;
    }

    let canonical =
        AtRestCipherDeclaration::try_canonical_for_member(AtRestCipherIdentifier::Aes256Gcm)
            .map_err(
                |error| AtRestDeclarationConformanceError::ValidSampleRejected {
                    check: AtRestDeclarationConformanceCheck::MemberDeclarationValidation,
                    minimized_regression: Box::new(AtRestDeclarationRegressionCase {
                        check: AtRestDeclarationConformanceCheck::MemberDeclarationValidation,
                        sample: AtRestDeclarationProductSample::MemberDeclaration {
                            params: build_at_rest_cipher_declaration_constructor_params(
                                Default::default(),
                            ),
                            expect_valid: true,
                        },
                    }),
                    error: Box::new(error),
                },
            )?;
    if !canonical.admits_context_form(AtRestContextFormDescriptor::HolderKeyringRootEvm) {
        return Err(AtRestDeclarationConformanceError::InvalidSampleAccepted {
            check: AtRestDeclarationConformanceCheck::MemberDeclarationValidation,
            minimized_regression: Box::new(AtRestDeclarationRegressionCase {
                check: AtRestDeclarationConformanceCheck::MemberDeclarationValidation,
                sample: AtRestDeclarationProductSample::MemberDeclaration {
                    params: build_at_rest_cipher_declaration_constructor_params(Default::default()),
                    expect_valid: true,
                },
            }),
        });
    }
    increment_verified(&mut cases_verified)?;

    Ok(AtRestDeclarationConformanceSuccessReturn { cases_verified })
}
