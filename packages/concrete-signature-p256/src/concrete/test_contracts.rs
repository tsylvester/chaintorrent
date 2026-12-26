//! Reusable `signature-port` producer and consumer contract runner tests for [`super`] (`CR-03`,
//! `IW-07`, `LC-13`, `LC08`).

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use signature_port::call::{
    SignatureCallDepsOverrides, SignatureConsumerContractPayloadOverrides,
    SignatureContractKeypairFixtureOverrides, SignatureContractRunnerParamsOverrides,
    SignatureProducerContractPayloadOverrides, build_signature_call_deps,
    build_signature_consumer_contract_payload, build_signature_contract_keypair_fixture,
    build_signature_contract_runner_params, build_signature_producer_contract_payload,
    run_signature_consumer_contract, run_signature_producer_contract,
};
use signature_port::declaration::{
    SignatureIdentifier, SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyViewOverrides,
    build_signing_key_constructor_params, build_signing_key_view, build_verifying_key_product,
    build_verifying_key_view,
};
use signature_port::port::ISignaturePort;

use crate::declaration::{
    P256_MEMBER_IDENTIFIER, P256_SCHEME_ID, P256_SIGNING_KEY_FORM, P256_VERIFYING_KEY_FORM,
};

use super::test::{P256TestKeypair, poll_ready};
use super::{P256SignatureConcreteParamsOverrides, build_p256_signature_concrete};

/// Covers: CR-03@v2, IW-07, LC-13, LC08, BRANCH-SIGN-PERSISTENT-SUCCESS@v2, BRANCH-SIGN-SINGLE-USE-SUCCESS@v2, BRANCH-VERIFY-SUCCESS@v2
/// Contract: P256SignatureConcrete wired under SignatureIdentifier::P256 in SignatureCallDeps passes the reusable signature-port producer contract runner across all admitted message forms and persistent/single-use custody modes for both compressed and uncompressed key fixtures.
/// Arrange: SignatureCallDeps registering Arc::new(build_p256_signature_concrete(..)) under SignatureIdentifier::P256, runner params bound to concrete.member_declaration(), and real P-256 compressed and uncompressed keypair fixtures.
/// Act: execute run_signature_producer_contract for compressed and uncompressed key fixtures.
/// Assert: both runs return Ok with member_identifier == SignatureIdentifier::P256 and non-zero verified_sign_outputs and verified_verification_receipts.
#[test]
fn p256_concrete_passes_signature_port_producer_contract_runner() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let member_declaration = concrete.member_declaration().clone();
    let port_arc: Arc<dyn ISignaturePort> = Arc::new(concrete);
    let members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> =
        BTreeMap::from([(P256_MEMBER_IDENTIFIER, port_arc)]);
    let deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(members),
    });
    let keypair = P256TestKeypair::default_test_keypair();

    for compressed in [true, false] {
        let (public_key_bytes, commitment) = if compressed {
            (
                keypair.compressed_public_key.clone(),
                keypair.compressed_commitment,
            )
        } else {
            (
                keypair.uncompressed_public_key.clone(),
                keypair.uncompressed_commitment,
            )
        };
        let fixture =
            build_signature_contract_keypair_fixture(SignatureContractKeypairFixtureOverrides {
                signing_key_params: Some(build_signing_key_constructor_params(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(P256_SIGNING_KEY_FORM),
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(P256_SCHEME_ID),
                            public_key_commitment: Some(commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor(),
                                    ),
                                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                    },
                )),
                verifying_key: Some(build_verifying_key_product(
                    VerifyingKeyConstructorParamsOverrides {
                        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
                        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                            scheme_id: Some(P256_SCHEME_ID),
                            key_commitment: Some(commitment),
                            public_key_bytes: Some(public_key_bytes),
                            ..VerifyingKeyViewOverrides::default()
                        })),
                    },
                )),
            });
        let runner_params =
            build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
                declaration: Some(member_declaration.clone()),
                proptest_cases_per_form: Some(4),
                deterministic_seed: Some([if compressed { 0x1A_u8 } else { 0x2B_u8 }; 32]),
            });
        let payload =
            build_signature_producer_contract_payload(SignatureProducerContractPayloadOverrides {
                keypair_fixtures: Some(BTreeMap::from([(P256_SIGNING_KEY_FORM, fixture)])),
                regression_cases: Some(Vec::new()),
            });

        // Act
        let outcome = poll_ready(run_signature_producer_contract(
            &deps,
            runner_params,
            payload,
        ));

        // Assert
        let Ok(summary) = outcome else {
            unreachable!(
                "producer contract failed for compressed={compressed}: {:?}",
                outcome.err(),
            );
        };
        assert_eq!(summary.member_identifier, P256_MEMBER_IDENTIFIER);
        assert!(summary.verified_sign_outputs > 0);
        assert!(summary.verified_verification_receipts > 0);
    }
} // p256_concrete_passes_signature_port_producer_contract_runner

/// Covers: CR-03@v2, IW-07, LC-13, LC08, BRANCH-SIGN-REFUSE-UNACCEPTED-FORM@v2, BRANCH-SIGN-REFUSE-SIGNING-KEY-RECEIPT-DECODE@v2, BRANCH-SIGN-REFUSE-MESSAGE-RECEIPT-DECODE@v2, BRANCH-SIGN-REFUSE-CONTEXT-OUTSIDE-STAGE-BOUNDS@v2, BRANCH-SIGN-REFUSE-EXCLUDED-KEY-COMMITMENT@v2, BRANCH-VERIFY-REFUSE-UNACCEPTED-FORM@v2, BRANCH-VERIFY-REFUSE-VERIFYING-KEY-RECEIPT-DECODE@v2, BRANCH-VERIFY-REFUSE-MESSAGE-RECEIPT-DECODE@v2, BRANCH-VERIFY-REFUSE-DIGITAL-SIGNATURE-RECEIPT-DECODE@v2, BRANCH-VERIFY-REFUSE-CONTEXT-OUTSIDE-STAGE-BOUNDS@v2, BRANCH-VERIFY-REFUSE-EXCLUDED-KEY-COMMITMENT@v2, BRANCH-VERIFY-REFUSE-SIGNER-KEY-COMMITMENT-MISMATCH@v2, BRANCH-VERIFY-REFUSE-VERIFICATION-FAILED@v2
/// Contract: P256SignatureConcrete wired under SignatureIdentifier::P256 in SignatureCallDeps passes the reusable signature-port consumer contract runner across accepted forms, unaccepted descriptors, narrowed bounds, exclusions, malformed encodings, tampered values, and single-use move recovery.
/// Arrange: SignatureCallDeps registering Arc::new(build_p256_signature_concrete(..)) under SignatureIdentifier::P256, runner params bound to concrete.member_declaration(), and a real P-256 keypair fixture.
/// Act: execute run_signature_consumer_contract.
/// Assert: returns Ok with member_identifier == SignatureIdentifier::P256 and non-zero counts across all four consumer verification categories.
#[test]
fn p256_concrete_passes_signature_port_consumer_contract_runner() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let member_declaration = concrete.member_declaration().clone();
    let port_arc: Arc<dyn ISignaturePort> = Arc::new(concrete);
    let members: BTreeMap<SignatureIdentifier, Arc<dyn ISignaturePort>> =
        BTreeMap::from([(P256_MEMBER_IDENTIFIER, port_arc)]);
    let deps = build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(members),
    });
    let keypair = P256TestKeypair::default_test_keypair();
    let fixture =
        build_signature_contract_keypair_fixture(SignatureContractKeypairFixtureOverrides {
            signing_key_params: Some(build_signing_key_constructor_params(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(P256_SIGNING_KEY_FORM),
                    view: Some(build_signing_key_view(SigningKeyViewOverrides {
                        scheme_id: Some(P256_SCHEME_ID),
                        public_key_commitment: Some(keypair.compressed_commitment),
                        signing_key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor(),
                                ),
                                secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                            },
                        )),
                        ..SigningKeyViewOverrides::default()
                    })),
                },
            )),
            verifying_key: Some(build_verifying_key_product(
                VerifyingKeyConstructorParamsOverrides {
                    form_descriptor: Some(P256_VERIFYING_KEY_FORM),
                    view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                        scheme_id: Some(P256_SCHEME_ID),
                        key_commitment: Some(keypair.compressed_commitment),
                        public_key_bytes: Some(keypair.compressed_public_key),
                        ..VerifyingKeyViewOverrides::default()
                    })),
                },
            )),
        });
    let runner_params =
        build_signature_contract_runner_params(SignatureContractRunnerParamsOverrides {
            declaration: Some(member_declaration),
            proptest_cases_per_form: Some(4),
            deterministic_seed: Some([0x3C_u8; 32]),
        });
    let payload =
        build_signature_consumer_contract_payload(SignatureConsumerContractPayloadOverrides {
            keypair_fixtures: Some(BTreeMap::from([(P256_SIGNING_KEY_FORM, fixture)])),
            regression_cases: Some(Vec::new()),
        });

    // Act
    let outcome = poll_ready(run_signature_consumer_contract(
        &deps,
        runner_params,
        payload,
    ));

    // Assert
    let Ok(summary) = outcome else {
        unreachable!("consumer contract failed: {:?}", outcome.err());
    };
    assert_eq!(summary.member_identifier, P256_MEMBER_IDENTIFIER);
    assert!(summary.verified_accepted_cases > 0);
    assert!(summary.verified_unaccepted_descriptor_refusals > 0);
    assert!(summary.verified_bound_checks > 0);
    assert!(summary.verified_malformed_and_invalid_refusals > 0);
} // p256_concrete_passes_signature_port_consumer_contract_runner
