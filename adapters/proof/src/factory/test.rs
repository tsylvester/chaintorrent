#![allow(clippy::expect_used)]

use super::provides::{
    CreateDeliveryProofCaseConsumeParams, CreateDeliveryProofCaseConsumePayload,
    CreateDeliveryProofDepsOverrides, CreateDeliveryProofErrorReturn,
    CreateDeliveryProofParamsOverrides, CreateDeliveryProofPayloadOverrides,
    CreateDeliveryProofReturn, CreateDeliveryProofSuccessReturn, DELIVERY_STATEMENT_VERSION_ONE,
    DeliveryProofComponents, DeliveryProofConcrete, DeliveryProofDeclaration,
    DeliveryProofDeclarationOverrides, DeliveryProofShapeErrorReturn, DeliveryProofWireComponents,
    DeliveryProofWireComponentsOverrides, ICreateDeliveryProofCaseConsumer,
    MockIDeliveryProofAdapterFailureMode, MockIDeliveryProofConsumer,
    build_create_delivery_proof_case_deps, build_create_delivery_proof_case_params,
    build_create_delivery_proof_case_payload, build_create_delivery_proof_deps,
    build_create_delivery_proof_params, build_create_delivery_proof_payload,
    build_delivery_proof_declaration, build_delivery_proof_wire_components, build_mint_responses,
    build_mint_second_group_first_messages, build_transfer_responses,
    build_transfer_second_group_first_messages, create_delivery_proof,
    run_create_delivery_proof_case,
};
use crate::admit_proof_composition::provides::{
    AdmitProofCompositionDeps, AdmitProofCompositionErrorReturn, AdmitProofCompositionIncompatible,
    AdmitProofCompositionParams, AdmitProofCompositionPayload, AdmitProofCompositionReturn,
};
use crate::lookup_proof_declaration::provides::{
    LookupProofDeclarationDeps, LookupProofDeclarationParams, LookupProofDeclarationPayload,
    LookupProofDeclarationReturn, LookupProofDeclarationSuccessReturn,
};
use crate::mint_statement::provides::DeliveryRelation;
use chain_forms::IChainForms;
use encoding::IEncoderAdapter;
use envelope::IKeyAgreementAdapter;
use kem::ICredentialKemAdapter;
use pairing::{
    ConsumePairingParams, ConsumePairingPayload, CreatePairingPayload, EncodeG2Params,
    EncodeG2Payload, EncodeScalarParams, EncodeScalarPayload, IPairingArithmetic, IPairingConsumer,
    IPairingReference, VerifierGroupArithmetic, admit_pairing_composition,
    build_admit_pairing_composition_deps, build_create_pairing_deps, build_create_pairing_params,
    create_pairing, lookup_pairing_declaration,
};

/// Contract: wire conversion, admitted: both counts match → `Ok(components)`
///   in the variant of the wire's relation and form, the vectors named in the
///   relation's fields.
/// Arrange: the wire with `relation` `DeliveryRelation::Mint`, `verifier_form`
///   `BothGroups`, `responses` the scalars of `build_mint_responses` in field
///   order, distinct at every position, and no first messages.
/// Act:     `DeliveryProofComponents::try_from(wire)` inside the consumer's
///   method.
/// Assert:  in place, the result is `Ok` and matches
///   `DeliveryProofComponents::MintBothGroups { challenge, responses }`; the
///   encoding of `challenge` through the received pairing's `encode_scalar`
///   equals the encoding of the wire's challenge, and `alpha`, `r`, `rho`, and
///   `sigma` each equal the wire's response at the same position, so a swap of
///   two responses fails; outside, the factory result `is_ok()`.
/// Collaborators: the pairing family's mock concrete through `create_pairing`
///   under the default params.
#[test]
fn wire_components_of_the_mint_relation_in_the_both_groups_form_convert_to_the_matching_variant() {
    struct Consumer;

    impl IPairingConsumer for Consumer {
        type Output = ();

        fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
            &self,
            _params: ConsumePairingParams,
            payload: ConsumePairingPayload<P>,
        ) -> Self::Output {
            let pairing = &payload.adapter;
            let encode_scalar = |scalar: P::Scalar| -> Vec<u8> {
                pairing
                    .encode_scalar(EncodeScalarParams, EncodeScalarPayload { scalar })
                    .expect("encoding a scalar succeeds")
                    .bytes
                    .expose()
                    .as_ref()
                    .to_vec()
            };

            // Arrange
            let responses = build_mint_responses(pairing, Default::default());
            let wire: DeliveryProofWireComponents<P::Scalar, P::G2> =
                build_delivery_proof_wire_components(
                    pairing,
                    DeliveryProofWireComponentsOverrides {
                        relation: Some(DeliveryRelation::Mint),
                        verifier_form: Some(VerifierGroupArithmetic::BothGroups),
                        responses: Some(vec![
                            responses.alpha.clone(),
                            responses.r.clone(),
                            responses.rho.clone(),
                            responses.sigma.clone(),
                        ]),
                        ..Default::default()
                    },
                );
            let expected_challenge = wire.challenge.clone();

            // Act
            let result: Result<
                DeliveryProofComponents<P::Scalar, P::G2>,
                DeliveryProofShapeErrorReturn,
            > = DeliveryProofComponents::try_from(wire);

            // Assert
            let Ok(DeliveryProofComponents::MintBothGroups {
                challenge,
                responses: converted,
            }) = result
            else {
                panic!("the wire converts to the mint both-groups components")
            };
            assert_eq!(encode_scalar(challenge), encode_scalar(expected_challenge));
            assert_eq!(
                encode_scalar(converted.alpha),
                encode_scalar(responses.alpha)
            );
            assert_eq!(encode_scalar(converted.r), encode_scalar(responses.r));
            assert_eq!(encode_scalar(converted.rho), encode_scalar(responses.rho));
            assert_eq!(
                encode_scalar(converted.sigma),
                encode_scalar(responses.sigma)
            );
        }
    }

    let created = create_pairing(
        &build_create_pairing_deps(
            Consumer,
            lookup_pairing_declaration,
            admit_pairing_composition,
            build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
            Default::default(),
        ),
        build_create_pairing_params(Default::default()),
        CreatePairingPayload,
    );

    assert!(created.is_ok());
}

/// Contract: wire conversion, admitted: both counts match → `Ok(components)`
///   in the variant of the wire's relation and form, the first messages named
///   in order.
/// Arrange: the wire with `relation` `Mint`, `verifier_form` `FirstGroupOnly`,
///   the mint responses of the block above, and `second_group_first_messages`
///   the points of `build_mint_second_group_first_messages` in field order,
///   distinct at every position.
/// Act:     `DeliveryProofComponents::try_from(wire)` inside the consumer's
///   method.
/// Assert:  in place, the result matches `DeliveryProofComponents::
///   MintFirstGroupOnly { challenge, responses, first_messages }`, the
///   responses placed as above and `hpub`, `d1`, and `d2` of `first_messages`
///   each equal to the wire's message at the same position by `encode_g2`;
///   outside, the factory result `is_ok()`.
/// Collaborators: the pairing family's mock concrete through `create_pairing`
///   under the default params.
#[test]
fn wire_components_of_the_mint_relation_in_the_first_group_only_form_convert_to_the_matching_variant()
 {
    struct Consumer;

    impl IPairingConsumer for Consumer {
        type Output = ();

        fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
            &self,
            _params: ConsumePairingParams,
            payload: ConsumePairingPayload<P>,
        ) -> Self::Output {
            let pairing = &payload.adapter;
            let encode_scalar = |scalar: P::Scalar| -> Vec<u8> {
                pairing
                    .encode_scalar(EncodeScalarParams, EncodeScalarPayload { scalar })
                    .expect("encoding a scalar succeeds")
                    .bytes
                    .expose()
                    .as_ref()
                    .to_vec()
            };
            let encode_g2 = |point: P::G2| -> Vec<u8> {
                pairing
                    .encode_g2(EncodeG2Params, EncodeG2Payload { point })
                    .expect("encoding a second-group point succeeds")
                    .bytes
                    .as_ref()
                    .to_vec()
            };

            // Arrange
            let responses = build_mint_responses(pairing, Default::default());
            let first_messages =
                build_mint_second_group_first_messages(pairing, Default::default());
            let wire: DeliveryProofWireComponents<P::Scalar, P::G2> =
                build_delivery_proof_wire_components(
                    pairing,
                    DeliveryProofWireComponentsOverrides {
                        relation: Some(DeliveryRelation::Mint),
                        verifier_form: Some(VerifierGroupArithmetic::FirstGroupOnly),
                        responses: Some(vec![
                            responses.alpha.clone(),
                            responses.r.clone(),
                            responses.rho.clone(),
                            responses.sigma.clone(),
                        ]),
                        second_group_first_messages: Some(vec![
                            first_messages.hpub.clone(),
                            first_messages.d1.clone(),
                            first_messages.d2.clone(),
                        ]),
                        ..Default::default()
                    },
                );
            let expected_challenge = wire.challenge.clone();

            // Act
            let result: Result<
                DeliveryProofComponents<P::Scalar, P::G2>,
                DeliveryProofShapeErrorReturn,
            > = DeliveryProofComponents::try_from(wire);

            // Assert
            let Ok(DeliveryProofComponents::MintFirstGroupOnly {
                challenge,
                responses: converted,
                first_messages: converted_messages,
            }) = result
            else {
                panic!("the wire converts to the mint first-group-only components")
            };
            assert_eq!(encode_scalar(challenge), encode_scalar(expected_challenge));
            assert_eq!(
                encode_scalar(converted.alpha),
                encode_scalar(responses.alpha)
            );
            assert_eq!(encode_scalar(converted.r), encode_scalar(responses.r));
            assert_eq!(encode_scalar(converted.rho), encode_scalar(responses.rho));
            assert_eq!(
                encode_scalar(converted.sigma),
                encode_scalar(responses.sigma)
            );
            assert_eq!(
                encode_g2(converted_messages.hpub),
                encode_g2(first_messages.hpub)
            );
            assert_eq!(
                encode_g2(converted_messages.d1),
                encode_g2(first_messages.d1)
            );
            assert_eq!(
                encode_g2(converted_messages.d2),
                encode_g2(first_messages.d2)
            );
        }
    }

    let created = create_pairing(
        &build_create_pairing_deps(
            Consumer,
            lookup_pairing_declaration,
            admit_pairing_composition,
            build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
            Default::default(),
        ),
        build_create_pairing_params(Default::default()),
        CreatePairingPayload,
    );

    assert!(created.is_ok());
}

/// Contract: wire conversion, admitted: both counts match → `Ok(components)`
///   in the variant of the wire's relation and form.
/// Arrange: the wire with `relation` `DeliveryRelation::Transfer`,
///   `verifier_form` `BothGroups`, `responses` the scalars of
///   `build_transfer_responses` in field order, distinct at every position,
///   and no first messages.
/// Act:     `DeliveryProofComponents::try_from(wire)` inside the consumer's
///   method.
/// Assert:  in place, the result matches `DeliveryProofComponents::
///   TransferBothGroups { challenge, responses }`, the challenge and each of
///   `x`, `y`, `s`, `rho`, and `sigma` equal to the wire's at the same
///   position by `encode_scalar`; outside, the factory result `is_ok()`.
/// Collaborators: the pairing family's mock concrete through `create_pairing`
///   under the default params.
#[test]
fn wire_components_of_the_transfer_relation_in_the_both_groups_form_convert_to_the_matching_variant()
 {
    struct Consumer;

    impl IPairingConsumer for Consumer {
        type Output = ();

        fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
            &self,
            _params: ConsumePairingParams,
            payload: ConsumePairingPayload<P>,
        ) -> Self::Output {
            let pairing = &payload.adapter;
            let encode_scalar = |scalar: P::Scalar| -> Vec<u8> {
                pairing
                    .encode_scalar(EncodeScalarParams, EncodeScalarPayload { scalar })
                    .expect("encoding a scalar succeeds")
                    .bytes
                    .expose()
                    .as_ref()
                    .to_vec()
            };

            // Arrange
            let responses = build_transfer_responses(pairing, Default::default());
            let wire: DeliveryProofWireComponents<P::Scalar, P::G2> =
                build_delivery_proof_wire_components(
                    pairing,
                    DeliveryProofWireComponentsOverrides {
                        relation: Some(DeliveryRelation::Transfer),
                        verifier_form: Some(VerifierGroupArithmetic::BothGroups),
                        responses: Some(vec![
                            responses.x.clone(),
                            responses.y.clone(),
                            responses.s.clone(),
                            responses.rho.clone(),
                            responses.sigma.clone(),
                        ]),
                        ..Default::default()
                    },
                );
            let expected_challenge = wire.challenge.clone();

            // Act
            let result: Result<
                DeliveryProofComponents<P::Scalar, P::G2>,
                DeliveryProofShapeErrorReturn,
            > = DeliveryProofComponents::try_from(wire);

            // Assert
            let Ok(DeliveryProofComponents::TransferBothGroups {
                challenge,
                responses: converted,
            }) = result
            else {
                panic!("the wire converts to the transfer both-groups components")
            };
            assert_eq!(encode_scalar(challenge), encode_scalar(expected_challenge));
            assert_eq!(encode_scalar(converted.x), encode_scalar(responses.x));
            assert_eq!(encode_scalar(converted.y), encode_scalar(responses.y));
            assert_eq!(encode_scalar(converted.s), encode_scalar(responses.s));
            assert_eq!(encode_scalar(converted.rho), encode_scalar(responses.rho));
            assert_eq!(
                encode_scalar(converted.sigma),
                encode_scalar(responses.sigma)
            );
        }
    }

    let created = create_pairing(
        &build_create_pairing_deps(
            Consumer,
            lookup_pairing_declaration,
            admit_pairing_composition,
            build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
            Default::default(),
        ),
        build_create_pairing_params(Default::default()),
        CreatePairingPayload,
    );

    assert!(created.is_ok());
}

/// Contract: wire conversion, admitted: both counts match → `Ok(components)`
///   in the variant of the wire's relation and form, the first messages named
///   in order.
/// Arrange: the wire with `relation` `Transfer`, `verifier_form`
///   `FirstGroupOnly`, the transfer responses of the block above, and
///   `second_group_first_messages` the points of
///   `build_transfer_second_group_first_messages` in field order, distinct at
///   every position.
/// Act:     `DeliveryProofComponents::try_from(wire)` inside the consumer's
///   method.
/// Assert:  in place, the result matches `DeliveryProofComponents::
///   TransferFirstGroupOnly { challenge, responses, first_messages }`, the
///   responses placed as above and each of the three fields of
///   `first_messages` equal to the wire's message at the same position by
///   `encode_g2`; outside, the factory result `is_ok()`.
/// Collaborators: the pairing family's mock concrete through `create_pairing`
///   under the default params.
#[test]
fn wire_components_of_the_transfer_relation_in_the_first_group_only_form_convert_to_the_matching_variant()
 {
    struct Consumer;

    impl IPairingConsumer for Consumer {
        type Output = ();

        fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
            &self,
            _params: ConsumePairingParams,
            payload: ConsumePairingPayload<P>,
        ) -> Self::Output {
            let pairing = &payload.adapter;
            let encode_scalar = |scalar: P::Scalar| -> Vec<u8> {
                pairing
                    .encode_scalar(EncodeScalarParams, EncodeScalarPayload { scalar })
                    .expect("encoding a scalar succeeds")
                    .bytes
                    .expose()
                    .as_ref()
                    .to_vec()
            };
            let encode_g2 = |point: P::G2| -> Vec<u8> {
                pairing
                    .encode_g2(EncodeG2Params, EncodeG2Payload { point })
                    .expect("encoding a second-group point succeeds")
                    .bytes
                    .as_ref()
                    .to_vec()
            };

            // Arrange
            let responses = build_transfer_responses(pairing, Default::default());
            let first_messages =
                build_transfer_second_group_first_messages(pairing, Default::default());
            let wire: DeliveryProofWireComponents<P::Scalar, P::G2> =
                build_delivery_proof_wire_components(
                    pairing,
                    DeliveryProofWireComponentsOverrides {
                        relation: Some(DeliveryRelation::Transfer),
                        verifier_form: Some(VerifierGroupArithmetic::FirstGroupOnly),
                        responses: Some(vec![
                            responses.x.clone(),
                            responses.y.clone(),
                            responses.s.clone(),
                            responses.rho.clone(),
                            responses.sigma.clone(),
                        ]),
                        second_group_first_messages: Some(vec![
                            first_messages.pk2.clone(),
                            first_messages.d1.clone(),
                            first_messages.d2.clone(),
                        ]),
                        ..Default::default()
                    },
                );
            let expected_challenge = wire.challenge.clone();

            // Act
            let result: Result<
                DeliveryProofComponents<P::Scalar, P::G2>,
                DeliveryProofShapeErrorReturn,
            > = DeliveryProofComponents::try_from(wire);

            // Assert
            let Ok(DeliveryProofComponents::TransferFirstGroupOnly {
                challenge,
                responses: converted,
                first_messages: converted_messages,
            }) = result
            else {
                panic!("the wire converts to the transfer first-group-only components")
            };
            assert_eq!(encode_scalar(challenge), encode_scalar(expected_challenge));
            assert_eq!(encode_scalar(converted.x), encode_scalar(responses.x));
            assert_eq!(encode_scalar(converted.y), encode_scalar(responses.y));
            assert_eq!(encode_scalar(converted.s), encode_scalar(responses.s));
            assert_eq!(encode_scalar(converted.rho), encode_scalar(responses.rho));
            assert_eq!(
                encode_scalar(converted.sigma),
                encode_scalar(responses.sigma)
            );
            assert_eq!(
                encode_g2(converted_messages.pk2),
                encode_g2(first_messages.pk2)
            );
            assert_eq!(
                encode_g2(converted_messages.d1),
                encode_g2(first_messages.d1)
            );
            assert_eq!(
                encode_g2(converted_messages.d2),
                encode_g2(first_messages.d2)
            );
        }
    }

    let created = create_pairing(
        &build_create_pairing_deps(
            Consumer,
            lookup_pairing_declaration,
            admit_pairing_composition,
            build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
            Default::default(),
        ),
        build_create_pairing_params(Default::default()),
        CreatePairingPayload,
    );

    assert!(created.is_ok());
}

/// Contract: wire conversion, response count refused: `responses.len()`
///   differs from the expected → `Err(DeliveryProofShapeErrorReturn::
///   ResponseCount { expected, actual })`.
/// Arrange: the wire with `relation` `Mint`, `verifier_form` `BothGroups`, and
///   `responses` one scalar shorter than the mint relation's.
/// Act:     `DeliveryProofComponents::try_from(wire)` inside the consumer's
///   method.
/// Assert:  in place, the whole error equals `ResponseCount { expected: 4,
///   actual: 3 }` by `assert_eq!`; outside, the factory result `is_ok()`.
/// Collaborators: the pairing family's mock concrete through `create_pairing`
///   under the default params.
#[test]
fn wire_components_refuse_a_response_count_other_than_the_relations() {
    struct Consumer;

    impl IPairingConsumer for Consumer {
        type Output = ();

        fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
            &self,
            _params: ConsumePairingParams,
            payload: ConsumePairingPayload<P>,
        ) -> Self::Output {
            let pairing = &payload.adapter;

            // Arrange
            let responses = build_mint_responses(pairing, Default::default());
            let wire: DeliveryProofWireComponents<P::Scalar, P::G2> =
                build_delivery_proof_wire_components(
                    pairing,
                    DeliveryProofWireComponentsOverrides {
                        relation: Some(DeliveryRelation::Mint),
                        verifier_form: Some(VerifierGroupArithmetic::BothGroups),
                        responses: Some(vec![responses.alpha, responses.r, responses.rho]),
                        ..Default::default()
                    },
                );

            // Act
            let result: Result<
                DeliveryProofComponents<P::Scalar, P::G2>,
                DeliveryProofShapeErrorReturn,
            > = DeliveryProofComponents::try_from(wire);

            // Assert
            assert_eq!(
                result.err(),
                Some(DeliveryProofShapeErrorReturn::ResponseCount {
                    expected: 4,
                    actual: 3
                })
            );
        }
    }

    let created = create_pairing(
        &build_create_pairing_deps(
            Consumer,
            lookup_pairing_declaration,
            admit_pairing_composition,
            build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
            Default::default(),
        ),
        build_create_pairing_params(Default::default()),
        CreatePairingPayload,
    );

    assert!(created.is_ok());
}

/// Contract: wire conversion, response count refused: the transfer relation's
///   expected count is five → `Err(DeliveryProofShapeErrorReturn::
///   ResponseCount { expected, actual })`.
/// Arrange: the wire with `relation` `Transfer`, `verifier_form` `BothGroups`,
///   and `responses` the mint relation's four scalars, so a conversion that
///   expects one count for both relations fails.
/// Act:     `DeliveryProofComponents::try_from(wire)` inside the consumer's
///   method.
/// Assert:  in place, the whole error equals `ResponseCount { expected: 5,
///   actual: 4 }` by `assert_eq!`; outside, the factory result `is_ok()`.
/// Collaborators: the pairing family's mock concrete through `create_pairing`
///   under the default params.
#[test]
fn wire_components_refuse_a_transfer_response_count_other_than_the_relations() {
    struct Consumer;

    impl IPairingConsumer for Consumer {
        type Output = ();

        fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
            &self,
            _params: ConsumePairingParams,
            payload: ConsumePairingPayload<P>,
        ) -> Self::Output {
            let pairing = &payload.adapter;

            // Arrange
            let responses = build_mint_responses(pairing, Default::default());
            let wire: DeliveryProofWireComponents<P::Scalar, P::G2> =
                build_delivery_proof_wire_components(
                    pairing,
                    DeliveryProofWireComponentsOverrides {
                        relation: Some(DeliveryRelation::Transfer),
                        verifier_form: Some(VerifierGroupArithmetic::BothGroups),
                        responses: Some(vec![
                            responses.alpha,
                            responses.r,
                            responses.rho,
                            responses.sigma,
                        ]),
                        ..Default::default()
                    },
                );

            // Act
            let result: Result<
                DeliveryProofComponents<P::Scalar, P::G2>,
                DeliveryProofShapeErrorReturn,
            > = DeliveryProofComponents::try_from(wire);

            // Assert
            assert_eq!(
                result.err(),
                Some(DeliveryProofShapeErrorReturn::ResponseCount {
                    expected: 5,
                    actual: 4
                })
            );
        }
    }

    let created = create_pairing(
        &build_create_pairing_deps(
            Consumer,
            lookup_pairing_declaration,
            admit_pairing_composition,
            build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
            Default::default(),
        ),
        build_create_pairing_params(Default::default()),
        CreatePairingPayload,
    );

    assert!(created.is_ok());
}

/// Contract: wire conversion, first-message count refused: the response count
///   matches and the both-groups form expects none →
///   `Err(DeliveryProofShapeErrorReturn::SecondGroupFirstMessageCount
///   { expected, actual })`.
/// Arrange: the wire with `relation` `Mint`, `verifier_form` `BothGroups`, the
///   mint responses, and the three points of
///   `build_mint_second_group_first_messages`.
/// Act:     `DeliveryProofComponents::try_from(wire)` inside the consumer's
///   method.
/// Assert:  in place, the whole error equals
///   `SecondGroupFirstMessageCount { expected: 0, actual: 3 }` by `assert_eq!`;
///   outside, the factory result `is_ok()`.
/// Collaborators: the pairing family's mock concrete through `create_pairing`
///   under the default params.
#[test]
fn wire_components_refuse_first_messages_the_both_groups_form_does_not_carry() {
    struct Consumer;

    impl IPairingConsumer for Consumer {
        type Output = ();

        fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
            &self,
            _params: ConsumePairingParams,
            payload: ConsumePairingPayload<P>,
        ) -> Self::Output {
            let pairing = &payload.adapter;

            // Arrange
            let responses = build_mint_responses(pairing, Default::default());
            let first_messages =
                build_mint_second_group_first_messages(pairing, Default::default());
            let wire: DeliveryProofWireComponents<P::Scalar, P::G2> =
                build_delivery_proof_wire_components(
                    pairing,
                    DeliveryProofWireComponentsOverrides {
                        relation: Some(DeliveryRelation::Mint),
                        verifier_form: Some(VerifierGroupArithmetic::BothGroups),
                        responses: Some(vec![
                            responses.alpha,
                            responses.r,
                            responses.rho,
                            responses.sigma,
                        ]),
                        second_group_first_messages: Some(vec![
                            first_messages.hpub,
                            first_messages.d1,
                            first_messages.d2,
                        ]),
                        ..Default::default()
                    },
                );

            // Act
            let result: Result<
                DeliveryProofComponents<P::Scalar, P::G2>,
                DeliveryProofShapeErrorReturn,
            > = DeliveryProofComponents::try_from(wire);

            // Assert
            assert_eq!(
                result.err(),
                Some(
                    DeliveryProofShapeErrorReturn::SecondGroupFirstMessageCount {
                        expected: 0,
                        actual: 3
                    }
                )
            );
        }
    }

    let created = create_pairing(
        &build_create_pairing_deps(
            Consumer,
            lookup_pairing_declaration,
            admit_pairing_composition,
            build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
            Default::default(),
        ),
        build_create_pairing_params(Default::default()),
        CreatePairingPayload,
    );

    assert!(created.is_ok());
}

/// Contract: wire conversion, first-message count refused: the response count
///   matches and the first-group-only form expects three →
///   `Err(DeliveryProofShapeErrorReturn::SecondGroupFirstMessageCount
///   { expected, actual })`.
/// Arrange: the wire with `relation` `Transfer`, `verifier_form`
///   `FirstGroupOnly`, the transfer responses, and no first messages.
/// Act:     `DeliveryProofComponents::try_from(wire)` inside the consumer's
///   method.
/// Assert:  in place, the whole error equals
///   `SecondGroupFirstMessageCount { expected: 3, actual: 0 }` by `assert_eq!`;
///   outside, the factory result `is_ok()`.
/// Collaborators: the pairing family's mock concrete through `create_pairing`
///   under the default params.
#[test]
fn wire_components_refuse_missing_first_messages_in_the_first_group_only_form() {
    struct Consumer;

    impl IPairingConsumer for Consumer {
        type Output = ();

        fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
            &self,
            _params: ConsumePairingParams,
            payload: ConsumePairingPayload<P>,
        ) -> Self::Output {
            let pairing = &payload.adapter;

            // Arrange
            let responses = build_transfer_responses(pairing, Default::default());
            let wire: DeliveryProofWireComponents<P::Scalar, P::G2> =
                build_delivery_proof_wire_components(
                    pairing,
                    DeliveryProofWireComponentsOverrides {
                        relation: Some(DeliveryRelation::Transfer),
                        verifier_form: Some(VerifierGroupArithmetic::FirstGroupOnly),
                        responses: Some(vec![
                            responses.x,
                            responses.y,
                            responses.s,
                            responses.rho,
                            responses.sigma,
                        ]),
                        second_group_first_messages: Some(Vec::new()),
                        ..Default::default()
                    },
                );

            // Act
            let result: Result<
                DeliveryProofComponents<P::Scalar, P::G2>,
                DeliveryProofShapeErrorReturn,
            > = DeliveryProofComponents::try_from(wire);

            // Assert
            assert_eq!(
                result.err(),
                Some(
                    DeliveryProofShapeErrorReturn::SecondGroupFirstMessageCount {
                        expected: 3,
                        actual: 0
                    }
                )
            );
        }
    }

    let created = create_pairing(
        &build_create_pairing_deps(
            Consumer,
            lookup_pairing_declaration,
            admit_pairing_composition,
            build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
            Default::default(),
        ),
        build_create_pairing_params(Default::default()),
        CreatePairingPayload,
    );

    assert!(created.is_ok());
}

/// Contract: wire conversion, ordering: the response count is checked before
///   the first-message count → `Err(DeliveryProofShapeErrorReturn::
///   ResponseCount { expected, actual })`.
/// Arrange: the wire with `relation` `Mint`, `verifier_form` `BothGroups`, one
///   scalar fewer than the mint responses, and the three first messages the
///   form does not carry.
/// Act:     `DeliveryProofComponents::try_from(wire)` inside the consumer's
///   method.
/// Assert:  in place, the whole error equals `ResponseCount { expected: 4,
///   actual: 3 }` by `assert_eq!`; outside, the factory result `is_ok()`.
/// Collaborators: the pairing family's mock concrete through `create_pairing`
///   under the default params.
#[test]
fn wire_components_check_the_response_count_before_the_first_message_count() {
    struct Consumer;

    impl IPairingConsumer for Consumer {
        type Output = ();

        fn consume_pairing<P: IPairingArithmetic + IPairingReference>(
            &self,
            _params: ConsumePairingParams,
            payload: ConsumePairingPayload<P>,
        ) -> Self::Output {
            let pairing = &payload.adapter;

            // Arrange
            let responses = build_mint_responses(pairing, Default::default());
            let first_messages =
                build_mint_second_group_first_messages(pairing, Default::default());
            let wire: DeliveryProofWireComponents<P::Scalar, P::G2> =
                build_delivery_proof_wire_components(
                    pairing,
                    DeliveryProofWireComponentsOverrides {
                        relation: Some(DeliveryRelation::Mint),
                        verifier_form: Some(VerifierGroupArithmetic::BothGroups),
                        responses: Some(vec![responses.alpha, responses.r, responses.rho]),
                        second_group_first_messages: Some(vec![
                            first_messages.hpub,
                            first_messages.d1,
                            first_messages.d2,
                        ]),
                        ..Default::default()
                    },
                );

            // Act
            let result: Result<
                DeliveryProofComponents<P::Scalar, P::G2>,
                DeliveryProofShapeErrorReturn,
            > = DeliveryProofComponents::try_from(wire);

            // Assert
            assert_eq!(
                result.err(),
                Some(DeliveryProofShapeErrorReturn::ResponseCount {
                    expected: 4,
                    actual: 3
                })
            );
        }
    }

    let created = create_pairing(
        &build_create_pairing_deps(
            Consumer,
            lookup_pairing_declaration,
            admit_pairing_composition,
            build_admit_pairing_composition_deps(lookup_pairing_declaration, Default::default()),
            Default::default(),
        ),
        build_create_pairing_params(Default::default()),
        CreatePairingPayload,
    );

    assert!(created.is_ok());
}

/// Contract: admitted: the composition admission succeeds, the declaration
///   lookup returns the concrete's declaration, and `try_new` returns
///   `Ok(adapter)` → the consumer is called once with the adapter and
///   declaration and the subject returns
///   `Ok(CreateDeliveryProofSuccessReturn { output })` holding the
///   consumer's output.
/// Arrange: params from `build_create_delivery_proof_params` overridden to
///   `concrete` `DeliveryProofConcrete::SchnorrFs`, `statement_version` at
///   the default; the injected `LookupProofDeclarationFn` returns a
///   declaration with `concrete` `DeliveryProofConcrete::SchnorrFs` and
///   `adapter_version` 17, its other fields at the defaults its overrides
///   list; the admission handle at `mock_admit_proof_composition`.
/// Act:     `create_delivery_proof`, called in the case consumer's method.
/// Assert:  `assert_eq!` on the whole `Ok(CreateDeliveryProofSuccessReturn {
///   output })`, `output` the `DeliveryProofDeclaration`
///   `MockIDeliveryProofConsumer` returned through `payload.declaration`,
///   equal to the declaration the injected lookup supplied.
/// Collaborators: every family's mock concrete, reached through
///   `run_create_delivery_proof_case` at the defaults of
///   `build_create_delivery_proof_case_params` and named nowhere;
///   `MockIDeliveryProofConsumer` in the deps.
#[test]
fn create_delivery_proof_returns_the_consumers_output_for_the_schnorr_fs_selection() {
    struct CaseConsumer;

    impl ICreateDeliveryProofCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofDeclaration>;

        fn consume_create_delivery_proof_case<
            P: IPairingArithmetic,
            E: IEncoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        >(
            &self,
            _params: CreateDeliveryProofCaseConsumeParams,
            payload: CreateDeliveryProofCaseConsumePayload<'_, P, E, F, K, A>,
        ) -> Self::Output {
            fn supply_the_schnorr_fs_declaration(
                _deps: &LookupProofDeclarationDeps,
                _params: LookupProofDeclarationParams,
                _payload: LookupProofDeclarationPayload,
            ) -> LookupProofDeclarationReturn {
                Ok(LookupProofDeclarationSuccessReturn {
                    declaration: build_delivery_proof_declaration(
                        DeliveryProofDeclarationOverrides {
                            concrete: Some(DeliveryProofConcrete::SchnorrFs),
                            adapter_version: Some(17),
                            ..Default::default()
                        },
                    ),
                })
            }

            // Act
            create_delivery_proof::<P, E, F, MockIDeliveryProofConsumer>(
                &build_create_delivery_proof_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    MockIDeliveryProofConsumer,
                    CreateDeliveryProofDepsOverrides {
                        lookup_proof_declaration: Some(supply_the_schnorr_fs_declaration),
                        ..Default::default()
                    },
                ),
                build_create_delivery_proof_params(CreateDeliveryProofParamsOverrides {
                    concrete: Some(DeliveryProofConcrete::SchnorrFs),
                    ..Default::default()
                }),
                build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                    envelope_declaration: Some(payload.envelope_declaration),
                    pairing_declaration: Some(payload.pairing_declaration),
                }),
            )
        }
    }

    let result = run_create_delivery_proof_case(
        &build_create_delivery_proof_case_deps(CaseConsumer, Default::default()),
        build_create_delivery_proof_case_params(Default::default()),
        build_create_delivery_proof_case_payload(Default::default()),
    )
    .expect("the default selections construct");

    // Assert
    assert_eq!(
        result.output,
        Ok(CreateDeliveryProofSuccessReturn {
            output: build_delivery_proof_declaration(DeliveryProofDeclarationOverrides {
                concrete: Some(DeliveryProofConcrete::SchnorrFs),
                adapter_version: Some(17),
                ..Default::default()
            }),
        })
    );
}
// create_delivery_proof_returns_the_consumers_output_for_the_schnorr_fs_selection

/// Contract: composition refused: the injected admission returns
///   `Err(error)` → `Err(CreateDeliveryProofErrorReturn::Composition(error))`,
///   the refusal carried unchanged in the factory's `Composition` variant.
/// Arrange: params at the defaults; the admission handle a production-typed
///   `AdmitProofCompositionFn` declared inside the block, returning
///   `Err(AdmitProofCompositionErrorReturn::Incompatible(
///   AdmitProofCompositionIncompatible::StatementVersion { concrete:
///   DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure),
///   supported: &[], required: DELIVERY_STATEMENT_VERSION_ONE }))`; the lookup
///   handle at `mock_lookup_proof_declaration` and the consumer
///   `MockIDeliveryProofConsumer`.
/// Act:     `create_delivery_proof`, called in the case consumer's method.
/// Assert:  `assert_eq!` on the whole `Err(CreateDeliveryProofErrorReturn::
///   Composition(...))` with the independently stated refusal, so a factory
///   that discards the refusal, converts it, or continues to the consumer's
///   `Ok` fails.
/// Collaborators: every family's mock concrete, reached through
///   `run_create_delivery_proof_case` at the defaults of
///   `build_create_delivery_proof_case_params` and named nowhere;
///   `MockIDeliveryProofConsumer` in the deps.
#[test]
fn a_composition_refusal_is_carried_whole_before_lookup_construction_or_consumer() {
    struct CaseConsumer;

    impl ICreateDeliveryProofCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofDeclaration>;

        fn consume_create_delivery_proof_case<
            P: IPairingArithmetic,
            E: IEncoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        >(
            &self,
            _params: CreateDeliveryProofCaseConsumeParams,
            payload: CreateDeliveryProofCaseConsumePayload<'_, P, E, F, K, A>,
        ) -> Self::Output {
            fn refuse_the_composition(
                _deps: &AdmitProofCompositionDeps,
                _params: AdmitProofCompositionParams,
                _payload: AdmitProofCompositionPayload,
            ) -> AdmitProofCompositionReturn {
                Err(AdmitProofCompositionErrorReturn::Incompatible(
                    AdmitProofCompositionIncompatible::StatementVersion {
                        concrete: DeliveryProofConcrete::Mock(
                            MockIDeliveryProofAdapterFailureMode::NoFailure,
                        ),
                        supported: &[],
                        required: DELIVERY_STATEMENT_VERSION_ONE,
                    },
                ))
            }

            // Act
            create_delivery_proof::<P, E, F, MockIDeliveryProofConsumer>(
                &build_create_delivery_proof_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    MockIDeliveryProofConsumer,
                    CreateDeliveryProofDepsOverrides {
                        admit_proof_composition: Some(refuse_the_composition),
                        ..Default::default()
                    },
                ),
                build_create_delivery_proof_params(Default::default()),
                build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                    envelope_declaration: Some(payload.envelope_declaration),
                    pairing_declaration: Some(payload.pairing_declaration),
                }),
            )
        }
    }

    let result = run_create_delivery_proof_case(
        &build_create_delivery_proof_case_deps(CaseConsumer, Default::default()),
        build_create_delivery_proof_case_params(Default::default()),
        build_create_delivery_proof_case_payload(Default::default()),
    )
    .expect("the default selections construct");

    // Assert
    assert_eq!(
        result.output,
        Err(CreateDeliveryProofErrorReturn::Composition(
            AdmitProofCompositionErrorReturn::Incompatible(
                AdmitProofCompositionIncompatible::StatementVersion {
                    concrete: DeliveryProofConcrete::Mock(
                        MockIDeliveryProofAdapterFailureMode::NoFailure
                    ),
                    supported: &[],
                    required: DELIVERY_STATEMENT_VERSION_ONE,
                }
            )
        ))
    );
}
// a_composition_refusal_is_carried_whole_before_lookup_construction_or_consumer

/// Contract: mock selection, admitted: the composition admission succeeds
///   and the declaration lookup returns the mock concrete's declaration →
///   the consumer is called once with the mock concrete and declaration and
///   the subject returns `Ok(CreateDeliveryProofSuccessReturn { output })`
///   holding the consumer's output.
/// Arrange: params from `build_create_delivery_proof_params` at the
///   defaults, which select the mock concrete under `NoFailure` at the
///   required version; the injected `LookupProofDeclarationFn` returns a
///   declaration with `concrete`
///   `DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure)`
///   and `adapter_version` 17, its other fields at the defaults its
///   overrides list; the admission handle at `mock_admit_proof_composition`.
/// Act:     `create_delivery_proof`, called in the case consumer's method.
/// Assert:  `assert_eq!` on the whole `Ok(CreateDeliveryProofSuccessReturn {
///   output })`, `output` the `DeliveryProofDeclaration`
///   `MockIDeliveryProofConsumer` returned through `payload.declaration`,
///   equal to the declaration the injected lookup supplied.
/// Collaborators: every family's mock concrete, reached through
///   `run_create_delivery_proof_case` at the defaults of
///   `build_create_delivery_proof_case_params` and named nowhere;
///   `MockIDeliveryProofConsumer` in the deps.
#[test]
fn create_delivery_proof_returns_the_consumers_output_for_the_mock_selection() {
    struct CaseConsumer;

    impl ICreateDeliveryProofCaseConsumer for CaseConsumer {
        type Output = CreateDeliveryProofReturn<DeliveryProofDeclaration>;

        fn consume_create_delivery_proof_case<
            P: IPairingArithmetic,
            E: IEncoderAdapter,
            F: IChainForms,
            K: ICredentialKemAdapter<Pairing = P>,
            A: IKeyAgreementAdapter<Pairing = P>,
        >(
            &self,
            _params: CreateDeliveryProofCaseConsumeParams,
            payload: CreateDeliveryProofCaseConsumePayload<'_, P, E, F, K, A>,
        ) -> Self::Output {
            fn supply_the_mock_declaration(
                _deps: &LookupProofDeclarationDeps,
                _params: LookupProofDeclarationParams,
                _payload: LookupProofDeclarationPayload,
            ) -> LookupProofDeclarationReturn {
                Ok(LookupProofDeclarationSuccessReturn {
                    declaration: build_delivery_proof_declaration(
                        DeliveryProofDeclarationOverrides {
                            concrete: Some(DeliveryProofConcrete::Mock(
                                MockIDeliveryProofAdapterFailureMode::NoFailure,
                            )),
                            adapter_version: Some(17),
                            ..Default::default()
                        },
                    ),
                })
            }

            // Act
            create_delivery_proof::<P, E, F, MockIDeliveryProofConsumer>(
                &build_create_delivery_proof_deps(
                    payload.pairing,
                    payload.hash_to_scalar,
                    payload.encoder,
                    payload.random,
                    MockIDeliveryProofConsumer,
                    CreateDeliveryProofDepsOverrides {
                        lookup_proof_declaration: Some(supply_the_mock_declaration),
                        ..Default::default()
                    },
                ),
                build_create_delivery_proof_params(Default::default()),
                build_create_delivery_proof_payload(CreateDeliveryProofPayloadOverrides {
                    envelope_declaration: Some(payload.envelope_declaration),
                    pairing_declaration: Some(payload.pairing_declaration),
                }),
            )
        }
    }

    let result = run_create_delivery_proof_case(
        &build_create_delivery_proof_case_deps(CaseConsumer, Default::default()),
        build_create_delivery_proof_case_params(Default::default()),
        build_create_delivery_proof_case_payload(Default::default()),
    )
    .expect("the default selections construct");

    // Assert
    assert_eq!(
        result.output,
        Ok(CreateDeliveryProofSuccessReturn {
            output: build_delivery_proof_declaration(DeliveryProofDeclarationOverrides {
                concrete: Some(DeliveryProofConcrete::Mock(
                    MockIDeliveryProofAdapterFailureMode::NoFailure
                )),
                adapter_version: Some(17),
                ..Default::default()
            }),
        })
    );
}
// create_delivery_proof_returns_the_consumers_output_for_the_mock_selection
