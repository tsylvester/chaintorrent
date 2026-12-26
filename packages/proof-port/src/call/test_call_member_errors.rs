//! Unit tests for `call_delivery_proof` opaque member-error propagation and pre-effect single-use input recovery across all `DeliveryProofDisposition` arms.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use crate::declaration::{DeliveryProofIdentifier, DeliveryProofOperationKind};
use crate::error::{
    DeliveryProofDisposition, DeliveryProofErrorContextOverrides, DeliveryProofErrorOverrides,
    DeliveryProofFailureEnvelope, DeliveryProofSampleMemberError,
    DeliveryProofSampleMemberErrorOverrides, DeliveryProofUnconsumedInputs,
    build_delivery_proof_error, build_delivery_proof_error_context,
    build_delivery_proof_sample_member_error,
};
use crate::port::{
    IDeliveryProofPort, ProveMintParams, ProveMintPayload, ProveMintPortFuture,
    ProveTransferParams, ProveTransferPayload, ProveTransferPortFuture, VerifyDeliveryParams,
    VerifyDeliveryPayload, VerifyDeliveryPortFuture,
};

use super::mock::block_on_future;
use super::{
    DeliveryProofCallCaseOverrides, DeliveryProofCallDepsOverrides,
    DeliveryProofCallPayloadOverrides, DeliveryProofRegisteredMemberOverrides,
    build_delivery_proof_call_case, build_delivery_proof_call_deps,
    build_delivery_proof_call_payload, build_delivery_proof_registered_member, call_delivery_proof,
};

struct DispositionInjectingPort {
    disposition: DeliveryProofDisposition,
    sequence: u32,
}

impl IDeliveryProofPort for DispositionInjectingPort {
    fn prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        let disposition = self.disposition;
        let sequence = self.sequence;
        Box::pin(async move {
            let source = Box::new(build_delivery_proof_sample_member_error(
                DeliveryProofSampleMemberErrorOverrides {
                    member_identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                    operation: Some(params.plan_params.operation),
                    sample_sequence: Some(sequence),
                },
            ));
            let context = build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
                member_identifier: Some(Some(DeliveryProofIdentifier::Lnp22VeCat5)),
                operation: Some(Some(params.plan_params.operation)),
                purpose: Some(Some(params.plan_params.purpose)),
                verifier_form: Some(Some(params.plan_params.verifier_form)),
            });
            let envelope = match disposition {
                DeliveryProofDisposition::ValueRefusal => {
                    DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                        source,
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    }
                }
                DeliveryProofDisposition::PreEffectFailure => {
                    DeliveryProofFailureEnvelope::PreEffectWithMember {
                        source,
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    }
                }
                DeliveryProofDisposition::SettledPostEffectFailure => {
                    DeliveryProofFailureEnvelope::SettledPostEffectWithMember { source }
                }
                DeliveryProofDisposition::AmbiguousInFlightFailure => {
                    DeliveryProofFailureEnvelope::AmbiguousInFlightWithMember { source }
                }
            };
            Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                context: Some(context),
                envelope: Some(envelope),
            }))
        })
    }

    fn prove_transfer<'a>(
        &'a self,
        params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        let sequence = self.sequence;
        Box::pin(async move {
            let source = Box::new(build_delivery_proof_sample_member_error(
                DeliveryProofSampleMemberErrorOverrides {
                    member_identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                    operation: Some(params.plan_params.operation),
                    sample_sequence: Some(sequence),
                },
            ));
            let context = build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
                member_identifier: Some(Some(DeliveryProofIdentifier::Lnp22VeCat5)),
                operation: Some(Some(params.plan_params.operation)),
                purpose: Some(Some(params.plan_params.purpose)),
                verifier_form: Some(Some(params.plan_params.verifier_form)),
            });
            Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                context: Some(context),
                envelope: Some(DeliveryProofFailureEnvelope::PreEffectWithMember {
                    source,
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                }),
            }))
        })
    }

    fn verify<'a>(
        &'a self,
        params: VerifyDeliveryParams,
        _payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        let sequence = self.sequence;
        Box::pin(async move {
            let source = Box::new(build_delivery_proof_sample_member_error(
                DeliveryProofSampleMemberErrorOverrides {
                    member_identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                    operation: Some(params.plan_params.operation),
                    sample_sequence: Some(sequence),
                },
            ));
            let context = build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
                member_identifier: Some(Some(DeliveryProofIdentifier::Lnp22VeCat5)),
                operation: Some(Some(params.plan_params.operation)),
                purpose: Some(Some(params.plan_params.purpose)),
                verifier_form: Some(Some(params.plan_params.verifier_form)),
            });
            Err(build_delivery_proof_error(DeliveryProofErrorOverrides {
                context: Some(context),
                envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                    source,
                    unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
                }),
            }))
        })
    }
}

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CALL-MEMBER-ERROR-PROPAGATED@v3
/// Contract: call_delivery_proof surfaces member errors unchanged across ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure, preserving opaque member sources for typed reference downcasting and move-only single-use input recovery on pre-effect arms.
/// Arrange: four DispositionInjectingPort registries covering all four DeliveryProofDisposition variants with sequence tags 11..=14.
/// Act: invoke call_delivery_proof on ProveMint for each disposition.
/// Assert: each error equals the whole expected outer DeliveryProofError, downcasts by reference to the exact DeliveryProofSampleMemberError, and preserves witness and wrap_coins on pre-effect dispositions while carrying empty unconsumed inputs on post-custody dispositions.
#[test]
fn call_delivery_proof_propagates_member_errors_with_opaque_source_and_recovery_fidelity() {
    // Arrange
    let cases = [
        (DeliveryProofDisposition::ValueRefusal, 11_u32, true),
        (DeliveryProofDisposition::PreEffectFailure, 12_u32, true),
        (
            DeliveryProofDisposition::SettledPostEffectFailure,
            13_u32,
            false,
        ),
        (
            DeliveryProofDisposition::AmbiguousInFlightFailure,
            14_u32,
            false,
        ),
    ];

    for (disposition, sequence, recovers_inputs) in cases {
        let mut members = BTreeMap::new();
        members.insert(
            DeliveryProofIdentifier::Lnp22VeCat5,
            build_delivery_proof_registered_member(
                Box::new(DispositionInjectingPort {
                    disposition,
                    sequence,
                }),
                DeliveryProofRegisteredMemberOverrides::default(),
            ),
        );
        let deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
            members: Some(members),
        });
        let call_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides::default());
        let expected_member =
            build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
                member_identifier: Some(DeliveryProofIdentifier::Lnp22VeCat5),
                operation: Some(DeliveryProofOperationKind::ProveMint),
                sample_sequence: Some(sequence),
            });
        let expected_recovery = if recovers_inputs {
            build_delivery_proof_call_payload(DeliveryProofCallPayloadOverrides::default())
                .into_unconsumed_inputs()
        } else {
            DeliveryProofUnconsumedInputs::none()
        };
        let expected_envelope = match disposition {
            DeliveryProofDisposition::ValueRefusal => {
                DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                    source: Box::new(expected_member.clone()),
                    unconsumed_inputs: build_delivery_proof_call_payload(
                        DeliveryProofCallPayloadOverrides::default(),
                    )
                    .into_unconsumed_inputs(),
                }
            }
            DeliveryProofDisposition::PreEffectFailure => {
                DeliveryProofFailureEnvelope::PreEffectWithMember {
                    source: Box::new(expected_member.clone()),
                    unconsumed_inputs: build_delivery_proof_call_payload(
                        DeliveryProofCallPayloadOverrides::default(),
                    )
                    .into_unconsumed_inputs(),
                }
            }
            DeliveryProofDisposition::SettledPostEffectFailure => {
                DeliveryProofFailureEnvelope::SettledPostEffectWithMember {
                    source: Box::new(expected_member.clone()),
                }
            }
            DeliveryProofDisposition::AmbiguousInFlightFailure => {
                DeliveryProofFailureEnvelope::AmbiguousInFlightWithMember {
                    source: Box::new(expected_member.clone()),
                }
            }
        };
        let expected_outer = build_delivery_proof_error(DeliveryProofErrorOverrides {
            context: Some(call_case.params.error_context()),
            envelope: Some(expected_envelope),
        });

        // Act
        let actual_err = block_on_future(call_delivery_proof(
            &deps,
            call_case.params,
            call_case.payload,
        ))
        .expect_err("member error must propagate unchanged");

        // Assert
        assert_eq!(actual_err, expected_outer);
        assert_eq!(
            actual_err.downcast_member_source::<DeliveryProofSampleMemberError>(),
            Some(&expected_member)
        );
        assert_eq!(actual_err.into_unconsumed_inputs(), expected_recovery);
    }
} // call_delivery_proof_propagates_member_errors_with_opaque_source_and_recovery_fidelity
