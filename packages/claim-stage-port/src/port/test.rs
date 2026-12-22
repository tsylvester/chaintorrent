//! Unit tests for bounds constants, [`ClaimStageObservationKind`], [`ClaimStagePortValidationError`] `Display`/`Error::source`, and [`IClaimStagePort`] `dyn`-compatibility and `Send`-future dispatch in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::future::Future;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, build_observed_settlement_outcome,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, MAX_LOCATORS_PER_SWARM_OBJECT,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::{MerkleObjectRole, PlaintextRootDisclosureMode};
use protocol_products::swarm_locators::SwarmLocatorScope;

use crate::declaration::{
    ClaimStageInputSlot, ClaimStageOperation, IssuanceHandoverPolicy,
    MAX_LIVE_PARAMETER_SETS_PER_ASSET, ParameterSetLifecycleAction, SidecarMutationPolicy,
};
use crate::error::{
    ClaimStageDisposition, ClaimStageError, ClaimStagePreEffectRefusalDetail,
    ClaimStagePreEffectRefusalParams, ClaimStageSlot, MAX_RECOVERED_PIECE_GROUP_KEYS,
};

use super::interface::{
    ClaimStageCallFuture, ClaimStageObservationFuture, ClaimStageObservationKind,
    ClaimStageObservationParams, ClaimStageObservationPayload, ClaimStageOutput, ClaimStagePayload,
    ClaimStagePortParams, ClaimStagePortValidationError, ClaimStageSettlementObservation,
    IClaimStagePort, MAX_SIDECAR_ENTRIES_PER_BUNDLE, MAX_SUCCESSOR_SIDECAR_LOCATORS,
};
use super::mock::{
    build_claim_stage_observation_params, build_claim_stage_observation_payload,
    build_claim_stage_payload, build_claim_stage_port_params, build_retired_parameter_set_output,
};

struct DispatchStubPort {
    return_error_on_invoke: bool,
}

impl IClaimStagePort for DispatchStubPort {
    fn invoke<'a>(
        &'a self,
        _params: ClaimStagePortParams,
        payload: ClaimStagePayload,
    ) -> ClaimStageCallFuture<'a> {
        let return_error = self.return_error_on_invoke;
        Box::pin(async move {
            if return_error {
                Err(ClaimStageError::pre_effect_refusal(
                    ClaimStagePreEffectRefusalParams {
                        detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                            operation: ClaimStageOperation::ClaimEscrow,
                            expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
                        },
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    },
                ))
            } else {
                Ok(ClaimStageOutput::RetireParameterSet(Box::new(
                    build_retired_parameter_set_output(Default::default()),
                )))
            }
        })
    }

    fn observe_settlement<'a>(
        &'a self,
        _params: ClaimStageObservationParams,
        _payload: ClaimStageObservationPayload,
    ) -> ClaimStageObservationFuture<'a> {
        Box::pin(async { Ok(ClaimStageSettlementObservation::Unrecorded) })
    }
}

fn assert_send_future<F: Future + Send>(future: F) -> F {
    future
}

/// Covers: PC-05, CD-06, LC-09, X33, BRANCH-OBSERVATION-KIND-ORDER-AND-PROJECTIONS, BRANCH-OBSERVATION-KIND-ADMIT-NAME, BRANCH-OBSERVATION-KIND-REFUSE-UNKNOWN-NAME, BRANCH-OBSERVATION-KIND-ADMIT-WIRE-CODE, BRANCH-OBSERVATION-KIND-REFUSE-INVALID-WIRE-CODE
/// Contract: bounds constants match protocol limits, ClaimStageObservationKind::ALL is ordered in strictly ascending Ord and 1..=3 wire_code order, try_from_name/try_from_wire_code round-trip and fail closed on unknown/zero values, and ClaimStageSettlementObservation::kind maps all three arms.
/// Arrange: ClaimStageObservationKind::ALL, expected spellings, three ClaimStageSettlementObservation variants, and invalid name/wire-code inputs.
/// Act: verify bounds constants, ordering, name/wire-code round-trips, invalid admissions, and ClaimStageSettlementObservation::kind across all arms.
/// Assert: bounds match 1_024 and 256, ALL matches BTreeSet order and 1..=3 codes, admissions succeed on valid inputs and return exact errors on invalid inputs, and observation kinds match every arm.
#[test]
fn observation_kind_ordering_admission_projections_and_bounds_match_contract() {
    // Arrange
    let all = ClaimStageObservationKind::ALL;
    let expected_names = ["unrecorded", "settled_output", "refused_outcome"];
    let unrecorded = ClaimStageSettlementObservation::Unrecorded;
    let settled = ClaimStageSettlementObservation::SettledOutput(Box::new(
        ClaimStageOutput::RetireParameterSet(Box::new(build_retired_parameter_set_output(
            Default::default(),
        ))),
    ));
    let refused = ClaimStageSettlementObservation::RefusedOutcome(
        build_observed_settlement_outcome(Default::default()),
    );

    // Act
    let ordered: Vec<ClaimStageObservationKind> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let bad_name = ClaimStageObservationKind::try_from_name("unknown_kind");
    let bad_name_try = ClaimStageObservationKind::try_from("unknown_kind");
    let zero_code = ClaimStageObservationKind::try_from_wire_code(0_u8);
    let zero_code_try = ClaimStageObservationKind::try_from(0_u8);
    let high_code = ClaimStageObservationKind::try_from_wire_code(4_u8);

    // Assert
    assert_eq!(
        MAX_SIDECAR_ENTRIES_PER_BUNDLE,
        MAX_RECOVERED_PIECE_GROUP_KEYS
    );
    assert_eq!(MAX_SIDECAR_ENTRIES_PER_BUNDLE, 1_024_usize);
    assert_eq!(
        MAX_SUCCESSOR_SIDECAR_LOCATORS,
        usize::from(MAX_LIVE_PARAMETER_SETS_PER_ASSET) * MAX_LOCATORS_PER_SWARM_OBJECT
    );
    assert_eq!(MAX_SUCCESSOR_SIDECAR_LOCATORS, 256_usize);
    assert_eq!(ordered.as_slice(), &all);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for (index, (&kind, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
        let code = u8::try_from(index + 1).expect("fits in u8");
        assert_eq!(kind.name(), expected_name);
        assert_eq!(kind.wire_code(), code);
        assert_eq!(
            ClaimStageObservationKind::try_from_name(expected_name),
            Ok(kind)
        );
        assert_eq!(ClaimStageObservationKind::try_from(expected_name), Ok(kind));
        assert_eq!(
            ClaimStageObservationKind::try_from_wire_code(code),
            Ok(kind)
        );
        assert_eq!(ClaimStageObservationKind::try_from(code), Ok(kind));
    }
    assert_eq!(
        bad_name,
        Err(
            ClaimStagePortValidationError::UnrecognizedObservationKindName {
                unrecognized_name: "unknown_kind".to_owned(),
            }
        )
    );
    assert_eq!(bad_name_try, bad_name);
    assert_eq!(
        zero_code,
        Err(ClaimStagePortValidationError::InvalidObservationKindWireCode { wire_code: 0_u8 })
    );
    assert_eq!(zero_code_try, zero_code);
    assert_eq!(
        high_code,
        Err(ClaimStagePortValidationError::InvalidObservationKindWireCode { wire_code: 4_u8 })
    );
    assert_eq!(unrecorded.kind(), ClaimStageObservationKind::Unrecorded);
    assert_eq!(settled.kind(), ClaimStageObservationKind::SettledOutput);
    assert_eq!(refused.kind(), ClaimStageObservationKind::RefusedOutcome);
} // observation_kind_ordering_admission_projections_and_bounds_match_contract

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: every ClaimStagePortValidationError variant formats non-empty secret-free Display text naming closed identifiers/bounds and returns None from std::error::Error::source.
/// Arrange: table covering all 34 variants of ClaimStagePortValidationError.
/// Act: format each variant via Display and query Error::source.
/// Assert: every variant produces non-empty Display text containing its expected identifier/numeric marker and source() == None.
#[test]
fn port_validation_error_display_covers_all_variants_and_returns_none_source() {
    // Arrange
    let cases: Vec<(ClaimStagePortValidationError, &str)> = vec![
        (
            ClaimStagePortValidationError::UnrecognizedObservationKindName {
                unrecognized_name: "bogus_obs".to_owned(),
            },
            "bogus_obs",
        ),
        (
            ClaimStagePortValidationError::InvalidObservationKindWireCode { wire_code: 9 },
            "9",
        ),
        (
            ClaimStagePortValidationError::ZeroVerifierKeyId,
            "verifier_key_id",
        ),
        (
            ClaimStagePortValidationError::DisallowedVerifierKeyScheme {
                form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                scheme_id: SignatureSchemeId::Ed25519,
            },
            SignatureSchemeId::Ed25519.name(),
        ),
        (
            ClaimStagePortValidationError::InvalidVerifierKeyValidityWindow {
                valid_from_unix_seconds: 100,
                valid_until_unix_seconds: 50,
            },
            "100",
        ),
        (
            ClaimStagePortValidationError::PrincipalNamespaceMismatch {
                caip2_namespace: Caip2ChainNamespace::ChainPq,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            Caip2ChainNamespace::ChainPq.name(),
        ),
        (
            ClaimStagePortValidationError::MissingVoucherSpendKey,
            "voucher_spend",
        ),
        (
            ClaimStagePortValidationError::UnexpectedVoucherSpendKey {
                operation: ClaimStageOperation::AddSidecar,
            },
            ClaimStageOperation::AddSidecar.name(),
        ),
        (
            ClaimStagePortValidationError::InvalidSidecarRootRole {
                actual_role: MerkleObjectRole::Ciphertext,
            },
            MerkleObjectRole::Ciphertext.name(),
        ),
        (
            ClaimStagePortValidationError::LocatorCountOutOfBounds {
                min_count: 1,
                max_count: 8,
                actual_count: 0,
            },
            "8",
        ),
        (
            ClaimStagePortValidationError::InvalidLocatorScope {
                expected_scope: SwarmLocatorScope::DeploymentSidecar,
                actual_scope: SwarmLocatorScope::RootOnly,
            },
            SwarmLocatorScope::RootOnly.name(),
        ),
        (
            ClaimStagePortValidationError::MixedSwarmLocatorForms,
            "locator",
        ),
        (
            ClaimStagePortValidationError::DuplicateSwarmLocator,
            "duplicate",
        ),
        (
            ClaimStagePortValidationError::SidecarEntryCountOutOfBounds {
                min_count: 1,
                max_count: 1_024,
                actual_count: 0,
            },
            "1024",
        ),
        (
            ClaimStagePortValidationError::MixedSidecarEntryForms,
            "sidecar",
        ),
        (
            ClaimStagePortValidationError::HashCardDisclosureDisallowed {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            },
            PlaintextRootDisclosureMode::Keyed.name(),
        ),
        (
            ClaimStagePortValidationError::ZeroSettlementTimestamp,
            "settled_at_unix_millis",
        ),
        (
            ClaimStagePortValidationError::ClaimedDeploymentCountOutOfBounds {
                min_count: 1,
                max_count: 1_024,
                actual_count: 0,
            },
            "1024",
        ),
        (
            ClaimStagePortValidationError::DuplicateClaimedDeploymentId,
            "duplicate",
        ),
        (
            ClaimStagePortValidationError::InvalidClaimSetRootRole {
                actual_role: MerkleObjectRole::Sidecar,
            },
            MerkleObjectRole::Sidecar.name(),
        ),
        (
            ClaimStagePortValidationError::LiveParameterSetCountOutOfBounds {
                actual_count: 1,
                min_count: 2,
                max_count: 32,
            },
            "32",
        ),
        (
            ClaimStagePortValidationError::InvalidHandoverAcceptancePolicy {
                actual_policy: IssuanceHandoverPolicy::None,
            },
            IssuanceHandoverPolicy::None.name(),
        ),
        (
            ClaimStagePortValidationError::InvalidHandoverAcceptanceCustodyMode {
                actual_mode: OutputSlotCustodyMode::PublicMultiUse,
            },
            OutputSlotCustodyMode::PublicMultiUse.name(),
        ),
        (
            ClaimStagePortValidationError::StatementProofMismatch,
            "statement",
        ),
        (ClaimStagePortValidationError::EnvelopeMismatch, "envelope"),
        (
            ClaimStagePortValidationError::InvalidAddedSidecarMutationPolicy {
                actual_policy: SidecarMutationPolicy::Unchanged,
            },
            SidecarMutationPolicy::Unchanged.name(),
        ),
        (
            ClaimStagePortValidationError::InvalidPlaintextRootRole {
                actual_role: MerkleObjectRole::Sidecar,
            },
            MerkleObjectRole::Sidecar.name(),
        ),
        (
            ClaimStagePortValidationError::InvalidCiphertextRootRole {
                actual_role: MerkleObjectRole::Sidecar,
            },
            MerkleObjectRole::Sidecar.name(),
        ),
        (
            ClaimStagePortValidationError::CoveredParameterSetCountOutOfBounds {
                min_count: 2,
                max_count: 32,
                actual_count: 1,
            },
            "32",
        ),
        (
            ClaimStagePortValidationError::DuplicateCoveredParameterSetDigest,
            "duplicate",
        ),
        (
            ClaimStagePortValidationError::InvalidReplacementDeliveryPurpose {
                actual_purpose: DeliveryPurpose::Mint,
            },
            DeliveryPurpose::Mint.name(),
        ),
        (
            ClaimStagePortValidationError::InvalidReplacementIntervalForm {
                actual_form: IntervalIndexFormDescriptor::GenesisZero,
            },
            IntervalIndexFormDescriptor::GenesisZero.name(),
        ),
        (
            ClaimStagePortValidationError::InvalidRetirementLifecycleAction {
                actual_action: ParameterSetLifecycleAction::PreserveLive,
            },
            ParameterSetLifecycleAction::PreserveLive.name(),
        ),
        (
            ClaimStagePortValidationError::NonZeroRemainingLiveEntitlements {
                remaining_live_entitlement_count: 5,
            },
            "5",
        ),
    ];

    // Act
    let results: Vec<(String, bool)> = cases
        .iter()
        .map(|(err, _)| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for ((_, expected_needle), (rendered, source_is_none)) in cases.iter().zip(results.iter()) {
        assert!(!rendered.is_empty());
        assert!(
            rendered.contains(expected_needle),
            "expected `{expected_needle}` in `{rendered}`"
        );
        assert!(*source_is_none);
    }
} // port_validation_error_display_covers_all_variants_and_returns_none_source

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-PORT-TRAIT-DYN-SEND-DISPATCH
/// Contract: IClaimStagePort is dyn-compatible across &dyn IClaimStagePort and Box<dyn IClaimStagePort> and returns Send futures resolving directly to ClaimStageOutput, ClaimStageSettlementObservation, or ClaimStageError with unconsumed input recovery.
/// Arrange: two DispatchStubPort instances (one returning Ok output, one returning Err with recovered single-use inputs) coerced to Box<dyn IClaimStagePort> and &dyn IClaimStagePort.
/// Act: invoke both invoke and observe_settlement through dynamic trait dispatch and poll the Send futures to completion.
/// Assert: Ok path returns RetireParameterSet output, Err path matches the whole expected ClaimStageError with source() == None and exact recovered single-use inputs, and observe_settlement returns Unrecorded.
#[test]
fn port_trait_dispatches_dynamically_across_send_futures() {
    // Arrange
    let ok_port: Box<dyn IClaimStagePort> = Box::new(DispatchStubPort {
        return_error_on_invoke: false,
    });
    let err_stub = DispatchStubPort {
        return_error_on_invoke: true,
    };
    let err_port: &dyn IClaimStagePort = &err_stub;
    let expected_invoke_err =
        ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
            detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: ClaimStageOperation::ClaimEscrow,
                expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
            },
            unconsumed_inputs: build_claim_stage_payload(Default::default())
                .into_unconsumed_inputs(),
        });
    let expected_invoke_unconsumed =
        build_claim_stage_payload(Default::default()).into_unconsumed_inputs();
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    // Act
    let mut ok_fut = assert_send_future(ok_port.invoke(
        build_claim_stage_port_params(Default::default()),
        build_claim_stage_payload(Default::default()),
    ));
    let ok_poll = ok_fut.as_mut().poll(&mut cx);

    let mut err_fut = assert_send_future(err_port.invoke(
        build_claim_stage_port_params(Default::default()),
        build_claim_stage_payload(Default::default()),
    ));
    let err_poll = err_fut.as_mut().poll(&mut cx);

    let mut obs_fut = assert_send_future(ok_port.observe_settlement(
        build_claim_stage_observation_params(Default::default()),
        build_claim_stage_observation_payload(Default::default()),
    ));
    let obs_poll = obs_fut.as_mut().poll(&mut cx);

    // Assert
    match ok_poll {
        Poll::Ready(Ok(output)) => {
            assert_eq!(output.operation(), ClaimStageOperation::RetireParameterSet);
        }
        Poll::Ready(Err(err)) => panic!("expected Ok(RetireParameterSet), got Err({err:?})"),
        Poll::Pending => panic!("expected Ready(Ok(RetireParameterSet)), got Pending"),
    }
    match err_poll {
        Poll::Ready(Err(error)) => {
            assert_eq!(error, expected_invoke_err);
            assert_eq!(error.disposition(), ClaimStageDisposition::ValueRefusal);
            assert!(error.source().is_none());
            assert!(error.has_unconsumed_inputs());
            assert_eq!(error.into_unconsumed_inputs(), expected_invoke_unconsumed);
        }
        Poll::Ready(Ok(output)) => panic!("expected Err(ValueRefusal), got Ok({output:?})"),
        Poll::Pending => panic!("expected Ready(Err(ValueRefusal)), got Pending"),
    }
    match obs_poll {
        Poll::Ready(Ok(observation)) => {
            assert_eq!(observation.kind(), ClaimStageObservationKind::Unrecorded);
        }
        Poll::Ready(Err(err)) => panic!("expected Ok(Unrecorded), got Err({err:?})"),
        Poll::Pending => panic!("expected Ready(Ok(Unrecorded)), got Pending"),
    }
} // port_trait_dispatches_dynamically_across_send_futures
