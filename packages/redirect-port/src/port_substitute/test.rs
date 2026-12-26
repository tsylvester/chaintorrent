//! Unit test helpers and closed-set identifier/ordering tests for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectConsentInput, RedirectExecutionPayload, RedirectInput,
    RedirectInputOverrides, RedirectInvocationEnvelope, RedirectLoopbackPort,
    RedirectLoopbackPortConstructorParamsOverrides, RedirectOperationKind,
    RedirectPassthroughCountConstructorParamsOverrides, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScope, RedirectScopeFormOverrides, RedirectScopedBinding,
    RedirectScopedBindingForm, RedirectStagePlanParams, RedirectStagePlanParamsOverrides,
    build_redirect_input, build_redirect_loopback_port, build_redirect_passthrough_count,
    build_redirect_scope_form, build_redirect_stage_plan_params,
};

use super::*;

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned: Pin<Box<F>> = Box::pin(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("deterministic in-memory future unexpectedly returned Pending"),
    }
}

pub(super) fn make_execution_key(
    scope_kind: ExecutionIdempotencyScopeKind,
    seed_byte: u8,
) -> ExecutionStageIdempotencyKey {
    build_execution_stage_idempotency_key(ExecutionStageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        correlation_id: Some([seed_byte; 32]),
        stage_identity_digest: Some([seed_byte.wrapping_add(1); 64]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    })
}

pub(super) fn make_presence_nonce(byte: u8, len: usize) -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: len,
        }),
        material: Some(SingleUseMaterial::Public(vec![byte; len])),
    })
}

pub(super) fn make_present_root(
    form: RedirectPresentRootForm,
    fill_byte: u8,
) -> (MerkleRoot, MerkleRootProduct) {
    let mut bytes = [fill_byte; MERKLE_ROOT_BYTE_LENGTH];
    if form.scheme_id() == CommitmentSchemeId::Blake3Bao1k {
        bytes[32..64].fill(0_u8);
    }
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: form.scheme_id(),
        bytes,
    })
    .expect("non-zero root bytes should be valid");
    let view = match form {
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 { .. } => {
            MerkleRootView::PlaintextPublic { root }
        }
        RedirectPresentRootForm::PlaintextKeyed { scheme_id, .. } => {
            MerkleRootView::PlaintextKeyed { scheme_id, root }
        }
    };
    let product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: form.into_merkle_root_form(),
        view,
    })
    .expect("aligned MerkleRootProduct should encode cleanly");
    (root, product)
}

pub(super) fn make_user_plan(
    operation: RedirectOperationKind,
    backup_policy: RedirectBackupPolicy,
) -> RedirectStagePlanParams {
    build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        operation: Some(operation),
        scope: Some(RedirectScope::User),
        backup_policy: Some(backup_policy),
        ..Default::default()
    })
}

pub(super) fn make_user_fresh_payload(
    key: ExecutionStageIdempotencyKey,
    backup_policy: RedirectBackupPolicy,
    consent: RedirectConsentInput,
    prior_snapshot: Option<crate::declaration::RedirectBackupSnapshot>,
) -> RedirectExecutionPayload {
    let scope_form = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        backup_policy: Some(backup_policy),
        ..Default::default()
    });
    let loopback_port: RedirectLoopbackPort =
        build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides::default());
    let input: RedirectInput = build_redirect_input(RedirectInputOverrides {
        scope_form: Some(scope_form),
        scoped_binding: Some(RedirectScopedBinding::User),
        loopback_port: Some(loopback_port),
        consent: Some(consent),
        prior_snapshot: Some(prior_snapshot),
        ..Default::default()
    });
    RedirectExecutionPayload {
        idempotency_key: key,
        envelope: RedirectInvocationEnvelope::Fresh(Box::new(input)),
    }
}

pub(super) fn make_prior_present_baseline(
    form: RedirectPresentRootForm,
    fill_byte: u8,
    passthrough_count: u16,
) -> (MerkleRoot, RedirectPriorConfigBaseline) {
    let (root, product) = make_present_root(form, fill_byte);
    let baseline = RedirectPriorConfigBaseline::PriorPresent {
        prior_root: product,
        preserved_passthrough_count: build_redirect_passthrough_count(
            RedirectPassthroughCountConstructorParamsOverrides {
                count: Some(passthrough_count),
            },
        ),
    };
    (root, baseline)
}

/// Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG
/// Contract: All closed unit identifiers maintain strictly ascending ALL and nonzero u8 tag order, round-trip names and tags via from_name/TryFrom<&str> and from_tag/TryFrom<u8>, refuse unknown names and zero/out-of-range tags, and runner params/reports order deterministically.
/// Arrange: RedirectSubstituteDomain::ALL, RedirectSubstituteState::ALL, RedirectPortContractCheck::ALL, invalid names/tags, and distinct runner param and report structs.
/// Act: verify BTreeSet ordering, TryFrom<&str>, TryFrom<u8>, from_name, from_tag, and lexicographical Ord on RedirectPortContractRunnerParams and RedirectPortContractReport.
/// Assert: ALL matches BTreeSet iteration with tags 1..=N, valid spellings/tags round-trip identically, invalid inputs yield exact RedirectSubstituteAdmissionError variants, and params/reports order lexicographically.
#[test]
fn closed_set_identifiers_order_round_trip_and_refuse_invalid_boundaries() {
    // Arrange
    let params_a =
        build_redirect_port_contract_runner_params(RedirectPortContractRunnerParamsOverrides {
            seed: Some([0x10_u8; 32]),
            sample_count: Some(1),
            initial_unix_millis: Some(1_000),
        });
    let params_b =
        build_redirect_port_contract_runner_params(RedirectPortContractRunnerParamsOverrides {
            seed: Some([0x10_u8; 32]),
            sample_count: Some(2),
            initial_unix_millis: Some(1_000),
        });
    let report_a = build_redirect_port_contract_report(RedirectPortContractReportOverrides {
        verified_case_count: Some(10),
        ..Default::default()
    });
    let report_b = build_redirect_port_contract_report(RedirectPortContractReportOverrides {
        verified_case_count: Some(11),
        ..Default::default()
    });

    // Act
    let domains: Vec<RedirectSubstituteDomain> = RedirectSubstituteDomain::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let states: Vec<RedirectSubstituteState> = RedirectSubstituteState::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let checks: Vec<RedirectPortContractCheck> = RedirectPortContractCheck::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domains.as_slice(), RedirectSubstituteDomain::ALL.as_slice());
    let mut domain_names = BTreeSet::new();
    for (idx, domain) in RedirectSubstituteDomain::ALL.into_iter().enumerate() {
        let expected_tag = u8::try_from(idx + 1).expect("tag fits u8");
        assert_eq!(domain.tag(), expected_tag);
        assert!(domain_names.insert(domain.name()));
        assert_eq!(
            RedirectSubstituteDomain::from_name(domain.name()),
            Ok(domain)
        );
        assert_eq!(
            RedirectSubstituteDomain::try_from(domain.name()),
            Ok(domain)
        );
        assert_eq!(RedirectSubstituteDomain::from_tag(domain.tag()), Ok(domain));
        assert_eq!(RedirectSubstituteDomain::try_from(domain.tag()), Ok(domain));
    }
    assert_eq!(
        RedirectSubstituteDomain::from_name("unknown_domain"),
        Err(RedirectSubstituteAdmissionError::UnrecognizedName {
            domain: RedirectSubstituteDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
    assert_eq!(
        RedirectSubstituteDomain::from_tag(0_u8),
        Err(RedirectSubstituteAdmissionError::OutOfRangeTag {
            domain: RedirectSubstituteDomain::Domain,
            tag: 0_u8,
        })
    );
    assert_eq!(
        RedirectSubstituteDomain::from_tag(4_u8),
        Err(RedirectSubstituteAdmissionError::OutOfRangeTag {
            domain: RedirectSubstituteDomain::Domain,
            tag: 4_u8,
        })
    );

    assert_eq!(states.as_slice(), RedirectSubstituteState::ALL.as_slice());
    let mut state_names = BTreeSet::new();
    for (idx, state) in RedirectSubstituteState::ALL.into_iter().enumerate() {
        let expected_tag = u8::try_from(idx + 1).expect("tag fits u8");
        assert_eq!(state.tag(), expected_tag);
        assert!(state_names.insert(state.name()));
        assert_eq!(RedirectSubstituteState::from_name(state.name()), Ok(state));
        assert_eq!(RedirectSubstituteState::try_from(state.name()), Ok(state));
        assert_eq!(RedirectSubstituteState::from_tag(state.tag()), Ok(state));
        assert_eq!(RedirectSubstituteState::try_from(state.tag()), Ok(state));
    }
    assert_eq!(
        RedirectSubstituteState::try_from("mock_npm"),
        Err(RedirectSubstituteAdmissionError::UnrecognizedName {
            domain: RedirectSubstituteDomain::ServiceState,
            unrecognized_name: "mock_npm".to_owned(),
        })
    );
    assert_eq!(
        RedirectSubstituteState::try_from(9_u8),
        Err(RedirectSubstituteAdmissionError::OutOfRangeTag {
            domain: RedirectSubstituteDomain::ServiceState,
            tag: 9_u8,
        })
    );

    assert_eq!(checks.as_slice(), RedirectPortContractCheck::ALL.as_slice());
    let mut check_names = BTreeSet::new();
    for (idx, check) in RedirectPortContractCheck::ALL.into_iter().enumerate() {
        let expected_tag = u8::try_from(idx + 1).expect("tag fits u8");
        assert_eq!(check.tag(), expected_tag);
        assert!(check_names.insert(check.name()));
        assert_eq!(
            RedirectPortContractCheck::from_name(check.name()),
            Ok(check)
        );
        assert_eq!(RedirectPortContractCheck::try_from(check.name()), Ok(check));
        assert_eq!(RedirectPortContractCheck::from_tag(check.tag()), Ok(check));
        assert_eq!(RedirectPortContractCheck::try_from(check.tag()), Ok(check));
    }
    assert_eq!(
        RedirectPortContractCheck::from_name("nonexistent_check"),
        Err(RedirectSubstituteAdmissionError::UnrecognizedName {
            domain: RedirectSubstituteDomain::ContractCheck,
            unrecognized_name: "nonexistent_check".to_owned(),
        })
    );
    assert_eq!(
        RedirectPortContractCheck::from_tag(11_u8),
        Err(RedirectSubstituteAdmissionError::OutOfRangeTag {
            domain: RedirectSubstituteDomain::ContractCheck,
            tag: 11_u8,
        })
    );

    assert!(params_a < params_b);
    assert!(report_a < report_b);
} // closed_set_identifiers_order_round_trip_and_refuse_invalid_boundaries
