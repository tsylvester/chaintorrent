//! Unit tests covering `ResolutionStageContractCheckKind`, `ResolutionStageContractFailure`, and `run_resolution_stage_producer_contract` for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use crate::declaration::{
    MAX_HEDGE_DELAY_MILLIS, ResolutionInnerFamilySlot, ResolutionOperatingMode,
    ResolutionStageFreshInput, ResolutionStageIdentifier, ResolutionStageInputForm,
    ResolutionStageInvocationEnvelope, ResolutionStageMemberDeclaration,
    ResolutionStageMemberDeclarationConstructorParamsOverrides, ResolutionStageOperationKind,
    ResolutionStagePayload, ResolutionStagePortParams, build_resolution_stage_member_declaration,
};
use crate::error::{
    ResolutionStageRefusalErrorParamsOverrides, build_resolution_stage_refusal_error,
};
use crate::port::{IResolutionStagePort, ResolutionStageCallFuture};

use super::contract_helpers::build_aligned_fresh_payload;
use super::interface::{
    ResolutionStageContractCheckKind, ResolutionStageContractFailure,
    RunResolutionStageProducerContractFn,
};
use super::mock::{
    ResolutionStageCallDepsOverrides, ResolutionStageContractFailureOverrides,
    ResolutionStageContractReportOverrides, ResolutionStageProducerContractParamsOverrides,
    build_output_for_form, build_resolution_stage_call_deps,
    build_resolution_stage_contract_failure, build_resolution_stage_contract_report,
    build_resolution_stage_producer_contract_params,
};
use super::run_resolution_stage_producer_contract;
use super::test_support_port::{CountingConformantPort, poll_contract_ready};

#[derive(Clone, Copy)]
pub(super) enum FaultyPortMode {
    FailFreshEmission,
    FailResumeEmission,
    FailUpperBound,
    AdmitOutOfBoundPayload,
    AdmitUnacceptedForm,
    AdmitEnvelopeMismatch,
    AdmitLeaseConflict,
    AdmitReplayedFailure,
    AdmitMalformedCase,
}

pub(super) struct FaultyContractPort {
    fault: FaultyPortMode,
    delegate: CountingConformantPort,
}

impl FaultyContractPort {
    pub(super) const fn new(fault: FaultyPortMode) -> Self {
        Self {
            fault,
            delegate: CountingConformantPort::new(),
        }
    }
}

impl IResolutionStagePort for FaultyContractPort {
    fn invoke<'a>(
        &'a self,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a> {
        let ok_output = build_output_for_form(params.expected_output_form);
        match self.fault {
            FaultyPortMode::FailFreshEmission => {
                if let ResolutionStageInvocationEnvelope::Fresh(_) = payload.envelope {
                    let err = build_resolution_stage_refusal_error(
                        ResolutionStageRefusalErrorParamsOverrides {
                            operating_mode: Some(params.plan_parameters.operating_mode()),
                            operation_kind: Some(params.plan_parameters.operation_kind()),
                            ..Default::default()
                        },
                    );
                    return Box::pin(async move { Err(err) });
                }
            }
            FaultyPortMode::FailResumeEmission => {
                if let ResolutionStageInvocationEnvelope::ResumeByKey(_) = payload.envelope {
                    let err = build_resolution_stage_refusal_error(
                        ResolutionStageRefusalErrorParamsOverrides {
                            operating_mode: Some(params.plan_parameters.operating_mode()),
                            operation_kind: Some(params.plan_parameters.operation_kind()),
                            ..Default::default()
                        },
                    );
                    return Box::pin(async move { Err(err) });
                }
            }
            FaultyPortMode::FailUpperBound => {
                if params.plan_parameters.hedge_policy().hedge_delay_millis()
                    == MAX_HEDGE_DELAY_MILLIS
                {
                    let err = build_resolution_stage_refusal_error(
                        ResolutionStageRefusalErrorParamsOverrides {
                            operating_mode: Some(params.plan_parameters.operating_mode()),
                            operation_kind: Some(params.plan_parameters.operation_kind()),
                            ..Default::default()
                        },
                    );
                    return Box::pin(async move { Err(err) });
                }
            }
            FaultyPortMode::AdmitOutOfBoundPayload => {
                if let ResolutionStageInvocationEnvelope::Fresh(ref fresh) = payload.envelope
                    && let ResolutionStageFreshInput::SynthesizeOutagePackument(ref input) = **fresh
                    && input.candidate_roots.is_empty()
                {
                    return Box::pin(async move { Ok(ok_output) });
                }
            }
            FaultyPortMode::AdmitUnacceptedForm => {
                let declaration = ResolutionStageMemberDeclaration::for_member(
                    ResolutionStageIdentifier::HedgedResolution,
                );
                if !declaration
                    .accepted_input_forms()
                    .contains(&params.accepted_input_form)
                {
                    return Box::pin(async move { Ok(ok_output) });
                }
            }
            FaultyPortMode::AdmitEnvelopeMismatch => {
                if payload.execution_context.operation_kind()
                    != params.plan_parameters.operation_kind()
                {
                    return Box::pin(async move { Ok(ok_output) });
                }
            }
            FaultyPortMode::AdmitLeaseConflict => {
                if let ResolutionStageInvocationEnvelope::ResumeByKey(ref resume) = payload.envelope
                    && payload.execution_context.fencing_token()
                        != Some(resume.expected_fencing_token)
                {
                    return Box::pin(async move { Ok(ok_output) });
                }
            }
            FaultyPortMode::AdmitReplayedFailure => {
                if let ResolutionStageInvocationEnvelope::ResumeByKey(ref resume) = payload.envelope
                    && resume.recorded_settlement.is_some()
                {
                    return Box::pin(async move { Ok(ok_output) });
                }
            }
            FaultyPortMode::AdmitMalformedCase => {
                if let ResolutionStageInvocationEnvelope::Fresh(ref fresh) = payload.envelope
                    && let ResolutionStageFreshInput::EnqueueGrantRequestBatch(ref input) = **fresh
                    && input.asset_entries.len() == 1
                    && input.asset_entries[0].is_priced
                {
                    return Box::pin(async move { Ok(ok_output) });
                }
            }
        }
        self.delegate.invoke(params, payload)
    }
}

fn require_error_send_sync_static<T: Error + Send + Sync + 'static>() {}

/// Covers: PR-03, PR-10, SI-20, BRANCH-CONTRACT-CHECK-KIND-ORDER-AND-NAME
/// Contract: `ResolutionStageContractCheckKind::ALL` lists all nine variants in strictly ascending `Ord` order matching `BTreeSet` iteration order, and `name(self)` maps each variant to a distinct lowercase snake-case `&'static str`.
/// Arrange: `ResolutionStageContractCheckKind::ALL` and a `BTreeSet` built from it.
/// Act: compare `ALL` against `BTreeSet` iteration order and collect all `name()` spellings into a `BTreeSet`.
/// Assert: `ALL.len() == 9`, `BTreeSet` order equals `ALL`, all nine spellings are distinct lowercase ASCII snake-case strings, and `build_resolution_stage_contract_report` returns valid defaults.
#[test]
fn contract_check_kind_order_and_names_are_strictly_ascending_and_distinct() {
    // Arrange
    let ordered: Vec<ResolutionStageContractCheckKind> =
        BTreeSet::from(ResolutionStageContractCheckKind::ALL)
            .into_iter()
            .collect();
    let report =
        build_resolution_stage_contract_report(ResolutionStageContractReportOverrides::default());

    // Act
    let names: BTreeSet<&'static str> = ResolutionStageContractCheckKind::ALL
        .into_iter()
        .map(ResolutionStageContractCheckKind::name)
        .collect();

    // Assert
    assert_eq!(ResolutionStageContractCheckKind::ALL.len(), 9);
    assert_eq!(ordered.as_slice(), &ResolutionStageContractCheckKind::ALL);
    assert_eq!(names.len(), 9);
    for name in names {
        assert!(!name.is_empty());
        assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    }
    assert_eq!(
        report.member_id,
        ResolutionStageIdentifier::HedgedResolution
    );
} // contract_check_kind_order_and_names_are_strictly_ascending_and_distinct

/// Covers: PR-03, SI-20, BRANCH-CONTRACT-FAILURE-DISPLAY-AND-SOURCE
/// Contract: `ResolutionStageContractFailure` implements `Display`, `Error` (`source() == None`), and `Send + Sync + 'static`, rendering `check_kind.name()`, `operating_mode.name()`, `operation_kind.name()`, and secret-free `detail`.
/// Arrange: a `ResolutionStageContractFailure` built via `build_resolution_stage_contract_failure`.
/// Act: format via `Display` and call `Error::source()`.
/// Assert: `Display` includes all three canonical identifier spellings plus `detail`, and `Error::source()` is `None`.
#[test]
fn contract_failure_display_renders_canonical_names_and_source_is_none() {
    // Arrange
    require_error_send_sync_static::<ResolutionStageContractFailure>();
    let failure =
        build_resolution_stage_contract_failure(ResolutionStageContractFailureOverrides {
            check_kind: Some(ResolutionStageContractCheckKind::LeaseConflictRefusal),
            operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            detail: Some("fencing conflict not refused".to_owned()),
        });

    // Act
    let display_text = format!("{failure}");
    let source = failure.source();

    // Assert
    assert!(display_text.contains(ResolutionStageContractCheckKind::LeaseConflictRefusal.name()));
    assert!(display_text.contains(ResolutionOperatingMode::DefaultHedged.name()));
    assert!(display_text.contains(ResolutionStageOperationKind::EnqueueGrantRequestBatch.name()));
    assert!(display_text.contains("fencing conflict not refused"));
    assert!(source.is_none());
} // contract_failure_display_renders_canonical_names_and_source_is_none

/// Covers: PR-03, PR-12, SI-13, SI-20, BRANCH-PRODUCER-CONTRACT-DECLARATION-REJECTED
/// Contract: `run_resolution_stage_producer_contract` fails with `AcceptedFormEmission` when a declaration fails acceptance on missing inner slots or admits zero executable input forms.
/// Arrange: wired `ResolutionStageCallDeps`, one declaration missing `ResolutionInnerFamilySlot::Storage`, and one declaration whose sole accepted input form is cross-slot-rejected (`CacheOnly` + `CustodyProtected`).
/// Act: run `run_resolution_stage_producer_contract` on both declarations.
/// Assert: both return `Err(ResolutionStageContractFailure)` with `check_kind == AcceptedFormEmission`.
#[test]
fn producer_contract_fails_when_declaration_rejected_or_admits_zero_forms() {
    // Arrange
    let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
        BTreeMap::new();
    let _ = members.insert(
        ResolutionStageIdentifier::HedgedResolution,
        Box::new(CountingConformantPort::new()),
    );
    let deps = build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {});
    let mut reduced_slots = BTreeSet::from(ResolutionInnerFamilySlot::ALL);
    let _ = reduced_slots.remove(&ResolutionInnerFamilySlot::Storage);
    let missing_slot_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            inner_family_slots: Some(reduced_slots),
            ..Default::default()
        },
    );
    let zero_admitted_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_forms: Some(BTreeSet::from([
                ResolutionStageInputForm::EvaluateIndependenceHealth {
                    operating_mode: ResolutionOperatingMode::CacheOnly,
                    tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                    secret_custody_class: SecretCustodyClass::CustodyProtected,
                },
            ])),
            ..Default::default()
        },
    );

    // Act
    let missing_slot_res = poll_contract_ready(run_resolution_stage_producer_contract(
        build_resolution_stage_producer_contract_params(
            &missing_slot_decl,
            &deps,
            ResolutionStageProducerContractParamsOverrides::default(),
        ),
    ));
    let zero_admitted_res = poll_contract_ready(run_resolution_stage_producer_contract(
        build_resolution_stage_producer_contract_params(
            &zero_admitted_decl,
            &deps,
            ResolutionStageProducerContractParamsOverrides::default(),
        ),
    ));

    // Assert
    assert_eq!(
        missing_slot_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::AcceptedFormEmission)
    );
    assert_eq!(
        zero_admitted_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::AcceptedFormEmission)
    );
} // producer_contract_fails_when_declaration_rejected_or_admits_zero_forms

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-PRODUCER-CONTRACT-FRESH-EMISSION-FAILED, BRANCH-PRODUCER-CONTRACT-RESUME-EMISSION-FAILED, BRANCH-PRODUCER-CONTRACT-PASSED
/// Contract: `run_resolution_stage_producer_contract` fails with `AcceptedFormEmission` on `Fresh` failure, fails with `ResumeByKeyEmission` on `ResumeByKey` failure, and succeeds with positive checked counts on a conformant member while satisfying `RunResolutionStageProducerContractFn`.
/// Arrange: canonical `for_member` declaration and three `ResolutionStageCallDeps` containers (failing `Fresh`, failing `ResumeByKey`, and conformant).
/// Act: run `run_resolution_stage_producer_contract` via `RunResolutionStageProducerContractFn` against all three containers.
/// Assert: `Fresh` failure yields `Err(AcceptedFormEmission)`, `ResumeByKey` failure yields `Err(ResumeByKeyEmission)`, and conformant port yields `Ok(report)` with `checked_accepted_forms > 0` and `checked_resume_cases > 0`.
#[test]
fn producer_contract_detects_fresh_and_resume_failures_and_passes_conformant_member() {
    // Arrange
    let runner: RunResolutionStageProducerContractFn = run_resolution_stage_producer_contract;
    let declaration =
        ResolutionStageMemberDeclaration::for_member(ResolutionStageIdentifier::HedgedResolution);
    let make_deps = |port: Box<dyn IResolutionStagePort>| {
        let mut members: BTreeMap<ResolutionStageIdentifier, Box<dyn IResolutionStagePort>> =
            BTreeMap::new();
        let _ = members.insert(ResolutionStageIdentifier::HedgedResolution, port);
        build_resolution_stage_call_deps(members, ResolutionStageCallDepsOverrides {})
    };
    let fresh_fail_deps = make_deps(Box::new(FaultyContractPort::new(
        FaultyPortMode::FailFreshEmission,
    )));
    let resume_fail_deps = make_deps(Box::new(FaultyContractPort::new(
        FaultyPortMode::FailResumeEmission,
    )));
    let ok_deps = make_deps(Box::new(CountingConformantPort::new()));

    // Act
    let fresh_fail_res =
        poll_contract_ready(runner(build_resolution_stage_producer_contract_params(
            &declaration,
            &fresh_fail_deps,
            ResolutionStageProducerContractParamsOverrides::default(),
        )));
    let resume_fail_res =
        poll_contract_ready(runner(build_resolution_stage_producer_contract_params(
            &declaration,
            &resume_fail_deps,
            ResolutionStageProducerContractParamsOverrides::default(),
        )));
    let ok_res = poll_contract_ready(runner(build_resolution_stage_producer_contract_params(
        &declaration,
        &ok_deps,
        ResolutionStageProducerContractParamsOverrides::default(),
    )));

    // Assert
    assert_eq!(
        fresh_fail_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::AcceptedFormEmission)
    );
    assert_eq!(
        resume_fail_res
            .as_ref()
            .and_then(|res| res.as_ref().err())
            .map(|err| err.check_kind),
        Some(ResolutionStageContractCheckKind::ResumeByKeyEmission)
    );
    let Some(Ok(report)) = ok_res else {
        assert!(ok_res.as_ref().is_some_and(Result::is_ok));
        return;
    };
    assert_eq!(
        report.member_id,
        ResolutionStageIdentifier::HedgedResolution
    );
    assert!(report.checked_accepted_forms > 0);
    assert!(report.checked_resume_cases > 0);
} // producer_contract_detects_fresh_and_resume_failures_and_passes_conformant_member

/// Covers: PR-11, BRANCH-PRODUCER-CONTRACT-PASSED, BRANCH-CONSUMER-CONTRACT-PASSED
/// Contract: `build_aligned_fresh_payload` aligns `ciphertext_locators` and `sidecar_locators` to `(commitment_scheme, locator_kind)` with `SwarmCodecKind::FieldFrame` across every `ResolutionStageInputForm::PrefetchSetMatch` form.
/// Arrange: all `PrefetchSetMatch` input forms from `ResolutionStageMemberDeclaration::for_member(HedgedResolution).accepted_input_forms()`.
/// Act: invoke `build_aligned_fresh_payload` for each `PrefetchSetMatch` form and inspect its `ciphertext_locators` and `sidecar_locators`.
/// Assert: every `(CommitmentSchemeId, SwarmLocatorKind)` pair is covered and every emitted ciphertext and sidecar locator has the exact expected `SwarmLocatorForm` matching `(commitment_scheme, locator_kind)`.
#[test]
fn aligned_fresh_payload_aligns_prefetch_set_match_locators_to_scheme_and_kind() {
    // Arrange
    let declaration =
        ResolutionStageMemberDeclaration::for_member(ResolutionStageIdentifier::HedgedResolution);
    let prefetch_forms: Vec<ResolutionStageInputForm> = declaration
        .accepted_input_forms()
        .iter()
        .copied()
        .filter(|form| matches!(form, ResolutionStageInputForm::PrefetchSetMatch { .. }))
        .collect();
    let mut observed_pairs: BTreeSet<(CommitmentSchemeId, SwarmLocatorKind)> = BTreeSet::new();

    // Act & Assert
    assert!(!prefetch_forms.is_empty());
    for input_form in prefetch_forms {
        let ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme,
            locator_kind,
            ..
        } = input_form
        else {
            assert!(matches!(
                input_form,
                ResolutionStageInputForm::PrefetchSetMatch { .. }
            ));
            return;
        };
        let expected_locator_form = match locator_kind {
            SwarmLocatorKind::BitTorrentV1 => SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id: commitment_scheme,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            SwarmLocatorKind::MerkleStreamNative => SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: commitment_scheme,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
        };

        let payload = build_aligned_fresh_payload(input_form);
        let ResolutionStageInvocationEnvelope::Fresh(fresh) = payload.envelope else {
            assert!(matches!(
                payload.envelope,
                ResolutionStageInvocationEnvelope::Fresh(_)
            ));
            return;
        };
        let ResolutionStageFreshInput::PrefetchSetMatch(prefetch_input) = *fresh else {
            assert!(matches!(
                *fresh,
                ResolutionStageFreshInput::PrefetchSetMatch(_)
            ));
            return;
        };

        assert_eq!(prefetch_input.input_form, input_form);
        assert!(!prefetch_input.ciphertext_locators.is_empty());
        assert!(!prefetch_input.sidecar_locators.is_empty());
        for locator in &prefetch_input.ciphertext_locators {
            assert_eq!(locator.form(), expected_locator_form);
            assert_eq!(locator.form().scheme_id(), commitment_scheme);
            assert_eq!(locator.form().locator_kind(), locator_kind);
        }
        for locator in &prefetch_input.sidecar_locators {
            assert_eq!(locator.form(), expected_locator_form);
            assert_eq!(locator.form().scheme_id(), commitment_scheme);
            assert_eq!(locator.form().locator_kind(), locator_kind);
        }
        let _ = observed_pairs.insert((commitment_scheme, locator_kind));
    }

    let expected_pairs: BTreeSet<(CommitmentSchemeId, SwarmLocatorKind)> = CommitmentSchemeId::ALL
        .into_iter()
        .flat_map(|scheme| {
            SwarmLocatorKind::ALL
                .into_iter()
                .map(move |kind| (scheme, kind))
        })
        .collect();
    assert_eq!(observed_pairs, expected_pairs);
} // aligned_fresh_payload_aligns_prefetch_set_match_locators_to_scheme_and_kind
