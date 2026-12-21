//! Unit tests for closed-set ordering, spellings, wire codes, boundary admission, pin-slot relations, and commit provenance in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, build_deployment_id};

use crate::declaration::{
    CasCommitProvenanceForm, CasOperationKind, CasPinFormDescriptor,
    CasProjectPinIdConstructorParamsOverrides, CasReadOnlyOperationKind, build_cas_project_pin_id,
};
use crate::error::CasTicketEligibleRefusalDetail;

use super::interface::{
    CasCommitProvenanceInput, CasCommitVisibility, CasCompensationOutcomeKind,
    CasInvocationEnvelopeKind, CasPortDomain, CasPortValidationError, CasPreEffectContextRefusal,
};
use super::mock::{
    CasCompensateCommitOutputOverrides, CasEnforceQuotaEvictionInputOverrides,
    CasEvictionWarningRecordOverrides, CasPortParamsOverrides, CasProjectPinSlotOverrides,
    build_cas_compensate_commit_output, build_cas_enforce_quota_eviction_input,
    build_cas_eviction_warning_record, build_cas_inspect_cache_policy_input, build_cas_port_params,
    build_cas_project_pin_slot,
};

fn assert_strictly_ascending<T: Ord + Clone + std::fmt::Debug>(label: &str, items: &[T]) {
    assert!(!items.is_empty(), "{label}: ALL must be non-empty");
    for window in items.windows(2) {
        assert!(
            window[0] < window[1],
            "{label}: expected {:?} < {:?}",
            window[0],
            window[1]
        );
    }
    let set: BTreeSet<T> = items.iter().rev().cloned().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(
        ordered.as_slice(),
        items,
        "{label}: BTreeSet order must match ALL"
    );
}

fn assert_unit_closed_set_contract<T>(
    label: &str,
    domain: CasPortDomain,
    all: &[T],
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, CasPortValidationError>,
    from_code: fn(u8) -> Result<T, CasPortValidationError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = CasPortValidationError>
        + TryFrom<u8, Error = CasPortValidationError>,
{
    assert_strictly_ascending(label, all);
    let mut names = BTreeSet::new();
    let mut codes = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let name = name_of(variant);
        let code = code_of(variant);
        let expected_code = u8::try_from(idx.saturating_add(1)).unwrap_or(u8::MAX);
        assert_eq!(code, expected_code, "{label}: ascending wire code");
        assert!(names.insert(name), "{label}: duplicate spelling {name}");
        assert!(codes.insert(code), "{label}: duplicate wire code {code}");
        assert_eq!(from_name(name), Ok(variant));
        assert_eq!(T::try_from(name), Ok(variant));
        assert_eq!(from_code(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }
    let out_of_range = u8::try_from(all.len().saturating_add(1)).unwrap_or(u8::MAX);
    assert_eq!(
        from_name("unrecognized_boundary_spelling"),
        Err(CasPortValidationError::UnknownBoundarySpelling { domain })
    );
    assert_eq!(
        T::try_from("unrecognized_boundary_spelling"),
        Err(CasPortValidationError::UnknownBoundarySpelling { domain })
    );
    assert_eq!(
        from_code(0),
        Err(CasPortValidationError::UnknownWireCode {
            domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        T::try_from(0_u8),
        Err(CasPortValidationError::UnknownWireCode {
            domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        from_code(out_of_range),
        Err(CasPortValidationError::UnknownWireCode {
            domain,
            wire_code: out_of_range,
        })
    );
}

/// Covers: PR-04, PR-05, PR-06, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every unit closed set orders ALL strictly ascending matching ascending wire codes, exposes distinct spellings, round-trips try_from_name/try_from_wire_code and TryFrom, refuses unknown spellings and out-of-range/zero wire codes, and ordered port records/sums derive deterministic Ord.
/// Arrange: ALL slices of all four unit closed sets plus ordered pairs of CasProjectPinSlot, CasEnforceQuotaEvictionInput, CasInspectCachePolicyInput, CasPortParams, CasPreEffectContextRefusal, CasEvictionWarningRecord, and CasCompensateCommitOutput.
/// Act: check spellings, wire codes, admissions, refusals, and strictly ascending Ord across all unit closed sets and ordered port records.
/// Assert: all closed-set tables satisfy exact spellings/wire codes/admissions/refusals and ordered port records compare deterministically.
#[test]
fn closed_set_identifiers_and_ordered_records_preserve_canonical_order_and_admissions() {
    // Arrange
    let pin_a = build_cas_project_pin_id(CasProjectPinIdConstructorParamsOverrides {
        bytes: Some([0x11_u8; 64]),
    });
    let pin_b = build_cas_project_pin_id(CasProjectPinIdConstructorParamsOverrides {
        bytes: Some([0x22_u8; 64]),
    });
    let ordered_pin_slots = [
        build_cas_project_pin_slot(CasProjectPinSlotOverrides {
            pin_form: Some(CasPinFormDescriptor::Unpinned),
            project_pin_id: Some(None),
        }),
        build_cas_project_pin_slot(CasProjectPinSlotOverrides {
            pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
            project_pin_id: Some(Some(pin_a)),
        }),
        build_cas_project_pin_slot(CasProjectPinSlotOverrides {
            pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
            project_pin_id: Some(Some(pin_b)),
        }),
    ];
    let ordered_evictions = [
        build_cas_enforce_quota_eviction_input(CasEnforceQuotaEvictionInputOverrides {
            required_headroom_bytes: Some(0),
        }),
        build_cas_enforce_quota_eviction_input(CasEnforceQuotaEvictionInputOverrides {
            required_headroom_bytes: Some(4_096),
        }),
    ];
    let inspect_input = build_cas_inspect_cache_policy_input(Default::default());
    let ordered_params = [
        build_cas_port_params(CasPortParamsOverrides {
            plan_params: Some(crate::declaration::build_cas_stage_plan_params(
                crate::declaration::CasStagePlanParamsOverrides {
                    operation: Some(CasOperationKind::CommitArtifact),
                    ..Default::default()
                },
            )),
        }),
        build_cas_port_params(CasPortParamsOverrides {
            plan_params: Some(crate::declaration::build_cas_stage_plan_params(
                crate::declaration::CasStagePlanParamsOverrides {
                    operation: Some(CasOperationKind::ServeHit),
                    ..Default::default()
                },
            )),
        }),
    ];
    let ordered_context_refusals = [
        CasPreEffectContextRefusal::TicketEligible(
            CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
        ),
        CasPreEffectContextRefusal::ReadOnlyResume {
            operation: CasReadOnlyOperationKind::ServeHit,
        },
        CasPreEffectContextRefusal::ReadOnlyResume {
            operation: CasReadOnlyOperationKind::InspectCachePolicy,
        },
    ];
    let ordered_warnings = [
        build_cas_eviction_warning_record(CasEvictionWarningRecordOverrides {
            evicted_bytes: Some(1_024),
            ..Default::default()
        }),
        build_cas_eviction_warning_record(CasEvictionWarningRecordOverrides {
            evicted_bytes: Some(4_096),
            ..Default::default()
        }),
    ];
    let ordered_comp_outputs = [
        build_cas_compensate_commit_output(CasCompensateCommitOutputOverrides {
            disposition: Some(CasCompensationOutcomeKind::ProvisionalRemoved),
            ..Default::default()
        }),
        build_cas_compensate_commit_output(CasCompensateCommitOutputOverrides {
            disposition: Some(CasCompensationOutcomeKind::AlreadyAbsentOrCompensated),
            ..Default::default()
        }),
    ];

    // Act
    let domain_name = CasPortDomain::Domain.name();
    let visibility_name = CasCommitVisibility::ServeableFinalized.name();
    let inspect_cmp = inspect_input.cmp(&inspect_input);

    // Assert
    assert_unit_closed_set_contract(
        "CasPortDomain",
        CasPortDomain::Domain,
        &CasPortDomain::ALL,
        CasPortDomain::name,
        CasPortDomain::wire_code,
        CasPortDomain::try_from_name,
        CasPortDomain::try_from_wire_code,
    );
    assert_unit_closed_set_contract(
        "CasCommitVisibility",
        CasPortDomain::CommitVisibility,
        &CasCommitVisibility::ALL,
        CasCommitVisibility::name,
        CasCommitVisibility::wire_code,
        CasCommitVisibility::try_from_name,
        CasCommitVisibility::try_from_wire_code,
    );
    assert_unit_closed_set_contract(
        "CasCompensationOutcomeKind",
        CasPortDomain::CompensationOutcomeKind,
        &CasCompensationOutcomeKind::ALL,
        CasCompensationOutcomeKind::name,
        CasCompensationOutcomeKind::wire_code,
        CasCompensationOutcomeKind::try_from_name,
        CasCompensationOutcomeKind::try_from_wire_code,
    );
    assert_unit_closed_set_contract(
        "CasInvocationEnvelopeKind",
        CasPortDomain::InvocationEnvelopeKind,
        &CasInvocationEnvelopeKind::ALL,
        CasInvocationEnvelopeKind::name,
        CasInvocationEnvelopeKind::wire_code,
        CasInvocationEnvelopeKind::try_from_name,
        CasInvocationEnvelopeKind::try_from_wire_code,
    );
    assert_eq!(domain_name, "domain");
    assert_eq!(visibility_name, "serveable_finalized");
    assert_strictly_ascending("CasProjectPinSlot", &ordered_pin_slots);
    assert_strictly_ascending("CasEnforceQuotaEvictionInput", &ordered_evictions);
    assert_eq!(inspect_cmp, std::cmp::Ordering::Equal);
    assert_strictly_ascending("CasPortParams", &ordered_params);
    assert_strictly_ascending("CasPreEffectContextRefusal", &ordered_context_refusals);
    assert_strictly_ascending("CasEvictionWarningRecord", &ordered_warnings);
    assert_strictly_ascending("CasCompensateCommitOutput", &ordered_comp_outputs);
} // closed_set_identifiers_and_ordered_records_preserve_canonical_order_and_admissions

/// Covers: PR-05, PR-06, BRANCH-PIN-SLOT-RELATION-VALID, BRANCH-PIN-SLOT-RELATION-MISMATCH, BRANCH-PROVENANCE-INPUT-UPSTREAM, BRANCH-PROVENANCE-INPUT-AUTHORIZED-DECRYPTION
/// Contract: CasProjectPinSlot validates Unpinned/None and LiveProject*/Some pairs while rejecting mismatches, and CasCommitProvenanceInput projects form, optional deployment_id, and non-re-authorizable warning classification.
/// Arrange: all six (pin_form, project_pin_id presence) combinations plus PublicUpstreamIngest and AuthorizedCiphertextDecryption (reauthorizable true and false).
/// Act: evaluate satisfies_project_id_relation on every pin slot and form/deployment_id/requires_non_reauthorizable_eviction_warning on every provenance arm.
/// Assert: valid pin slots return true, mismatched slots return false, upstream yields PublicUpstreamIngest/None/false, and authorized decryption yields expected form, Some(deployment_id), and !reauthorizable_after_eviction.
#[test]
fn pin_slot_relations_and_commit_provenance_projections_match_contract() {
    // Arrange
    let pin_id = build_cas_project_pin_id(Default::default());
    let valid_slots = [
        build_cas_project_pin_slot(CasProjectPinSlotOverrides {
            pin_form: Some(CasPinFormDescriptor::Unpinned),
            project_pin_id: Some(None),
        }),
        build_cas_project_pin_slot(CasProjectPinSlotOverrides {
            pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
            project_pin_id: Some(Some(pin_id)),
        }),
        build_cas_project_pin_slot(CasProjectPinSlotOverrides {
            pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
            project_pin_id: Some(Some(pin_id)),
        }),
    ];
    let invalid_slots = [
        build_cas_project_pin_slot(CasProjectPinSlotOverrides {
            pin_form: Some(CasPinFormDescriptor::Unpinned),
            project_pin_id: Some(Some(pin_id)),
        }),
        build_cas_project_pin_slot(CasProjectPinSlotOverrides {
            pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
            project_pin_id: Some(None),
        }),
        build_cas_project_pin_slot(CasProjectPinSlotOverrides {
            pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
            project_pin_id: Some(None),
        }),
    ];
    let deployment_id = build_deployment_id(Default::default());
    let upstream = CasCommitProvenanceInput::PublicUpstreamIngest;
    let reauth = CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
        deployment_id: deployment_id.clone(),
        reauthorizable_after_eviction: true,
    };
    let non_reauth = CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
        deployment_id: deployment_id.clone(),
        reauthorizable_after_eviction: false,
    };

    // Act
    let valid_results: Vec<bool> = valid_slots
        .into_iter()
        .map(super::interface::CasProjectPinSlot::satisfies_project_id_relation)
        .collect();
    let invalid_results: Vec<bool> = invalid_slots
        .into_iter()
        .map(super::interface::CasProjectPinSlot::satisfies_project_id_relation)
        .collect();
    let upstream_form = upstream.form();
    let upstream_dep = upstream.deployment_id();
    let upstream_warn = upstream.requires_non_reauthorizable_eviction_warning();
    let reauth_form = reauth.form();
    let reauth_dep = reauth.deployment_id();
    let reauth_warn = reauth.requires_non_reauthorizable_eviction_warning();
    let non_reauth_form = non_reauth.form();
    let non_reauth_dep = non_reauth.deployment_id();
    let non_reauth_warn = non_reauth.requires_non_reauthorizable_eviction_warning();

    // Assert
    assert_eq!(valid_results, vec![true, true, true]);
    assert_eq!(invalid_results, vec![false, false, false]);
    assert_eq!(upstream_form, CasCommitProvenanceForm::PublicUpstreamIngest);
    assert_eq!(upstream_dep, None);
    assert!(!upstream_warn);
    assert_eq!(
        reauth_form,
        CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            reauthorizable_after_eviction: true,
        }
    );
    assert_eq!(reauth_dep, Some(&deployment_id));
    assert!(!reauth_warn);
    assert_eq!(
        non_reauth_form,
        CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            reauthorizable_after_eviction: false,
        }
    );
    assert_eq!(non_reauth_dep, Some(&deployment_id));
    assert!(non_reauth_warn);
} // pin_slot_relations_and_commit_provenance_projections_match_contract
