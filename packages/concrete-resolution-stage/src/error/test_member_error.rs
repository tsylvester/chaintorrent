//! Unit tests for [`super::HedgedResolutionError`] size, thread safety, `From<E>` conversions, disposition projection across all `14` direct inner ports, `QuorumViewError`, and local variants, capability/recovery/slot mapping, `Error::source`, secret-free `Display`, and test-support outer equality.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use cas_port::error::{CasError, CasErrorConstructorParamsOverrides, build_cas_error};
use chain_forms_port::error::{ChainFormsErrorParamsOverrides, build_chain_forms_error};
use chain_port::error::{
    ChainError, ChainErrorInvariantViolation, ChainErrorOverrides, ChainValidErrorParamsOverrides,
    build_chain_error, build_chain_valid_error_params,
};
use chain_port::ledger_views::{ChainLedgerViewError, ChainLedgerViewsDomain};
use chain_port::quorum_view::{
    BackwardClockRegressionDetailOverrides, LicenseWindowClampedExpiredDetailOverrides,
    QuorumViewError, QuorumViewValidationError, build_backward_clock_regression_detail,
    build_license_window_clamped_expired_detail,
};
use clock_port::declaration::ClockDeclarationError;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorConstructorParamsOverrides, build_clock_error,
};
use consumption_stage_port::error::{
    ConsumptionStageRefusalErrorParamsOverrides, build_consumption_stage_refusal_error,
};
use custody_port::error::{CustodyErrorOverrides, build_custody_error};
use discovery_port::error::{DiscoveryErrorOverrides, build_discovery_error};
use hashing_port::error::{HashingErrorConstructorParamsOverrides, build_hashing_error};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use ingest_port::error::{
    IngestDisposition, IngestErrorConstructorParamsOverrides, build_ingest_error,
};
use resolution_stage_port::acceptance::ResolutionStageCompositionRefusal;
use resolution_stage_port::declaration::{
    ResolutionInnerFamilySlot, ResolutionOperatingMode, ResolutionStageDeclarationError,
    ResolutionStageIdentifier,
};
use resolution_stage_port::error::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageErrorValidationError, SourceExhaustionReportParamsOverrides,
    build_source_exhaustion_report,
};
use seed_host_port::error::{SeedHostErrorOverrides, build_seed_host_error};
use storage_port::error::{StorageErrorOverrides, build_storage_error};
use submission_port::error::{SubmissionErrorOverrides, build_submission_error};
use transport_port::error::{TransportErrorConstructorParamsOverrides, build_transport_error};

use crate::declaration::HedgedResolutionDeclarationError;

use super::interface::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, XA-04, BRANCH-MEMBER-ERROR-FROM-CONVERSION, BRANCH-MEMBER-ERROR-INNER-DISPOSITION-PROJECTION, BRANCH-MEMBER-ERROR-LOCAL-DISPOSITION, BRANCH-MEMBER-ERROR-CAPABILITY-RECOVERY-AND-SLOT, BRANCH-ERROR-SOURCE-INNER-DELEGATE, BRANCH-ERROR-SOURCE-PROTOCOL-REFUSAL-NONE, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: HedgedResolutionError is Send + Sync + 'static, pointer-sized (< 128 bytes), converts all 20 carried error/refusal types via From, projects inner_family_slot, failed_capability, recovery_action, Display, and Error::source across all 20 variants.
/// Arrange: all 20 HedgedResolutionError variants constructed via From<E> using upstream builders and valid concrete errors.
/// Act: check size_of and Send+Sync+'static, then inspect inner_family_slot, failed_capability, recovery_action, Display, and Error::source on every variant.
/// Assert: size is < 128 bytes, all 12 inner-family slots (including QuorumView -> Chain) return Some(slot), the 7 non-slot variants return None, all 19 carried-error variants expose Some(Error::source), ProtocolRefusal returns None from Error::source, and Display contains disposition and capability names.
#[test]
fn member_error_all_twenty_variants_from_slot_capability_source_and_display() {
    // Arrange
    assert_send_sync_static::<HedgedResolutionError>();
    let cases: [(
        HedgedResolutionError,
        Option<ResolutionInnerFamilySlot>,
        ResolutionFailedCapability,
        bool,
    ); 20] = [
        (
            HedgedResolutionError::from(build_cas_error(
                CasErrorConstructorParamsOverrides::default(),
            )),
            Some(ResolutionInnerFamilySlot::Cas),
            ResolutionFailedCapability::PlaintextCasLookup,
            true,
        ),
        (
            HedgedResolutionError::from(build_ingest_error(
                IngestErrorConstructorParamsOverrides::default(),
            )),
            Some(ResolutionInnerFamilySlot::Ingest),
            ResolutionFailedCapability::UpstreamIngestServe,
            true,
        ),
        (
            HedgedResolutionError::from(build_consumption_stage_refusal_error(
                ConsumptionStageRefusalErrorParamsOverrides::default(),
            )),
            Some(ResolutionInnerFamilySlot::ConsumptionStage),
            ResolutionFailedCapability::CiphertextAuthorization,
            true,
        ),
        (
            HedgedResolutionError::from(build_chain_error(ChainErrorOverrides::default())),
            Some(ResolutionInnerFamilySlot::Chain),
            ResolutionFailedCapability::HedgedSourceResolution,
            true,
        ),
        (
            HedgedResolutionError::from(QuorumViewError::Validation(Box::new(
                QuorumViewValidationError::MissingStageIdempotencyKey,
            ))),
            Some(ResolutionInnerFamilySlot::Chain),
            ResolutionFailedCapability::HedgedSourceResolution,
            true,
        ),
        (
            HedgedResolutionError::from(
                build_submission_error(SubmissionErrorOverrides::default()),
            ),
            Some(ResolutionInnerFamilySlot::Submission),
            ResolutionFailedCapability::GrantRequestBatching,
            true,
        ),
        (
            HedgedResolutionError::from(build_transport_error(
                TransportErrorConstructorParamsOverrides::default(),
            )),
            Some(ResolutionInnerFamilySlot::Transport),
            ResolutionFailedCapability::HedgedSourceResolution,
            true,
        ),
        (
            HedgedResolutionError::from(build_discovery_error(DiscoveryErrorOverrides::default())),
            Some(ResolutionInnerFamilySlot::Discovery),
            ResolutionFailedCapability::HedgedSourceResolution,
            true,
        ),
        (
            HedgedResolutionError::from(build_seed_host_error(SeedHostErrorOverrides::default())),
            Some(ResolutionInnerFamilySlot::SeedHost),
            ResolutionFailedCapability::SetMatchPrefetch,
            true,
        ),
        (
            HedgedResolutionError::from(build_custody_error(CustodyErrorOverrides::default())),
            Some(ResolutionInnerFamilySlot::Custody),
            ResolutionFailedCapability::CiphertextAuthorization,
            true,
        ),
        (
            HedgedResolutionError::from(build_storage_error(StorageErrorOverrides::default())),
            Some(ResolutionInnerFamilySlot::Storage),
            ResolutionFailedCapability::SetMatchPrefetch,
            true,
        ),
        (
            HedgedResolutionError::from(build_clock_error(
                ClockErrorConstructorParamsOverrides::default(),
            )),
            Some(ResolutionInnerFamilySlot::Clock),
            ResolutionFailedCapability::IndependenceHealthProbe,
            true,
        ),
        (
            HedgedResolutionError::from(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides::default(),
            )),
            Some(ResolutionInnerFamilySlot::IdempotencyStore),
            ResolutionFailedCapability::FamilyDispatch,
            true,
        ),
        (
            HedgedResolutionError::from(build_hashing_error(
                HashingErrorConstructorParamsOverrides::default(),
            )),
            None,
            ResolutionFailedCapability::PlaintextCasLookup,
            true,
        ),
        (
            HedgedResolutionError::from(build_chain_forms_error(
                ChainFormsErrorParamsOverrides::default(),
            )),
            None,
            ResolutionFailedCapability::GrantRequestBatching,
            true,
        ),
        (
            HedgedResolutionError::from(
                HedgedResolutionDeclarationError::DeclarationDoesNotMatchCanonicalMember,
            ),
            None,
            ResolutionFailedCapability::ReceiptValidation,
            true,
        ),
        (
            HedgedResolutionError::from(
                ResolutionStageCompositionRefusal::UnsupportedOperatingMode {
                    member_id: ResolutionStageIdentifier::HedgedResolution,
                    operating_mode: ResolutionOperatingMode::CacheOnly,
                },
            ),
            None,
            ResolutionFailedCapability::ReceiptValidation,
            true,
        ),
        (
            HedgedResolutionError::from(
                ResolutionStageDeclarationError::EmptyHealthProbeComponents,
            ),
            None,
            ResolutionFailedCapability::ReceiptValidation,
            true,
        ),
        (
            HedgedResolutionError::from(
                ResolutionStageErrorValidationError::EligibleGrantAssetNotRefused,
            ),
            None,
            ResolutionFailedCapability::ReceiptValidation,
            true,
        ),
        (
            HedgedResolutionError::from(HedgedResolutionProtocolRefusal::SourceExhausted(
                Box::new(build_source_exhaustion_report(
                    SourceExhaustionReportParamsOverrides::default(),
                )),
            )),
            None,
            ResolutionFailedCapability::HedgedSourceResolution,
            false,
        ),
    ];

    // Act
    let byte_size = std::mem::size_of::<HedgedResolutionError>();
    let observed: Vec<_> = cases
        .iter()
        .map(|(err, expected_slot, expected_cap, expect_source)| {
            (
                err.disposition(),
                err.inner_family_slot(),
                err.failed_capability(),
                err.recovery_action(),
                err.source().is_some(),
                err.to_string(),
                *expected_slot,
                *expected_cap,
                *expect_source,
            )
        })
        .collect();

    // Assert
    assert!(byte_size < 128);
    for (
        disposition,
        slot,
        capability,
        recovery,
        has_source,
        rendered,
        expected_slot,
        expected_cap,
        expect_source,
    ) in observed
    {
        assert_eq!(slot, expected_slot);
        assert_eq!(capability, expected_cap);
        assert_eq!(has_source, expect_source);
        assert!(!recovery.guidance_message().is_empty());
        assert!(rendered.contains(disposition.name()));
        assert!(rendered.contains(capability.name()));
    }
} // member_error_all_twenty_variants_from_slot_capability_source_and_display

/// Covers: XA-04, BRANCH-MEMBER-ERROR-INNER-DISPOSITION-PROJECTION, BRANCH-MEMBER-ERROR-CAPABILITY-RECOVERY-AND-SLOT
/// Contract: Inner-port dispositions map 1-to-1 onto ResolutionStageDisposition across all four arms, AmbiguousInFlightFailure routes to ReconcileLeaseFencedResolutionEffect, SettledPostEffectFailure on non-idempotency ports routes to InspectMemberDiagnosticsAndEscalate, and IdempotencyStore non-ValueRefusal routes to ReconcileLeaseFencedResolutionEffect.
/// Arrange: IngestError across all four IngestDisposition arms and IdempotencyStoreError across all four IdempotencyStoreDisposition arms.
/// Act: convert each error into HedgedResolutionError and inspect disposition() and recovery_action().
/// Assert: all four dispositions project 1-to-1 and recovery_action follows exact disposition-aware routing rules for both non-idempotency and IdempotencyStore ports.
#[test]
fn member_error_four_disposition_projection_and_recovery_routing() {
    // Arrange
    let ingest_cases = [
        (
            IngestDisposition::ValueRefusal,
            ResolutionStageDisposition::ValueRefusal,
            ResolutionRecoveryAction::ServeVerifiedUpstreamWithoutBlocking,
        ),
        (
            IngestDisposition::PreEffectFailure,
            ResolutionStageDisposition::PreEffectFailure,
            ResolutionRecoveryAction::ServeVerifiedUpstreamWithoutBlocking,
        ),
        (
            IngestDisposition::SettledPostEffectFailure,
            ResolutionStageDisposition::SettledPostEffectFailure,
            ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        ),
        (
            IngestDisposition::AmbiguousInFlightFailure,
            ResolutionStageDisposition::AmbiguousInFlightFailure,
            ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
        ),
    ];
    let store_cases = [
        (
            IdempotencyStoreDisposition::ValueRefusal,
            ResolutionStageDisposition::ValueRefusal,
            ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
        ),
        (
            IdempotencyStoreDisposition::PreEffectFailure,
            ResolutionStageDisposition::PreEffectFailure,
            ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
        ),
        (
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            ResolutionStageDisposition::SettledPostEffectFailure,
            ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
        ),
        (
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            ResolutionStageDisposition::AmbiguousInFlightFailure,
            ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
        ),
    ];

    // Act
    let ingest_results: Vec<_> = ingest_cases
        .into_iter()
        .map(|(inner_disp, expected_disp, expected_rec)| {
            let err = HedgedResolutionError::from(build_ingest_error(
                IngestErrorConstructorParamsOverrides {
                    disposition: Some(inner_disp),
                    ..Default::default()
                },
            ));
            (
                err.disposition(),
                err.recovery_action(),
                expected_disp,
                expected_rec,
            )
        })
        .collect();
    let store_results: Vec<_> = store_cases
        .into_iter()
        .map(|(inner_disp, expected_disp, expected_rec)| {
            let err = HedgedResolutionError::from(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(inner_disp),
                    ..Default::default()
                },
            ));
            (
                err.disposition(),
                err.recovery_action(),
                expected_disp,
                expected_rec,
            )
        })
        .collect();

    // Assert
    for (actual_disp, actual_rec, expected_disp, expected_rec) in ingest_results {
        assert_eq!(actual_disp, expected_disp);
        assert_eq!(actual_rec, expected_rec);
    }
    for (actual_disp, actual_rec, expected_disp, expected_rec) in store_results {
        assert_eq!(actual_disp, expected_disp);
        assert_eq!(actual_rec, expected_rec);
    }
} // member_error_four_disposition_projection_and_recovery_routing

/// Covers: PR-03, XA-04, BRANCH-MEMBER-ERROR-QUORUM-VIEW-DISPOSITION, BRANCH-ERROR-SOURCE-INNER-DELEGATE
/// Contract: QuorumViewError projects Chain and Clock arms through their inner dispositions and maps all seven read-only validation, ledger, invariant, clock-declaration, idempotency, regression, and license-window arms to ValueRefusal while preserving Error::source.
/// Arrange: all nine closed QuorumViewError variants including Chain(PreEffectFailure) and Clock(AmbiguousInFlightFailure).
/// Act: wrap each QuorumViewError in HedgedResolutionError and evaluate disposition() and source().downcast_ref::<QuorumViewError>().
/// Assert: Chain projects to PreEffectFailure, Clock projects to AmbiguousInFlightFailure, all seven read-only refusal arms project to ValueRefusal, and every variant downcasts Error::source to QuorumViewError.
#[test]
fn member_error_quorum_view_disposition_projects_all_nine_arms() {
    // Arrange
    let cases = [
        (
            QuorumViewError::Chain(Box::new(ChainError::from_valid(
                build_chain_valid_error_params(ChainValidErrorParamsOverrides::default()),
            ))),
            ResolutionStageDisposition::PreEffectFailure,
        ),
        (
            QuorumViewError::Clock(Box::new(build_clock_error(
                ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                    ..Default::default()
                },
            ))),
            ResolutionStageDisposition::AmbiguousInFlightFailure,
        ),
        (
            QuorumViewError::Validation(Box::new(
                QuorumViewValidationError::MissingStageIdempotencyKey,
            )),
            ResolutionStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::LedgerViews(Box::new(ChainLedgerViewError::UnknownWireCode {
                domain: ChainLedgerViewsDomain::ChainMember,
                wire_code: 0_u8,
            })),
            ResolutionStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::ChainInvariant(
                ChainErrorInvariantViolation::QuorumReferenceChainMismatch,
            ),
            ResolutionStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::ClockDeclaration(Box::new(ClockDeclarationError::ZeroFreshnessWindow)),
            ResolutionStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::IdempotencyPrimitives(IdempotencyPrimitiveError::ZeroFencingToken),
            ResolutionStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::BackwardClockRegression(Box::new(
                build_backward_clock_regression_detail(
                    BackwardClockRegressionDetailOverrides::default(),
                ),
            )),
            ResolutionStageDisposition::ValueRefusal,
        ),
        (
            QuorumViewError::LicenseWindowClampedExpired(Box::new(
                build_license_window_clamped_expired_detail(
                    LicenseWindowClampedExpiredDetailOverrides::default(),
                ),
            )),
            ResolutionStageDisposition::ValueRefusal,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(qv_err, expected_disp)| {
            let member = HedgedResolutionError::from(qv_err);
            let actual_disp = member.disposition();
            let source_is_quorum_view = member
                .source()
                .and_then(|src| src.downcast_ref::<QuorumViewError>())
                .is_some();
            (actual_disp, expected_disp, source_is_quorum_view)
        })
        .collect();

    // Assert
    for (actual_disp, expected_disp, source_is_quorum_view) in results {
        assert_eq!(actual_disp, expected_disp);
        assert!(source_is_quorum_view);
    }
} // member_error_quorum_view_disposition_projects_all_nine_arms

/// Covers: XA-04, BRANCH-ERROR-TEST-OUTER-EQUALITY, BRANCH-ERROR-SOURCE-INNER-DELEGATE, BRANCH-ERROR-SOURCE-PROTOCOL-REFUSAL-NONE
/// Contract: Under test/test-support configuration, HedgedResolutionError implements PartialEq/Eq comparing equal matching variants as true, unequal inner payloads as false, and mismatched variants as false, while Error::source downcasts to the exact carried inner error type.
/// Arrange: two identical StageDeclaration errors, a distinct StageDeclaration error, a CasError, a ClockError, and a ProtocolRefusal error.
/// Act: compare matching, distinct-payload, and mismatched-variant pairs via == / != and downcast Error::source on CasError and ProtocolRefusal.
/// Assert: identical variants compare equal, distinct payloads and mismatched variants compare unequal, CasError downcasts via Error::source, and ProtocolRefusal returns None from Error::source.
#[test]
fn member_error_test_outer_equality_and_typed_source_downcast() {
    // Arrange
    let stage_a =
        HedgedResolutionError::from(ResolutionStageDeclarationError::EmptyHealthProbeComponents);
    let stage_b =
        HedgedResolutionError::from(ResolutionStageDeclarationError::EmptyHealthProbeComponents);
    let stage_other =
        HedgedResolutionError::from(ResolutionStageDeclarationError::CacheOnlyConsentViolation);
    let cas_a = HedgedResolutionError::from(build_cas_error(
        CasErrorConstructorParamsOverrides::default(),
    ));
    let cas_b = HedgedResolutionError::from(build_cas_error(
        CasErrorConstructorParamsOverrides::default(),
    ));
    let clock_err = HedgedResolutionError::from(build_clock_error(
        ClockErrorConstructorParamsOverrides::default(),
    ));
    let protocol_err =
        HedgedResolutionError::from(HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(
            build_source_exhaustion_report(SourceExhaustionReportParamsOverrides::default()),
        )));

    // Act
    let stage_eq = stage_a == stage_b;
    let stage_ne = stage_a != stage_other;
    let cas_eq = cas_a == cas_b;
    let cross_ne = cas_a != clock_err && clock_err != protocol_err && stage_a != cas_a;
    let cas_source_match = cas_a
        .source()
        .and_then(|src| src.downcast_ref::<CasError>())
        .is_some();
    let clock_source_match = clock_err
        .source()
        .and_then(|src| src.downcast_ref::<ClockError>())
        .is_some();
    let protocol_source_none = protocol_err.source().is_none();

    // Assert
    assert!(stage_eq);
    assert!(stage_ne);
    assert!(cas_eq);
    assert!(cross_ne);
    assert!(cas_source_match);
    assert!(clock_source_match);
    assert!(protocol_source_none);
} // member_error_test_outer_equality_and_typed_source_downcast
