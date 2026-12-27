//! Unit tests covering single-use ticket extraction/splitting, `SeedHostError` conversion, outer equality, `Display`, and `Error::source`.

use std::error::Error;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberErrorOverrides, build_clock_error, build_synthetic_clock_member_error,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParams,
};
use seed_host_port::declaration::{
    SeedHostIdentifier, SeedHostOperationKind, SeedHostSingleUseTicket,
    SeedHostSingleUseTicketConstructorParams, SeedHostSingleUseTicketOverrides,
    SeedHostSingleUseTicketPayload, build_seed_host_single_use_ticket,
};
use seed_host_port::error::{
    SeedHostDisposition, SeedHostDispositionCustody, SeedHostError, SeedHostErrorParams,
    SeedHostInfallibleCause, SeedHostPostOrInFlightDisposition, SeedHostPreEffectDisposition,
};
use storage_port::declaration::StorageTableId;
use storage_port::error::{StorageDisposition, StorageErrorOverrides, build_storage_error};

use super::{
    OwnedClockDependencyErrorParams, OwnedOutboardFailureReason, OwnedSeedHostError,
    OwnedSeedHostErrorOverrides, OwnedSeedHostErrorSplitOverrides,
    OwnedSeedHostTicketAttachErrorOverrides, OwnedStorageDependencyErrorParams,
    build_owned_seed_host_error, build_owned_seed_host_error_split,
    build_owned_seed_host_ticket_attach_error,
};

fn build_distinct_ticket(fill_byte: u8) -> SeedHostSingleUseTicket {
    let allocation = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [fill_byte; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .unwrap_or_else(|err| panic!("unexpected deployment id error: {err}"));
    SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
        payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation),
    })
    .unwrap_or_else(|err| panic!("unexpected ticket error: {}", err.reason()))
}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-EXTRACT-OR-SPLIT-SINGLE-USE-TICKET, BRANCH-INTO-SEED-HOST-ERROR-PRE-EFFECT, BRANCH-INTO-SEED-HOST-ERROR-POST-OR-IN-FLIGHT
/// Contract: `split_unconsumed_single_use_ticket` and `into_unconsumed_single_use_ticket` move tickets out cleanly, and `into_seed_host_error` lifts tickets onto `SeedHostError` on pre-effect dispositions while keeping `&OwnedSeedHostError` downcastable on both pre-effect and post/in-flight dispositions.
/// Arrange: pre-effect `OwnedSeedHostError` instances carrying distinct tickets, a settled post-effect `StorageDependency` error, and expected whole outer and downcast errors.
/// Act: invoke `split_unconsumed_single_use_ticket`, `into_unconsumed_single_use_ticket`, and `into_seed_host_error`.
/// Assert: split and extraction recover the exact tickets, outer `SeedHostError` values match expected whole outer errors, downcast `&OwnedSeedHostError` values match expected whole member errors, and pre-effect ticket recovery succeeds.
#[test]
fn split_extract_and_into_seed_host_error_preserve_downcast_and_ticket_recovery() {
    // Arrange
    let ticket_a = build_distinct_ticket(0x44_u8);
    let ticket_b = build_distinct_ticket(0x55_u8);
    let ticket_c = build_distinct_ticket(0x66_u8);
    let pre_effect = build_owned_seed_host_error(OwnedSeedHostErrorOverrides {
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        reason: Some(OwnedOutboardFailureReason::MissingOutboardArtifact),
        unconsumed_single_use_ticket: Some(Some(ticket_a)),
    });
    let pre_effect_for_extract = build_owned_seed_host_error(OwnedSeedHostErrorOverrides {
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        reason: Some(OwnedOutboardFailureReason::MissingOutboardArtifact),
        unconsumed_single_use_ticket: Some(Some(ticket_c)),
    });
    let pre_effect_for_seed = build_owned_seed_host_error(OwnedSeedHostErrorOverrides {
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        reason: Some(OwnedOutboardFailureReason::TruncatedCiphertextPayload),
        unconsumed_single_use_ticket: Some(Some(ticket_b)),
    });
    let expected_pre_member = build_owned_seed_host_error(OwnedSeedHostErrorOverrides {
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        reason: Some(OwnedOutboardFailureReason::TruncatedCiphertextPayload),
        unconsumed_single_use_ticket: Some(None),
    });
    let expected_seed_pre = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            build_owned_seed_host_error(OwnedSeedHostErrorOverrides {
                operation: Some(Some(SeedHostOperationKind::PinCustody)),
                reason: Some(OwnedOutboardFailureReason::TruncatedCiphertextPayload),
                unconsumed_single_use_ticket: Some(None),
            }),
            SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: Some(build_distinct_ticket(0x55_u8)),
            },
        ),
    });
    let post_effect = OwnedSeedHostError::from_storage_error(OwnedStorageDependencyErrorParams {
        operation: Some(SeedHostOperationKind::FinalizeCustody),
        storage_table: StorageTableId::CiphertextIndex,
        source: build_storage_error(StorageErrorOverrides {
            disposition: Some(StorageDisposition::SettledPostEffectFailure),
            ..Default::default()
        }),
    });
    let expected_post_member =
        OwnedSeedHostError::from_storage_error(OwnedStorageDependencyErrorParams {
            operation: Some(SeedHostOperationKind::FinalizeCustody),
            storage_table: StorageTableId::CiphertextIndex,
            source: build_storage_error(StorageErrorOverrides {
                disposition: Some(StorageDisposition::SettledPostEffectFailure),
                ..Default::default()
            }),
        });
    let expected_seed_post = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::FinalizeCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            OwnedSeedHostError::from_storage_error(OwnedStorageDependencyErrorParams {
                operation: Some(SeedHostOperationKind::FinalizeCustody),
                storage_table: StorageTableId::CiphertextIndex,
                source: build_storage_error(StorageErrorOverrides {
                    disposition: Some(StorageDisposition::SettledPostEffectFailure),
                    ..Default::default()
                }),
            }),
            SeedHostDispositionCustody::PostOrInFlight {
                disposition: SeedHostPostOrInFlightDisposition::SettledPostEffect,
            },
        ),
    });

    // Act
    let split = pre_effect.split_unconsumed_single_use_ticket();
    let extracted_ticket = pre_effect_for_extract.into_unconsumed_single_use_ticket();
    let seed_pre = pre_effect_for_seed.into_seed_host_error();
    let seed_post = post_effect.into_seed_host_error();

    // Assert
    assert!(
        !split
            .error_without_ticket
            .has_unconsumed_single_use_ticket()
    );
    assert_eq!(
        split.unconsumed_single_use_ticket,
        Some(build_distinct_ticket(0x44_u8))
    );
    assert_eq!(extracted_ticket, Some(build_distinct_ticket(0x66_u8)));

    assert_eq!(seed_pre, expected_seed_pre);
    assert_eq!(seed_pre.member_id(), Some(SeedHostIdentifier::Owned));
    assert_eq!(
        seed_pre.operation(),
        Some(SeedHostOperationKind::PinCustody)
    );
    assert_eq!(seed_pre.disposition(), SeedHostDisposition::ValueRefusal);
    assert!(seed_pre.has_unconsumed_single_use_ticket());
    let downcast_pre = seed_pre
        .downcast_member_source::<OwnedSeedHostError>()
        .expect("pre-effect SeedHostError must downcast to OwnedSeedHostError");
    assert_eq!(downcast_pre, &expected_pre_member);
    assert_eq!(
        seed_pre.into_unconsumed_single_use_ticket(),
        Some(build_distinct_ticket(0x55_u8))
    );

    assert_eq!(seed_post, expected_seed_post);
    assert_eq!(seed_post.member_id(), Some(SeedHostIdentifier::Owned));
    assert_eq!(
        seed_post.disposition(),
        SeedHostDisposition::SettledPostEffectFailure
    );
    assert!(!seed_post.has_unconsumed_single_use_ticket());
    let downcast_post = seed_post
        .downcast_member_source::<OwnedSeedHostError>()
        .expect("post-effect SeedHostError must downcast to OwnedSeedHostError");
    assert_eq!(downcast_post, &expected_post_member);
}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-ERROR-OUTER-EQUALITY, BRANCH-ERROR-DISPLAY, BRANCH-ERROR-SOURCE-DEPENDENCY, BRANCH-ERROR-SOURCE-LEAF-NONE
/// Contract: `PartialEq` compares metadata, inner errors, and tickets; `Display` renders canonical `name()` spellings and numeric bounds without leaking raw ticket bytes; `Error::source` returns `Some(inner)` on dependency variants and `None` on leaf variants.
/// Arrange: matching and non-matching leaf errors, a `ClockDependency` error with an expected `ClockError` copy, an attach-error fixture, and a split fixture.
/// Act: format `Display` and `Debug` representations and inspect `Error::source` and `PartialEq`.
/// Assert: outer equality distinguishes tickets, `Error::source` is `None` on leaf and downcasts to the exact expected `ClockError` on dependency, and rendered strings contain canonical `name()` spellings.
#[test]
fn outer_equality_display_and_error_source_behave_deterministically() {
    // Arrange
    let first = build_owned_seed_host_error(OwnedSeedHostErrorOverrides {
        unconsumed_single_use_ticket: Some(Some(build_distinct_ticket(0x66_u8))),
        ..Default::default()
    });
    let matching = build_owned_seed_host_error(OwnedSeedHostErrorOverrides {
        unconsumed_single_use_ticket: Some(Some(build_distinct_ticket(0x66_u8))),
        ..Default::default()
    });
    let different_ticket = build_owned_seed_host_error(OwnedSeedHostErrorOverrides {
        unconsumed_single_use_ticket: Some(Some(build_distinct_ticket(0x77_u8))),
        ..Default::default()
    });
    let expected_clock_source = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
        )),
    });
    let clock_dep = OwnedSeedHostError::from_clock_error(OwnedClockDependencyErrorParams {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        clock_operation: ClockOperationKind::MonotonicSample,
        source: build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(
                build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
            )),
        }),
    });
    let attach_err = build_owned_seed_host_ticket_attach_error(
        OwnedSeedHostTicketAttachErrorOverrides::default(),
    );
    let split_fixture =
        build_owned_seed_host_error_split(OwnedSeedHostErrorSplitOverrides::default());

    // Act
    let leaf_display = first.to_string();
    let dep_display = clock_dep.to_string();
    let attach_display = attach_err.to_string();
    let attach_debug = format!("{attach_err:?}");
    let split_debug = format!("{split_fixture:?}");

    // Assert
    assert_eq!(first, matching);
    assert_ne!(first, different_ticket);
    assert!(first.source().is_none());
    assert_eq!(
        clock_dep
            .source()
            .and_then(|src| src.downcast_ref::<clock_port::error::ClockError>()),
        Some(&expected_clock_source)
    );
    assert!(leaf_display.contains("owned"));
    assert!(leaf_display.contains("local_outboard_integrity"));
    assert!(leaf_display.contains("value_refusal"));
    assert!(leaf_display.contains("inspect_local_outboard_and_refetch"));
    assert!(leaf_display.contains("root_digest_mismatch"));
    assert!(dep_display.contains("clock_dependency"));
    assert!(dep_display.contains("monotonic_sample"));
    assert!(attach_display.contains("ambiguous_in_flight_failure"));
    assert!(attach_debug.contains("OwnedSeedHostTicketAttachError"));
    assert!(split_debug.contains("OwnedSeedHostErrorSplit"));
    assert!(split_fixture.unconsumed_single_use_ticket.is_some());
    assert_eq!(
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default())
            .single_use_form_descriptor(),
        attach_err
            .into_parts()
            .unconsumed_ticket
            .single_use_form_descriptor()
    );
}
