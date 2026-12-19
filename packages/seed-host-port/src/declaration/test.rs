//! Unit test root module for [`super`] verifying shared constant bounds ahead of behavior-split test modules.

#![allow(clippy::expect_used)]

use super::{
    MAX_ARCHIVE_HOLDING_RECORDS, MAX_EVICTED_ROOTS_PER_CALL, MAX_OBJECT_SWARM_LOCATORS,
    MAX_PIN_VERIFIED_SLICES, MIN_BOUNDED_QUOTA_BYTES, SEED_HOST_CHUNK_DIGEST_CUSTOMIZATION,
    SEED_HOST_DEDUP_CUSTOMIZATION, SEED_HOST_DEDUPLICATION_ID_BYTES,
    SEED_HOST_FINGERPRINT_CUSTOMIZATION, SEED_HOST_TICKET_DIGEST_CUSTOMIZATION,
    SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParamsOverrides, SeedHostQuotaMode,
    build_seed_host_capacity_quota_constructor_params,
};

/// Covers: SW-03@v2, SW-05, SW-07, PR-05, BRANCH-QUOTA-TRY-NEW-VALID
/// Contract: width, collection-bound, and domain-separation KMAC256 customization constants match their declared protocol bounds and SeedHostCapacityQuota::try_new admits MIN_BOUNDED_QUOTA_BYTES.
/// Arrange: exported constants in seed_host_port::declaration and BoundedBytes quota parameters at MIN_BOUNDED_QUOTA_BYTES.
/// Act: inspect each constant's value and byte length and construct SeedHostCapacityQuota::try_new at MIN_BOUNDED_QUOTA_BYTES.
/// Assert: numeric bounds match (1, 16, 256, 4096, 65536, 64), all four KMAC256 customization tags are distinct and within 1..=256 bytes, and min_quota carries BoundedBytes with Some(1).
#[test]
fn declaration_constants_and_customization_tags_match_declared_bounds() {
    // Arrange
    let tags = [
        SEED_HOST_TICKET_DIGEST_CUSTOMIZATION,
        SEED_HOST_CHUNK_DIGEST_CUSTOMIZATION,
        SEED_HOST_FINGERPRINT_CUSTOMIZATION,
        SEED_HOST_DEDUP_CUSTOMIZATION,
    ];
    let min_quota_params = build_seed_host_capacity_quota_constructor_params(
        SeedHostCapacityQuotaConstructorParamsOverrides {
            mode: Some(SeedHostQuotaMode::BoundedBytes),
            max_bytes: Some(Some(MIN_BOUNDED_QUOTA_BYTES)),
        },
    );

    // Act
    let all_non_empty = tags.iter().all(|tag| !tag.is_empty() && tag.len() <= 256);
    let distinct_tags = std::collections::BTreeSet::from(tags);
    let min_quota = SeedHostCapacityQuota::try_new(min_quota_params)
        .expect("MIN_BOUNDED_QUOTA_BYTES is admitted by SeedHostCapacityQuota::try_new");

    // Assert
    assert_eq!(MIN_BOUNDED_QUOTA_BYTES, 1_u64);
    assert_eq!(MAX_OBJECT_SWARM_LOCATORS, 16_usize);
    assert_eq!(MAX_PIN_VERIFIED_SLICES, 256_usize);
    assert_eq!(MAX_EVICTED_ROOTS_PER_CALL, 4_096_usize);
    assert_eq!(MAX_ARCHIVE_HOLDING_RECORDS, 65_536_usize);
    assert_eq!(SEED_HOST_DEDUPLICATION_ID_BYTES, 64_usize);
    assert!(all_non_empty);
    assert_eq!(distinct_tags.len(), 4);
    assert_eq!(min_quota.mode(), SeedHostQuotaMode::BoundedBytes);
    assert_eq!(min_quota.max_bytes(), Some(1_u64));
} // declaration_constants_and_customization_tags_match_declared_bounds
