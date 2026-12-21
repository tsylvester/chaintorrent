//! Unit tests covering closed-set ordering, dispositions, narrowing/widening, boundary slots, least-authority violations, and packument refusal reasons for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    CanonicalRegistryHostConstructorParamsOverrides, DistTagNameConstructorParamsOverrides,
    PackageHostInputSlot, PackageHostOutputSlot, PackageVersionConstructorParamsOverrides,
    build_canonical_registry_host, build_dist_tag_name, build_package_version,
};

use super::interface::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostDispositionNarrowing,
    PackageHostSlot, PackumentSynthesisFailureReason, PostCustodyPackageHostDisposition,
    PreEffectPackageHostDisposition,
};

/// Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks every parameterless closed set in strictly ascending ALL and nonzero wire_code order, orders Input ahead of Output in PackageHostSlot, and orders parameterized narrowing, authority-violation, and packument-failure enums deterministically.
/// Arrange: ALL arrays for PackageHostDisposition, PreEffectPackageHostDisposition, PostCustodyPackageHostDisposition, and PackageHostSlot, plus distinct variants of PackageHostDispositionNarrowing, PackageHostAuthorityViolation, and PackumentSynthesisFailureReason.
/// Act: collect ALL arrays into BTreeSets, inspect adjacent Ord pairs and wire_code values, and sort parameterized enum samples.
/// Assert: BTreeSet iteration equals ALL in strictly ascending Ord order across dispositions and slots with strictly ascending nonzero disposition wire codes, and parameterized enums order by declaration order then carried fields.
#[test]
fn closed_sets_and_parameterized_identifiers_enforce_canonical_order() {
    // Arrange
    let all_dispositions = PackageHostDisposition::ALL;
    let all_pre = PreEffectPackageHostDisposition::ALL;
    let all_post = PostCustodyPackageHostDisposition::ALL;
    let all_slots = PackageHostSlot::ALL;

    let narrowing_samples = [
        PackageHostDispositionNarrowing::PreEffect(PreEffectPackageHostDisposition::ValueRefusal),
        PackageHostDispositionNarrowing::PreEffect(
            PreEffectPackageHostDisposition::PreEffectFailure,
        ),
        PackageHostDispositionNarrowing::PostCustody(
            PostCustodyPackageHostDisposition::SettledPostEffect,
        ),
        PackageHostDispositionNarrowing::PostCustody(
            PostCustodyPackageHostDisposition::AmbiguousInFlight,
        ),
    ];

    let secret_form_a = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_form_b = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 64,
    };
    let single_use_form_a = SingleUseFormDescriptor::AssetScoped {
        secret_form: secret_form_a,
    };
    let single_use_form_b = SingleUseFormDescriptor::AssetScoped {
        secret_form: secret_form_b,
    };
    let authority_samples = [
        PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
        PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
            slot: PackageHostInputSlot::LoopbackInboundRequest,
            single_use_form: single_use_form_a,
        },
        PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
            slot: PackageHostInputSlot::AliasLookupQuery,
            single_use_form: single_use_form_a,
        },
        PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
            slot: PackageHostInputSlot::AliasLookupQuery,
            single_use_form: single_use_form_b,
        },
        PackageHostAuthorityViolation::SecretMaterialExposure {
            secret_form: secret_form_a,
        },
        PackageHostAuthorityViolation::SecretMaterialExposure {
            secret_form: secret_form_b,
        },
        PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
            scope_kind: IdempotencyScopeKind::SagaRun,
        },
        PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
            scope_kind: IdempotencyScopeKind::SagaFinalizer,
        },
    ];

    let tag_beta = build_dist_tag_name(DistTagNameConstructorParamsOverrides {
        tag: Some("beta".to_owned()),
    });
    let tag_latest = build_dist_tag_name(DistTagNameConstructorParamsOverrides {
        tag: Some("latest".to_owned()),
    });
    let ver_1 = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("1.0.0".to_owned()),
    });
    let ver_2 = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("2.0.0".to_owned()),
    });
    let host_a = build_canonical_registry_host(CanonicalRegistryHostConstructorParamsOverrides {
        origin: Some("https://a.example.org".to_owned()),
    });
    let host_b = build_canonical_registry_host(CanonicalRegistryHostConstructorParamsOverrides {
        origin: Some("https://b.example.org".to_owned()),
    });
    let packument_samples = [
        PackumentSynthesisFailureReason::NoDecryptableVersions,
        PackumentSynthesisFailureReason::DanglingDistTag {
            dist_tag: tag_beta,
            referenced_version: ver_1.clone(),
        },
        PackumentSynthesisFailureReason::DanglingDistTag {
            dist_tag: tag_latest.clone(),
            referenced_version: ver_1,
        },
        PackumentSynthesisFailureReason::DanglingDistTag {
            dist_tag: tag_latest,
            referenced_version: ver_2,
        },
        PackumentSynthesisFailureReason::NonCanonicalTarballHost {
            expected_host: host_a,
        },
        PackumentSynthesisFailureReason::NonCanonicalTarballHost {
            expected_host: host_b,
        },
    ];

    // Act
    let disp_set: Vec<PackageHostDisposition> = all_dispositions
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let pre_set: Vec<PreEffectPackageHostDisposition> = all_pre
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let post_set: Vec<PostCustodyPackageHostDisposition> = all_post
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let slot_set: Vec<PackageHostSlot> = all_slots
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let narrowing_set: Vec<PackageHostDispositionNarrowing> = narrowing_samples
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let authority_set: Vec<PackageHostAuthorityViolation> = authority_samples
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let packument_set: Vec<PackumentSynthesisFailureReason> = packument_samples
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(disp_set.as_slice(), &all_dispositions);
    assert!(all_dispositions.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(all_dispositions.iter().all(|d| d.wire_code() != 0_u8));
    assert!(
        all_dispositions
            .windows(2)
            .all(|pair| pair[0].wire_code() < pair[1].wire_code())
    );
    assert_eq!(pre_set.as_slice(), &all_pre);
    assert!(all_pre.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(all_pre.iter().all(|d| d.wire_code() != 0_u8));
    assert!(
        all_pre
            .windows(2)
            .all(|pair| pair[0].wire_code() < pair[1].wire_code())
    );
    assert_eq!(post_set.as_slice(), &all_post);
    assert!(all_post.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(all_post.iter().all(|d| d.wire_code() != 0_u8));
    assert!(
        all_post
            .windows(2)
            .all(|pair| pair[0].wire_code() < pair[1].wire_code())
    );
    assert_eq!(slot_set.as_slice(), &all_slots);
    assert!(all_slots.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        all_slots,
        [
            PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest),
            PackageHostSlot::Input(PackageHostInputSlot::AliasLookupQuery),
            PackageHostSlot::Input(PackageHostInputSlot::PackumentSynthesisInput),
            PackageHostSlot::Output(PackageHostOutputSlot::LoopbackOutboundResponse),
            PackageHostSlot::Output(PackageHostOutputSlot::AliasResolutionRecord),
            PackageHostSlot::Output(PackageHostOutputSlot::AssembledPortablePackument),
        ]
    );
    assert_eq!(narrowing_set.as_slice(), &narrowing_samples);
    assert_eq!(authority_set.as_slice(), &authority_samples);
    assert_eq!(packument_set.as_slice(), &packument_samples);
} // closed_sets_and_parameterized_identifiers_enforce_canonical_order

/// Covers: XA-04@v2, PR-01, BRANCH-DISPOSITION-SPELLING-AND-WIRE-CODE
/// Contract: name() and wire_code() on PackageHostDisposition, PreEffectPackageHostDisposition, and PostCustodyPackageHostDisposition map each variant to its distinct snake-case spelling and nonzero u8 wire code matching widened dispositions.
/// Arrange: ALL arrays of PackageHostDisposition, PreEffectPackageHostDisposition, and PostCustodyPackageHostDisposition.
/// Act: map name() and wire_code() across all three disposition enums.
/// Assert: spellings equal the declared canonical strings and wire codes equal 1..=4, 1..=2, and 3..=4 with 0_u8 never returned.
#[test]
fn dispositions_map_to_canonical_names_and_nonzero_wire_codes() {
    // Arrange
    let all_disp = PackageHostDisposition::ALL;
    let all_pre = PreEffectPackageHostDisposition::ALL;
    let all_post = PostCustodyPackageHostDisposition::ALL;

    // Act
    let disp_pairs = all_disp.map(|d| (d.name(), d.wire_code()));
    let pre_pairs = all_pre.map(|d| (d.name(), d.wire_code()));
    let post_pairs = all_post.map(|d| (d.name(), d.wire_code()));

    // Assert
    assert_eq!(
        disp_pairs,
        [
            ("value_refusal", 1_u8),
            ("pre_effect_failure", 2_u8),
            ("settled_post_effect_failure", 3_u8),
            ("ambiguous_in_flight_failure", 4_u8),
        ]
    );
    assert_eq!(
        pre_pairs,
        [("value_refusal", 1_u8), ("pre_effect_failure", 2_u8)]
    );
    assert_eq!(
        post_pairs,
        [
            ("settled_post_effect_failure", 3_u8),
            ("ambiguous_in_flight_failure", 4_u8),
        ]
    );
    assert!(all_disp.iter().all(|d| d.wire_code() != 0_u8));
    assert!(
        all_post
            .iter()
            .all(|d| d.wire_code() == d.into_disposition().wire_code())
    );
} // dispositions_map_to_canonical_names_and_nonzero_wire_codes

/// Covers: XA-04@v2, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY
/// Contract: PackageHostDisposition::admits_single_use_recovery returns true for ValueRefusal and PreEffectFailure.
/// Arrange: ValueRefusal and PreEffectFailure variants.
/// Act: call admits_single_use_recovery on both pre-effect dispositions.
/// Assert: both return true.
#[test]
fn pre_effect_dispositions_admit_single_use_recovery() {
    // Arrange
    let value_refusal = PackageHostDisposition::ValueRefusal;
    let pre_effect = PackageHostDisposition::PreEffectFailure;

    // Act
    let admits_value = value_refusal.admits_single_use_recovery();
    let admits_pre_effect = pre_effect.admits_single_use_recovery();

    // Assert
    assert!(admits_value);
    assert!(admits_pre_effect);
} // pre_effect_dispositions_admit_single_use_recovery

/// Covers: XA-04@v2, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: PackageHostDisposition::admits_single_use_recovery returns false for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure variants.
/// Act: call admits_single_use_recovery on both post-custody dispositions.
/// Assert: both return false.
#[test]
fn post_custody_dispositions_forbid_single_use_recovery() {
    // Arrange
    let settled = PackageHostDisposition::SettledPostEffectFailure;
    let ambiguous = PackageHostDisposition::AmbiguousInFlightFailure;

    // Act
    let admits_settled = settled.admits_single_use_recovery();
    let admits_ambiguous = ambiguous.admits_single_use_recovery();

    // Assert
    assert!(!admits_settled);
    assert!(!admits_ambiguous);
} // post_custody_dispositions_forbid_single_use_recovery

/// Covers: XA-04@v2, BRANCH-DISPOSITION-WIDEN-AND-NARROW
/// Contract: into_narrowing partitions PackageHostDisposition into PreEffect and PostCustody subsets and into_disposition widens each narrowed variant losslessly back to the original disposition.
/// Arrange: all four PackageHostDisposition variants.
/// Act: narrow each disposition via into_narrowing and widen each narrowed subset back via into_disposition.
/// Assert: each narrowing variant matches its expected subset and every round-tripped disposition equals its original variant.
#[test]
fn disposition_widening_and_narrowing_round_trip_losslessly() {
    // Arrange
    let all = PackageHostDisposition::ALL;

    // Act
    let narrowed = all.map(PackageHostDisposition::into_narrowing);
    let widened = narrowed.map(|narrow| match narrow {
        PackageHostDispositionNarrowing::PreEffect(pre) => pre.into_disposition(),
        PackageHostDispositionNarrowing::PostCustody(post) => post.into_disposition(),
    });

    // Assert
    assert_eq!(
        narrowed,
        [
            PackageHostDispositionNarrowing::PreEffect(
                PreEffectPackageHostDisposition::ValueRefusal
            ),
            PackageHostDispositionNarrowing::PreEffect(
                PreEffectPackageHostDisposition::PreEffectFailure
            ),
            PackageHostDispositionNarrowing::PostCustody(
                PostCustodyPackageHostDisposition::SettledPostEffect
            ),
            PackageHostDispositionNarrowing::PostCustody(
                PostCustodyPackageHostDisposition::AmbiguousInFlight
            ),
        ]
    );
    assert_eq!(widened, all);
} // disposition_widening_and_narrowing_round_trip_losslessly

/// Covers: XA-01, PR-01, BRANCH-SLOT-SPELLING
/// Contract: PackageHostSlot::name maps every Input and Output slot in PackageHostSlot::ALL to its distinct prefixed snake-case spelling.
/// Arrange: PackageHostSlot::ALL.
/// Act: map PackageHostSlot::name across all six slots.
/// Assert: spellings match the six declared "input.*" and "output.*" canonical slot names.
#[test]
fn package_host_slot_maps_to_canonical_prefixed_names() {
    // Arrange
    let all_slots = PackageHostSlot::ALL;

    // Act
    let names = all_slots.map(PackageHostSlot::name);

    // Assert
    assert_eq!(
        names,
        [
            "input.loopback_inbound_request",
            "input.alias_lookup_query",
            "input.packument_synthesis_input",
            "output.loopback_outbound_response",
            "output.alias_resolution_record",
            "output.assembled_portable_packument",
        ]
    );
} // package_host_slot_maps_to_canonical_prefixed_names

/// Covers: XA-02, BRANCH-AUTHORITY-VIOLATION-KIND-SPELLING
/// Contract: PackageHostAuthorityViolation::kind_name maps all four XA-02 least-authority violation variants to their distinct canonical snake-case spellings.
/// Arrange: one sample of each PackageHostAuthorityViolation variant.
/// Act: call kind_name() on all four variants.
/// Assert: names match the four declared snake-case violation kind spellings.
#[test]
fn authority_violation_maps_to_canonical_kind_names() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let violations = [
        PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
        PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
            slot: PackageHostInputSlot::AliasLookupQuery,
            single_use_form: SingleUseFormDescriptor::AssetScoped { secret_form },
        },
        PackageHostAuthorityViolation::SecretMaterialExposure { secret_form },
        PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
            scope_kind: IdempotencyScopeKind::SagaCompensation,
        },
    ];

    // Act
    let names = violations.map(|v| v.kind_name());

    // Assert
    assert_eq!(
        names,
        [
            "write_verb_on_read_only_endpoint",
            "single_use_input_on_read_only_slot",
            "secret_material_exposure",
            "non_execution_idempotency_scope",
        ]
    );
} // authority_violation_maps_to_canonical_kind_names

/// Covers: PR-09, BRANCH-PACKUMENT-FAILURE-REASON-KIND-SPELLING
/// Contract: PackumentSynthesisFailureReason::kind_name maps all three PR-09 packument refusal reasons to their distinct canonical snake-case spellings.
/// Arrange: one sample of each PackumentSynthesisFailureReason variant.
/// Act: call kind_name() on all three variants.
/// Assert: names match "no_decryptable_versions", "dangling_dist_tag", and "non_canonical_tarball_host".
#[test]
fn packument_failure_reason_maps_to_canonical_kind_names() {
    // Arrange
    let reasons = [
        PackumentSynthesisFailureReason::NoDecryptableVersions,
        PackumentSynthesisFailureReason::DanglingDistTag {
            dist_tag: build_dist_tag_name(DistTagNameConstructorParamsOverrides::default()),
            referenced_version: build_package_version(
                PackageVersionConstructorParamsOverrides::default(),
            ),
        },
        PackumentSynthesisFailureReason::NonCanonicalTarballHost {
            expected_host: build_canonical_registry_host(
                CanonicalRegistryHostConstructorParamsOverrides::default(),
            ),
        },
    ];

    // Act
    let names = [
        reasons[0].kind_name(),
        reasons[1].kind_name(),
        reasons[2].kind_name(),
    ];

    // Assert
    assert_eq!(
        names,
        [
            "no_decryptable_versions",
            "dangling_dist_tag",
            "non_canonical_tarball_host",
        ]
    );
} // packument_failure_reason_maps_to_canonical_kind_names
