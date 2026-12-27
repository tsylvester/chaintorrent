//! Unit tests for consuming single-use recovery, `PackageHostError` lifting, secret-free `Debug`/`Display` diagnostics, test-gated equality, and `test-support` builders in [`super`].

use std::collections::BTreeMap;
use std::error::Error as StdError;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use cas_port::declaration::CasIdentifier;
use cas_port::error::{
    CasError, CasErrorConstructorParamsOverrides, CasIrreversibleOperationTarget,
    CasPostCustodyDisposition, CasPostCustodyMemberErrorParams, CasSampleMemberError,
    CasSampleMemberErrorOverrides, build_cas_member_error_source,
};
use hashing_port::declaration::HashingIdentifier;
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingPostCustodyDisposition,
    HashingSyntheticMemberError, HashingSyntheticMemberErrorOverrides,
    build_hashing_synthetic_member_error,
};
use package_host_port::declaration::{
    AliasEvidencePolicy, CompetingAssetRootsConstructorParamsOverrides, PackageHostAuthorityScope,
    PackageHostDeclarationError, PackageHostIdentifier, PackageHostInputSlot,
    PackageHostOperationKind, PackageNameConstructorParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides, UpstreamRegistryAvailability,
    ValidatedPackageAliasKeyParamsOverrides, build_competing_asset_roots, build_package_alias_key,
    build_package_name, build_pre_parse_request_ceiling,
};
use package_host_port::error::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostError,
    PackumentSynthesisFailureReason, PreEffectPackageHostRefusalDetail,
};
use storage_port::error::{
    PostCustodyMemberStorageErrorParamsOverrides, StorageError, StorageErrorOverrides,
    StoragePostCustodyDisposition, build_post_custody_member_storage_error_params,
};

use crate::declaration::NpmPackageHostDeclarationError;

use super::{
    LocalNpmPackageHostErrorParams, LocalNpmPackageHostErrorParamsOverrides,
    LoopbackTransportFailureKind, MisroutedSingleUseErrorParams,
    MisroutedSingleUseErrorParamsOverrides, NpmPackageHostError, NpmPackageHostErrorCause,
    NpmPackageHostErrorConstructorParams, NpmPackageHostErrorParts,
    NpmPackageHostErrorPartsOverrides, NpmPackageHostErrorRecoverySplit,
    NpmPackageHostErrorRecoverySplitOverrides, NpmPackageHostFailureCategory,
    NpmPackageHostLocalCause, build_cas_npm_package_host_error,
    build_hashing_npm_package_host_error, build_local_npm_package_host_error_params,
    build_misrouted_single_use_error_params, build_misrouted_single_use_npm_package_host_error,
    build_npm_package_host_error, build_npm_package_host_error_parts,
    build_npm_package_host_error_recovery_split, build_storage_npm_package_host_error,
};

fn build_sentinel_secret_single_use(sentinel_bytes: &[u8]) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel_bytes.len(),
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(sentinel_bytes.to_vec()),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

/// Covers: XA-02, XA-04@v2, BRANCH-EXTRACT-RECOVERY-SPLIT-AND-PARTS
/// Contract: into_recovery_split, into_misrouted_single_use_inputs, and into_parts move single-use wrappers out intact while split.error preserves Error::source, and dropping unrecovered errors executes cleanly.
/// Arrange: four NpmPackageHostError values carrying sentinel secret-backed SingleUseWrappers (including PortDeclaration for Error::source retention).
/// Act: consume via into_recovery_split, into_misrouted_single_use_inputs, into_parts, and explicit drop.
/// Assert: every moved wrapper equals the expected sentinel wrapper and split.error retains Error::source with empty misrouted inputs.
#[test]
fn consuming_recovery_split_inputs_and_parts_preserve_wrappers_and_sources() {
    // Arrange
    let sentinel = *b"TOP-SECRET-SINGLE-USE-MATERIAL!!";
    let expected_wrapper = build_sentinel_secret_single_use(&sentinel);
    let slot = PackageHostInputSlot::LoopbackInboundRequest;

    let err_for_split = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::PortDeclaration(
            PackageHostDeclarationError::EmptyRawRequest,
        ),
        misrouted_single_use_inputs: BTreeMap::from([(
            slot,
            build_sentinel_secret_single_use(&sentinel),
        )]),
    });
    let err_for_direct =
        NpmPackageHostError::from_misrouted_single_use(MisroutedSingleUseErrorParams {
            slot,
            wrapper: build_sentinel_secret_single_use(&sentinel),
        });
    let err_for_parts =
        NpmPackageHostError::from_misrouted_single_use(MisroutedSingleUseErrorParams {
            slot,
            wrapper: build_sentinel_secret_single_use(&sentinel),
        });
    let err_for_drop =
        NpmPackageHostError::from_misrouted_single_use(MisroutedSingleUseErrorParams {
            slot,
            wrapper: build_sentinel_secret_single_use(&sentinel),
        });

    // Act
    let split = err_for_split.into_recovery_split();
    let direct_inputs = err_for_direct.into_misrouted_single_use_inputs();
    let parts = err_for_parts.into_parts();
    drop(err_for_drop);

    // Assert
    assert!(!split.error.has_misrouted_single_use_inputs());
    assert!(split.error.source().is_some());
    assert_eq!(
        split.misrouted_single_use_inputs.get(&slot),
        Some(&expected_wrapper)
    );
    assert_eq!(direct_inputs.get(&slot), Some(&expected_wrapper));
    assert!(matches!(
        parts.cause,
        NpmPackageHostErrorCause::Local(NpmPackageHostLocalCause::LeastAuthorityViolation { .. })
    ));
    assert_eq!(
        parts.misrouted_single_use_inputs.get(&slot),
        Some(&expected_wrapper)
    );
} // consuming_recovery_split_inputs_and_parts_preserve_wrappers_and_sources

/// Covers: XA-02, XA-04@v2, BRANCH-LIFT-PRE-EFFECT-INTO-PACKAGE-HOST-ERROR
/// Contract: into_package_host_error and From<NpmPackageHostError> lift pre-effect errors into PackageHostError with PackageHostIdentifier::Npm, moved single-use inputs, and downcastable NpmPackageHostError source.
/// Arrange: a misrouted single-use NpmPackageHostError carrying a sentinel secret-backed SingleUseWrapper on PackumentSynthesisInput.
/// Act: lift via From<NpmPackageHostError> into PackageHostError and downcast its member source to NpmPackageHostError.
/// Assert: PackageHostError carries PackageHostIdentifier::Npm, ValueRefusal, the downcastable NpmPackageHostError, and the exact moved SingleUseWrapper.
#[test]
fn pre_effect_errors_lift_into_package_host_error_preserving_wrappers_and_downcast() {
    // Arrange
    let sentinel = *b"PRE-EFFECT-MISROUTED-SECRET-0001";
    let expected_wrapper = build_sentinel_secret_single_use(&sentinel);
    let slot = PackageHostInputSlot::PackumentSynthesisInput;
    let err = NpmPackageHostError::from_misrouted_single_use(MisroutedSingleUseErrorParams {
        slot,
        wrapper: build_sentinel_secret_single_use(&sentinel),
    });

    // Act
    let lifted: PackageHostError = err.into();
    let recovered_member = lifted.downcast_member_source::<NpmPackageHostError>();

    // Assert
    assert_eq!(lifted.member_identifier(), Some(PackageHostIdentifier::Npm));
    assert_eq!(lifted.disposition(), PackageHostDisposition::ValueRefusal);
    assert!(lifted.has_unconsumed_single_use_inputs());
    let Some(npm_ref) = recovered_member else {
        panic!("PackageHostError must downcast to NpmPackageHostError");
    };
    assert_eq!(
        npm_ref.category(),
        NpmPackageHostFailureCategory::LeastAuthorityRefusal
    );
    assert!(!npm_ref.has_misrouted_single_use_inputs());

    let recovered_inputs = lifted.into_unconsumed_single_use_inputs();
    assert_eq!(recovered_inputs.get(&slot), Some(&expected_wrapper));
} // pre_effect_errors_lift_into_package_host_error_preserving_wrappers_and_downcast

/// Covers: XA-04@v2, BRANCH-LIFT-POST-CUSTODY-INTO-PACKAGE-HOST-ERROR
/// Contract: into_package_host_error lifts post-custody inner HashingError, StorageError, and CasError into PackageHostError with zero unconsumed single-use inputs and downcastable NpmPackageHostError preserving the inner error.
/// Arrange: post-custody NpmPackageHostError values wrapping HashingError, StorageError, and CasError with synthetic inner sources.
/// Act: lift each error into PackageHostError via into_package_host_error.
/// Assert: each lifted PackageHostError preserves its post-custody disposition, carries zero single-use inputs, and downcasts to NpmPackageHostError with its intact inner family error.
#[test]
fn post_custody_inner_errors_lift_into_package_host_error_preserving_inner_family() {
    // Arrange
    let hashing_err =
        build_hashing_npm_package_host_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PostCustodyMember {
                disposition: HashingPostCustodyDisposition::SettledPostEffect,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides {
                        detail_code: Some(901),
                        ..Default::default()
                    },
                )),
            }),
        });
    let storage_err = NpmPackageHostError::from_storage_error(
        StorageError::from_post_custody_member(build_post_custody_member_storage_error_params(
            PostCustodyMemberStorageErrorParamsOverrides {
                disposition: Some(StoragePostCustodyDisposition::AmbiguousInFlightFailure),
                ..Default::default()
            },
        )),
    );
    let cas_err = NpmPackageHostError::from_cas_error(CasError::from_post_custody_member(
        CasPostCustodyMemberErrorParams {
            disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
            operation: CasIrreversibleOperationTarget::EnforceQuotaEviction,
            member: CasIdentifier::Filesystem,
            source: build_cas_member_error_source(CasSampleMemberErrorOverrides {
                code: Some(612),
            }),
        },
    ));

    // Act
    let lifted_h = hashing_err.into_package_host_error();
    let lifted_s = storage_err.into_package_host_error();
    let lifted_c = cas_err.into_package_host_error();

    // Assert
    assert_eq!(
        lifted_h.member_identifier(),
        Some(PackageHostIdentifier::Npm)
    );
    assert_eq!(
        lifted_h.disposition(),
        PackageHostDisposition::SettledPostEffectFailure
    );
    assert!(!lifted_h.has_unconsumed_single_use_inputs());
    let Some(downcast_h) = lifted_h.downcast_member_source::<NpmPackageHostError>() else {
        panic!("expected NpmPackageHostError downcast on hashing");
    };
    assert_eq!(
        downcast_h
            .inner_hashing_error()
            .and_then(|e| e.downcast_member_source::<HashingSyntheticMemberError>())
            .map(|e| e.detail_code),
        Some(901)
    );

    assert_eq!(
        lifted_s.disposition(),
        PackageHostDisposition::AmbiguousInFlightFailure
    );
    assert!(!lifted_s.has_unconsumed_single_use_inputs());
    assert!(
        lifted_s
            .downcast_member_source::<NpmPackageHostError>()
            .and_then(NpmPackageHostError::inner_storage_error)
            .is_some()
    );

    assert_eq!(
        lifted_c.disposition(),
        PackageHostDisposition::SettledPostEffectFailure
    );
    assert!(!lifted_c.has_unconsumed_single_use_inputs());
    assert_eq!(
        lifted_c
            .downcast_member_source::<NpmPackageHostError>()
            .and_then(NpmPackageHostError::inner_cas_error)
            .and_then(|e| e.downcast_member_source::<CasSampleMemberError>())
            .map(|e| e.code),
        Some(612)
    );
} // post_custody_inner_errors_lift_into_package_host_error_preserving_inner_family

/// Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-DIAGNOSTICS-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across all local causes, error causes, params, parts, recovery splits, and NpmPackageHostError render canonical names and deterministic CompetingAliasRoots hex while never leaking raw secret bytes.
/// Arrange: all 12 NpmPackageHostLocalCause variants, sentinel secret-backed SingleUseWrapper params, NpmPackageHostError, recovery split, parts, and inner-family errors.
/// Act: render Debug and Display strings across all error, cause, params, split, and parts values.
/// Assert: canonical names and deterministic CompetingAliasRoots hex appear while raw and hex secret sentinel bytes never appear in any output.
#[test]
fn debug_and_display_render_canonical_diagnostics_and_never_leak_secret_bytes() {
    // Arrange
    let secret_utf8 = "SUPER-SECRET-SENTINEL-BYTES-9999";
    let secret_hex = "53555045522d534543524554";
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let competing_roots =
        build_competing_asset_roots(CompetingAssetRootsConstructorParamsOverrides::default());
    let expected_competing_display = format!(
        "{}",
        PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
            alias_key: alias_key.clone(),
            evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            competing_roots: competing_roots.clone(),
        }
    );
    let ceiling = build_pre_parse_request_ceiling(
        PreParseRequestCeilingConstructorParamsOverrides::default(),
    );
    let package_name = build_package_name(PackageNameConstructorParamsOverrides::default());

    let all_local_causes = [
        NpmPackageHostLocalCause::LoopbackTransport {
            operation: PackageHostOperationKind::ServeLoopbackRequest,
            kind: LoopbackTransportFailureKind::UnexpectedEof,
            bind_port: 4_873,
        },
        NpmPackageHostLocalCause::CallDeadlineExceeded {
            operation: PackageHostOperationKind::ServeLoopbackRequest,
            deadline_millis: 3_000,
        },
        NpmPackageHostLocalCause::ConcurrencyLimitReached {
            operation: PackageHostOperationKind::ServeLoopbackRequest,
            max_concurrent_requests: 32,
        },
        NpmPackageHostLocalCause::PreParseRequestBounds {
            actual_bytes: 99_999,
            ceiling,
        },
        NpmPackageHostLocalCause::MalformedHttpRequest {
            operation: PackageHostOperationKind::ServeLoopbackRequest,
            raw_byte_length: 42,
        },
        NpmPackageHostLocalCause::LeastAuthorityViolation {
            scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            violation: PackageHostAuthorityViolation::SecretMaterialExposure {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                },
            },
        },
        NpmPackageHostLocalCause::AdapterDeclaration(
            NpmPackageHostDeclarationError::IncompatibleCasMember {
                actual_identifier: CasIdentifier::Filesystem,
            },
        ),
        NpmPackageHostLocalCause::PortDeclaration(PackageHostDeclarationError::EmptyRawRequest),
        NpmPackageHostLocalCause::CompetingAliasRoots {
            alias_key: alias_key.clone(),
            evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            competing_roots,
        },
        NpmPackageHostLocalCause::UnregisteredAlias {
            alias_key: alias_key.clone(),
        },
        NpmPackageHostLocalCause::VerifiedTarballMismatch { alias_key },
        NpmPackageHostLocalCause::PackumentSynthesis {
            package_name,
            upstream_availability: UpstreamRegistryAvailability::Available,
            reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
        },
    ];

    let misrouted_params = MisroutedSingleUseErrorParams {
        slot: PackageHostInputSlot::LoopbackInboundRequest,
        wrapper: build_sentinel_secret_single_use(secret_utf8.as_bytes()),
    };
    let params_debug = format!("{misrouted_params:?}");
    let ctor_params_debug = format!(
        "{:?}",
        NpmPackageHostErrorConstructorParams::Local(LocalNpmPackageHostErrorParams {
            cause: all_local_causes[0].clone(),
            misrouted_single_use_inputs: BTreeMap::from([(
                PackageHostInputSlot::AliasLookupQuery,
                build_sentinel_secret_single_use(secret_utf8.as_bytes()),
            )]),
        })
    );

    let err_misrouted = NpmPackageHostError::from_misrouted_single_use(misrouted_params);
    let err_display = format!("{err_misrouted}");
    let err_debug = format!("{err_misrouted:?}");
    let split = err_misrouted.into_recovery_split();
    let split_display = format!("{split}");
    let split_debug = format!("{split:?}");
    let parts = NpmPackageHostErrorParts {
        cause: NpmPackageHostErrorCause::Local(all_local_causes[8].clone()),
        misrouted_single_use_inputs: split.misrouted_single_use_inputs,
    };
    let parts_display = format!("{parts}");
    let parts_debug = format!("{parts:?}");

    // Act
    let rendered_locals: Vec<String> = all_local_causes.iter().map(|c| format!("{c}")).collect();
    let inner_h = format!(
        "{}",
        build_hashing_npm_package_host_error(HashingErrorConstructorParamsOverrides::default())
    );
    let inner_s = format!(
        "{}",
        build_storage_npm_package_host_error(StorageErrorOverrides::default())
    );
    let inner_c = format!(
        "{}",
        build_cas_npm_package_host_error(CasErrorConstructorParamsOverrides::default())
    );

    // Assert
    assert!(rendered_locals[8].contains(&expected_competing_display));
    assert!(inner_h.contains("inner_hashing"));
    assert!(inner_s.contains("inner_storage"));
    assert!(inner_c.contains("inner_cas"));
    assert!(err_display.contains("member=npm"));
    assert!(err_display.contains("least_authority_refusal"));
    assert!(err_display.contains("value_refusal"));
    assert!(err_display.contains("loopback_inbound_request"));
    assert!(parts_display.contains(&expected_competing_display));

    for rendered in [
        &params_debug,
        &ctor_params_debug,
        &err_display,
        &err_debug,
        &split_display,
        &split_debug,
        &parts_display,
        &parts_debug,
    ] {
        assert!(!rendered.contains(secret_utf8));
        assert!(!rendered.to_ascii_lowercase().contains(secret_hex));
    }
} // debug_and_display_render_canonical_diagnostics_and_never_leak_secret_bytes

/// Covers: XA-02, XA-04@v2, BRANCH-TEST-OUTER-EQ-MATCH-AND-MISMATCH
/// Contract: test-gated PartialEq/Eq on NpmPackageHostErrorCause, NpmPackageHostError, NpmPackageHostErrorParts, and NpmPackageHostErrorRecoverySplit matches equal same-arm causes and constant-time single-use wrappers and rejects cross-arm or payload differences.
/// Arrange: matched and mismatched local, misrouted single-use, inner hashing, inner storage, inner CAS, recovery split, and parts fixtures built via test-support builders.
/// Act: evaluate PartialEq comparisons across same-arm pairs, cross-arm pairs, differing single-use payloads, and differing recovery splits.
/// Assert: equal same-arm pairs with matching single-use payloads compare equal while cross-arm and payload-mismatched pairs compare unequal.
#[test]
fn test_outer_equality_and_test_support_builders_distinguish_causes_and_wrappers() {
    // Arrange
    let local_a = build_npm_package_host_error(LocalNpmPackageHostErrorParamsOverrides::default());
    let local_b = NpmPackageHostError::from_local(build_local_npm_package_host_error_params(
        LocalNpmPackageHostErrorParamsOverrides::default(),
    ));
    let misrouted_a = build_misrouted_single_use_npm_package_host_error(
        MisroutedSingleUseErrorParamsOverrides::default(),
    );
    let misrouted_same = NpmPackageHostError::from_misrouted_single_use(
        build_misrouted_single_use_error_params(MisroutedSingleUseErrorParamsOverrides::default()),
    );
    let misrouted_diff_payload =
        build_misrouted_single_use_npm_package_host_error(MisroutedSingleUseErrorParamsOverrides {
            slot: Some(PackageHostInputSlot::LoopbackInboundRequest),
            wrapper: Some(build_sentinel_secret_single_use(&[0xEE; 32])),
        });
    let hashing_a =
        build_hashing_npm_package_host_error(HashingErrorConstructorParamsOverrides::default());
    let hashing_b =
        build_hashing_npm_package_host_error(HashingErrorConstructorParamsOverrides::default());
    let storage_a = build_storage_npm_package_host_error(StorageErrorOverrides::default());
    let storage_b = build_storage_npm_package_host_error(StorageErrorOverrides::default());
    let cas_a = build_cas_npm_package_host_error(CasErrorConstructorParamsOverrides::default());
    let cas_b = build_cas_npm_package_host_error(CasErrorConstructorParamsOverrides::default());

    let split_a = build_npm_package_host_error_recovery_split(
        NpmPackageHostErrorRecoverySplitOverrides::default(),
    );
    let split_b = build_npm_package_host_error_recovery_split(
        NpmPackageHostErrorRecoverySplitOverrides::default(),
    );
    let parts_a = build_npm_package_host_error_parts(NpmPackageHostErrorPartsOverrides::default());
    let parts_b = build_npm_package_host_error_parts(NpmPackageHostErrorPartsOverrides::default());

    // Act
    let same_local = local_a == local_b;
    let same_misrouted = misrouted_a == misrouted_same;
    let diff_misrouted_payload = misrouted_a != misrouted_diff_payload;
    let same_hashing = hashing_a == hashing_b;
    let same_storage = storage_a == storage_b;
    let same_cas = cas_a == cas_b;
    let diff_local_hashing = local_a != hashing_a;
    let diff_hashing_storage = hashing_a != storage_a;
    let diff_storage_cas = storage_a != cas_a;
    let diff_cas_local = cas_a != local_a;
    let same_split = split_a == split_b;
    let same_parts = parts_a == parts_b;
    let split_diff = NpmPackageHostErrorRecoverySplit {
        error: hashing_a,
        misrouted_single_use_inputs: BTreeMap::new(),
    };
    let diff_split = split_a != split_diff;

    // Assert
    assert!(same_local);
    assert!(same_misrouted);
    assert!(diff_misrouted_payload);
    assert!(same_hashing);
    assert!(same_storage);
    assert!(same_cas);
    assert!(diff_local_hashing);
    assert!(diff_hashing_storage);
    assert!(diff_storage_cas);
    assert!(diff_cas_local);
    assert!(same_split);
    assert!(same_parts);
    assert!(diff_split);
} // test_outer_equality_and_test_support_builders_distinguish_causes_and_wrappers
