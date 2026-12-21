//! Unit tests covering single-use inspection and move recovery, secret-free `Display`/`Debug` formatting on `MemberSource`, and outer plus test-configuration wrapper equality.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::atomic::{AtomicBool, Ordering};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::{
    PackageHostDeclarationError, PackageHostIdentifier, PackageHostInputSlot,
};

use super::interface::{
    PackageHostDisposition, PackageHostErrorCause, PackageHostRefusalDetail,
    PreEffectPackageHostRefusalDetail,
};
use super::mock::{
    PackageHostErrorPartsOverrides, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, SamplePackageHostMemberErrorOverrides,
    build_package_host_error, build_package_host_error_parts,
    build_post_custody_member_package_host_error, build_pre_effect_member_package_host_error,
    build_sample_package_host_member_error,
};

const SECRET_CANARY_ASCII: &str = "SECRET-CANARY-BYTES-DO-NOT-PRINT";
const SECRET_CANARY_HEX: &str = "5345435245542d43414e4152592d42595445532d444f2d4e4f542d5052494e54";
const EXPECTED_SECRET_SINGLE_USE_FORM_DISPLAY: &str =
    "asset_scope:identity_signing_key:custody_protected:32B";

/// Covers: XA-04@v2, BRANCH-INSPECT-UNCONSUMED-SINGLE-USE-FORMS@v2
/// Contract: has_unconsumed_single_use_inputs and unconsumed_single_use_forms inspect empty and populated custody maps in deterministic slot order without consuming or exposing payload bytes.
/// Arrange: an empty PackageHostError and a populated PackageHostError holding two single-use wrappers inserted out of slot order.
/// Act: call has_unconsumed_single_use_inputs and unconsumed_single_use_forms on both errors.
/// Assert: the empty error reports false and an empty map; the populated error reports true and a BTreeMap ordered by PackageHostInputSlot carrying exact form descriptors.
#[test]
fn inspect_unconsumed_single_use_forms_preserves_slot_order_and_descriptors() {
    // Arrange
    let empty_err = build_package_host_error(Default::default());
    let secret_wrapper = build_single_use_wrapper(Default::default());
    let public_wrapper = build_public_single_use_wrapper(Default::default());
    let expected_forms = BTreeMap::from([
        (
            PackageHostInputSlot::LoopbackInboundRequest,
            SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                },
            },
        ),
        (
            PackageHostInputSlot::PackumentSynthesisInput,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 32,
            },
        ),
    ]);
    let populated_err = build_package_host_error(PreEffectRefusalErrorParamsOverrides {
        unconsumed_single_use_inputs: Some(BTreeMap::from([
            (
                PackageHostInputSlot::PackumentSynthesisInput,
                public_wrapper,
            ),
            (PackageHostInputSlot::LoopbackInboundRequest, secret_wrapper),
        ])),
        ..Default::default()
    });

    // Act
    let empty_flag = empty_err.has_unconsumed_single_use_inputs();
    let empty_forms = empty_err.unconsumed_single_use_forms();
    let populated_flag = populated_err.has_unconsumed_single_use_inputs();
    let populated_forms = populated_err.unconsumed_single_use_forms();

    // Assert
    assert!(!empty_flag);
    assert!(empty_forms.is_empty());
    assert!(populated_flag);
    assert_eq!(populated_forms, expected_forms);
} // inspect_unconsumed_single_use_forms_preserves_slot_order_and_descriptors

/// Covers: XA-04@v2, BRANCH-EXTRACT-UNCONSUMED-SINGLE-USE-INPUTS@v2
/// Contract: into_unconsumed_single_use_inputs and into_parts move carried SingleUseWrapper inputs (alongside disposition and cause in PackageHostErrorParts) out by value intact.
/// Arrange: two pre-effect errors carrying secret-backed SingleUseWrapper inputs on AliasLookupQuery.
/// Act: consume one via into_unconsumed_single_use_inputs and the other via into_parts.
/// Assert: both moved SingleUseWrapper maps equal the expected secret-backed wrapper map, and PackageHostErrorParts carries the exact disposition and cause.
#[test]
fn extract_unconsumed_single_use_inputs_and_into_parts_move_wrappers_intact() {
    // Arrange
    let expected_map = BTreeMap::from([(
        PackageHostInputSlot::AliasLookupQuery,
        build_single_use_wrapper(Default::default()),
    )]);
    let err_for_inputs =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                PackageHostInputSlot::AliasLookupQuery,
                build_single_use_wrapper(Default::default()),
            )])),
            ..Default::default()
        });
    let err_for_parts = build_package_host_error(PreEffectRefusalErrorParamsOverrides {
        detail: Some(PreEffectPackageHostRefusalDetail::KeyPayloadMismatch),
        unconsumed_single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::AliasLookupQuery,
            build_single_use_wrapper(Default::default()),
        )])),
    });

    // Act
    let extracted_inputs = err_for_inputs.into_unconsumed_single_use_inputs();
    let parts = err_for_parts.into_parts();

    // Assert
    assert_eq!(extracted_inputs, expected_map);
    assert_eq!(parts.disposition, PackageHostDisposition::ValueRefusal);
    assert_eq!(
        parts.cause,
        PackageHostErrorCause::RefusalDetail(PackageHostRefusalDetail::KeyPayloadMismatch)
    );
    assert_eq!(parts.unconsumed_single_use_inputs, expected_map);
} // extract_unconsumed_single_use_inputs_and_into_parts_move_wrappers_intact

/// Covers: XA-04@v2, BRANCH-EXTRACT-UNCONSUMED-SINGLE-USE-INPUTS@v2
/// Contract: dropping an unrecovered PackageHostError drops its uniquely owned Box<PackageHostErrorInner> so carried SingleUseWrapper inputs and member sources run their Drop implementations in place.
/// Arrange: a pre-effect MemberSource PackageHostError holding a secret-backed SingleUseWrapper and a zero-Arc drop-tracking member error.
/// Act: drop the unrecovered PackageHostError by value without extracting its inputs.
/// Assert: the drop tracker transitions from false before drop to true after drop.
#[test]
fn dropping_unrecovered_error_drops_boxed_inner_and_single_use_inputs() {
    // Arrange
    static INNER_DROPPED: AtomicBool = AtomicBool::new(false);

    #[derive(Debug)]
    struct DropTrackingMemberError;

    impl Display for DropTrackingMemberError {
        fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
            f.write_str("drop_tracking_member_error")
        }
    }

    impl Error for DropTrackingMemberError {}

    impl Drop for DropTrackingMemberError {
        fn drop(&mut self) {
            INNER_DROPPED.store(true, Ordering::SeqCst);
        }
    }

    INNER_DROPPED.store(false, Ordering::SeqCst);
    let unrecovered =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            source: Some(Box::new(DropTrackingMemberError)),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                PackageHostInputSlot::AliasLookupQuery,
                build_single_use_wrapper(Default::default()),
            )])),
            ..Default::default()
        });
    let dropped_before = INNER_DROPPED.load(Ordering::SeqCst);

    // Act
    drop(unrecovered);
    let dropped_after = INNER_DROPPED.load(Ordering::SeqCst);

    // Assert
    assert!(!dropped_before);
    assert!(dropped_after);
} // dropping_unrecovered_error_drops_boxed_inner_and_single_use_inputs

/// Covers: XA-04@v2, PR-01, BRANCH-DISPLAY-AND-DEBUG-MEMBER-SOURCE-SECRET-FREE
/// Contract: Display and Debug on MemberSource PackageHostError, PackageHostErrorCause, and PackageHostErrorParts render package_host, disposition name, member name, member error text, and form-descriptor-only single-use summaries with zero raw secret bytes.
/// Arrange: a MemberSource PackageHostError carrying a secret-canary SingleUseWrapper on LoopbackInboundRequest, then decomposed into PackageHostErrorParts.
/// Act: format Display and Debug on PackageHostError, PackageHostErrorParts, and PackageHostErrorCause.
/// Assert: Display includes package_host, Debug includes struct and cause names, and Display and Debug both include disposition, member name, member label, slot name, and form-descriptor metadata while omitting both ASCII and hex secret canary bytes.
#[test]
fn display_and_debug_member_source_are_secret_free_and_informative() {
    // Arrange
    let secret_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let member_err =
        build_sample_package_host_member_error(SamplePackageHostMemberErrorOverrides {
            label: Some("npm_adapter_socket_refused".to_owned()),
        });
    let err = build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
        source: Some(Box::new(member_err)),
        unconsumed_single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            secret_wrapper,
        )])),
        ..Default::default()
    });

    // Act
    let err_str = format!("{err}");
    let err_dbg = format!("{err:?}");
    let parts = err.into_parts();
    let parts_str = format!("{parts}");
    let parts_dbg = format!("{parts:?}");
    let cause_str = format!("{}", parts.cause);
    let cause_dbg = format!("{:?}", parts.cause);

    // Assert
    for rendered in [&err_str, &parts_str] {
        assert!(rendered.contains("package_host"));
        assert!(rendered.contains("pre_effect_failure"));
        assert!(rendered.contains("npm"));
        assert!(rendered.contains("npm_adapter_socket_refused"));
        assert!(rendered.contains("loopback_inbound_request"));
        assert!(rendered.contains(EXPECTED_SECRET_SINGLE_USE_FORM_DISPLAY));
    }
    assert!(err_dbg.contains("PackageHostError"));
    assert!(parts_dbg.contains("PackageHostErrorParts"));
    for dbg_rendered in [&err_dbg, &parts_dbg] {
        assert!(dbg_rendered.contains("pre_effect_failure"));
        assert!(dbg_rendered.contains("npm"));
        assert!(dbg_rendered.contains("npm_adapter_socket_refused"));
        assert!(dbg_rendered.contains("loopback_inbound_request"));
        assert!(dbg_rendered.contains("AssetScoped"));
        assert!(dbg_rendered.contains("IdentitySigningKey"));
    }
    assert!(cause_str.contains("npm"));
    assert!(cause_str.contains("npm_adapter_socket_refused"));
    assert!(cause_dbg.contains("MemberSource"));
    assert!(cause_dbg.contains("npm"));
    assert!(cause_dbg.contains("npm_adapter_socket_refused"));
    for rendered in [
        &err_str, &err_dbg, &parts_str, &parts_dbg, &cause_str, &cause_dbg,
    ] {
        assert!(!rendered.contains(SECRET_CANARY_ASCII));
        assert!(!rendered.contains(SECRET_CANARY_HEX));
    }
} // display_and_debug_member_source_are_secret_free_and_informative

/// Covers: XA-04@v2, PR-02, BRANCH-OUTER-EQUALITY-CAUSE-AND-TEST-WRAPPER-EQUALITY
/// Contract: PackageHostErrorCause compares MemberSource by member ignoring opaque sources and RefusalDetail by full value equality, and under test configurations PackageHostError and PackageHostErrorParts also compare SingleUseWrapper descriptor and content in constant time.
/// Arrange: pairs of PackageHostErrorCause, PackageHostError, and PackageHostErrorParts differing in opaque source type, disposition, refusal detail, and single-use wrapper secret bytes.
/// Act: compare equal and unequal pairs via PartialEq.
/// Assert: MemberSource with distinct opaque error types for the same member compares equal, MemberSource != RefusalDetail, differing dispositions/details/single-use contents compare unequal, and matching parts/errors compare equal.
#[test]
fn outer_equality_ignores_opaque_source_and_compares_test_single_use_wrappers() {
    // Arrange
    let cause_member_a = PackageHostErrorCause::MemberSource {
        member: PackageHostIdentifier::Npm,
        source: Box::new(build_sample_package_host_member_error(
            SamplePackageHostMemberErrorOverrides {
                label: Some("first_opaque_label".to_owned()),
            },
        )),
    };
    let cause_member_b = PackageHostErrorCause::MemberSource {
        member: PackageHostIdentifier::Npm,
        source: Box::new(PackageHostDeclarationError::EmptyRawRequest),
    };
    let cause_refusal_a =
        PackageHostErrorCause::RefusalDetail(PackageHostRefusalDetail::LiveLeaseConflict);
    let cause_refusal_b =
        PackageHostErrorCause::RefusalDetail(PackageHostRefusalDetail::KeyPayloadMismatch);

    let err_same_member_a =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            source: Some(Box::new(build_sample_package_host_member_error(
                SamplePackageHostMemberErrorOverrides {
                    label: Some("alpha".to_owned()),
                },
            ))),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                build_single_use_wrapper(Default::default()),
            )])),
            ..Default::default()
        });
    let err_same_member_b =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            source: Some(Box::new(PackageHostDeclarationError::EmptyRawRequest)),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                build_single_use_wrapper(Default::default()),
            )])),
            ..Default::default()
        });
    let err_different_disposition =
        build_post_custody_member_package_host_error(Default::default());
    let different_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(vec![0x42_u8; 32]),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let err_different_secret_content =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                different_wrapper,
            )])),
            ..Default::default()
        });

    let parts_a = build_package_host_error_parts(Default::default());
    let parts_b = build_package_host_error_parts(Default::default());
    let parts_diff = build_package_host_error_parts(PackageHostErrorPartsOverrides {
        disposition: Some(PackageHostDisposition::PreEffectFailure),
        cause: Some(PackageHostErrorCause::RefusalDetail(
            PackageHostRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });

    // Act
    let causes_same_member_eq = cause_member_a == cause_member_b;
    let cause_member_vs_refusal_eq = cause_member_a == cause_refusal_a;
    let distinct_refusals_eq = cause_refusal_a == cause_refusal_b;
    let errs_same_member_eq = err_same_member_a == err_same_member_b;
    let errs_diff_disp_eq = err_same_member_a == err_different_disposition;
    let errs_diff_secret_eq = err_same_member_a == err_different_secret_content;
    let parts_matching_eq = parts_a == parts_b;
    let parts_diff_eq = parts_a == parts_diff;

    // Assert
    assert!(causes_same_member_eq);
    assert!(!cause_member_vs_refusal_eq);
    assert!(!distinct_refusals_eq);
    assert!(errs_same_member_eq);
    assert!(!errs_diff_disp_eq);
    assert!(!errs_diff_secret_eq);
    assert!(parts_matching_eq);
    assert!(!parts_diff_eq);
} // outer_equality_ignores_opaque_source_and_compares_test_single_use_wrappers
