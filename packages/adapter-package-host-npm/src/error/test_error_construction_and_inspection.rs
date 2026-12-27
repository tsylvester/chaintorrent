//! Unit tests for [`NpmPackageHostError`] infallible constructors, pointer-size/thread-safety guarantees, non-consuming inspectors, `std::error::Error::source`, and misrouted single-use form inspection in [`super`].

use std::collections::BTreeMap;
use std::error::Error as StdError;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use cas_port::declaration::{CasIdentifier, CasOperationKind};
use cas_port::error::{
    CasDisposition, CasError, CasErrorCauseInput, CasErrorConstructorParamsOverrides,
    CasPostCustodyDisposition, CasPostCustodyMemberErrorParams, CasSampleMemberError,
    CasSampleMemberErrorOverrides, build_cas_error, build_cas_member_error_source,
};
use hashing_port::declaration::HashingIdentifier;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParamsOverrides, HashingErrorOrigin,
    HashingPostCustodyDisposition, HashingSyntheticMemberError,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use package_host_port::declaration::{
    AliasEvidencePolicy, CompetingAssetRootsConstructorParamsOverrides,
    PackageHostDeclarationError, PackageHostIdentifier, PackageHostInputSlot,
    PackageHostOperationKind, ValidatedPackageAliasKeyParamsOverrides, build_competing_asset_roots,
    build_package_alias_key,
};
use package_host_port::error::{PackageHostAuthorityViolation, PackageHostDisposition};
use storage_port::declaration::StorageIdentifier;
use storage_port::error::{
    PostCustodyMemberStorageErrorParamsOverrides, StorageError, StorageErrorOverrides,
    StoragePostCustodyDisposition, SyntheticStorageMemberError,
    build_post_custody_member_storage_error_params, build_storage_error,
};

use crate::declaration::{
    NPM_PACKAGE_HOST_AUTHORITY_SCOPE, NPM_PACKAGE_HOST_MEMBER_IDENTIFIER,
    NpmPackageHostDeclarationError,
};

use super::{
    LocalNpmPackageHostErrorParams, LoopbackTransportFailureKind, MisroutedSingleUseErrorParams,
    NpmPackageHostError, NpmPackageHostErrorCauseRef, NpmPackageHostErrorConstructorParams,
    NpmPackageHostErrorParts, NpmPackageHostErrorRecoverySplit, NpmPackageHostFailureCategory,
    NpmPackageHostInnerFamily, NpmPackageHostLocalCause,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn build_test_secret_single_use(
    fill_byte: u8,
) -> boundary_wrappers::single_use_wrapper::SingleUseWrapper {
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![fill_byte; 32]),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

/// Covers: XA-01, XA-02, XA-04@v2, PR-01, BRANCH-CONSTRUCT-LOCAL-ERROR
/// Contract: NpmPackageHostError is pointer-sized (< 128 bytes), Send + Sync + 'static, and constructed identically via from_local and new(Local) preserving moved misrouted single-use inputs.
/// Arrange: static Send + Sync + 'static assertions plus identical LocalNpmPackageHostErrorParams carrying LoopbackTransport and a secret-backed SingleUseWrapper.
/// Act: construct NpmPackageHostError via from_local and From<NpmPackageHostErrorConstructorParams::Local>.
/// Assert: size_of equals size_of::<usize>() (< 128), both errors are equal, and inspectors report Npm, PreEffectFailure, LoopbackTransport, and present misrouted inputs.
#[test]
fn local_constructors_produce_pointer_sized_thread_safe_error() {
    // Arrange
    assert_send_sync_static::<NpmPackageHostError>();
    assert_send_sync_static::<NpmPackageHostErrorParts>();
    assert_send_sync_static::<NpmPackageHostErrorRecoverySplit>();
    assert_send_sync_static::<LocalNpmPackageHostErrorParams>();
    assert_send_sync_static::<MisroutedSingleUseErrorParams>();
    assert_send_sync_static::<NpmPackageHostErrorConstructorParams>();

    let cause = NpmPackageHostLocalCause::LoopbackTransport {
        operation: PackageHostOperationKind::ServeLoopbackRequest,
        kind: LoopbackTransportFailureKind::BindPermissionDenied,
        bind_port: 4_873,
    };
    let mut map_a = BTreeMap::new();
    map_a.insert(
        PackageHostInputSlot::LoopbackInboundRequest,
        build_test_secret_single_use(0x11),
    );
    let mut map_b = BTreeMap::new();
    map_b.insert(
        PackageHostInputSlot::LoopbackInboundRequest,
        build_test_secret_single_use(0x11),
    );

    // Act
    let via_from_local = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: cause.clone(),
        misrouted_single_use_inputs: map_a,
    });
    let via_new = NpmPackageHostError::from(NpmPackageHostErrorConstructorParams::Local(
        LocalNpmPackageHostErrorParams {
            cause,
            misrouted_single_use_inputs: map_b,
        },
    ));

    // Assert
    assert_eq!(
        std::mem::size_of::<NpmPackageHostError>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<NpmPackageHostError>() < 128);
    assert_eq!(via_from_local, via_new);
    assert_eq!(
        via_from_local.member_identifier(),
        NPM_PACKAGE_HOST_MEMBER_IDENTIFIER
    );
    assert_eq!(
        via_from_local.disposition(),
        PackageHostDisposition::PreEffectFailure
    );
    assert_eq!(
        via_from_local.category(),
        NpmPackageHostFailureCategory::LoopbackTransport
    );
    assert!(via_from_local.has_misrouted_single_use_inputs());
} // local_constructors_produce_pointer_sized_thread_safe_error

/// Covers: XA-02, XA-04@v2, BRANCH-CONSTRUCT-MISROUTED-SINGLE-USE-ERROR
/// Contract: from_misrouted_single_use and new(MisroutedSingleUse) construct a ValueRefusal LeastAuthorityViolation under NPM_PACKAGE_HOST_AUTHORITY_SCOPE and retain the wrapper unconsumed under slot.
/// Arrange: two identical secret-backed SingleUseWrapper values targeted at PackageHostInputSlot::AliasLookupQuery.
/// Act: construct NpmPackageHostError via from_misrouted_single_use and new(MisroutedSingleUse).
/// Assert: both errors match, disposition is ValueRefusal, category is LeastAuthorityRefusal, local_cause records SingleUseInputOnReadOnlySlot, and the wrapper form is retained under slot.
#[test]
fn misrouted_single_use_constructor_records_authority_violation_and_retains_wrapper() {
    // Arrange
    let wrapper_a = build_test_secret_single_use(0x22);
    let expected_form = wrapper_a.form_descriptor();
    let wrapper_b = build_test_secret_single_use(0x22);
    let slot = PackageHostInputSlot::AliasLookupQuery;

    // Act
    let via_direct =
        NpmPackageHostError::from_misrouted_single_use(MisroutedSingleUseErrorParams {
            slot,
            wrapper: wrapper_a,
        });
    let via_new = NpmPackageHostError::new(
        NpmPackageHostErrorConstructorParams::MisroutedSingleUse(MisroutedSingleUseErrorParams {
            slot,
            wrapper: wrapper_b,
        }),
    );

    // Assert
    assert_eq!(via_direct, via_new);
    assert_eq!(
        via_direct.disposition(),
        PackageHostDisposition::ValueRefusal
    );
    assert_eq!(
        via_direct.category(),
        NpmPackageHostFailureCategory::LeastAuthorityRefusal
    );
    assert_eq!(
        via_direct.local_cause(),
        Some(&NpmPackageHostLocalCause::LeastAuthorityViolation {
            scope: NPM_PACKAGE_HOST_AUTHORITY_SCOPE,
            violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
                slot,
                single_use_form: expected_form,
            },
        })
    );
    assert!(via_direct.has_misrouted_single_use_inputs());
    assert_eq!(
        via_direct.misrouted_single_use_forms(),
        BTreeMap::from([(slot, expected_form)])
    );
} // misrouted_single_use_constructor_records_authority_violation_and_retains_wrapper

/// Covers: XA-04@v2, BRANCH-CONSTRUCT-INNER-FAMILY-ERROR
/// Contract: from_hashing_error/From<HashingError>, from_storage_error/From<StorageError>, from_cas_error/From<CasError>, and new(Hashing|Storage|Cas) preserve inner family errors unchanged with zero misrouted single-use wrappers.
/// Arrange: matched pairs of HashingError, StorageError, and CasError fixtures.
/// Act: construct NpmPackageHostError via From<InnerError> and NpmPackageHostError::new(Hashing|Storage|Cas).
/// Assert: paired constructors produce equal errors with has_misrouted_single_use_inputs() == false.
#[test]
fn inner_family_constructors_preserve_errors_with_zero_misrouted_wrappers() {
    // Arrange
    let hashing_a = build_hashing_error(HashingErrorConstructorParamsOverrides::default());
    let hashing_b = build_hashing_error(HashingErrorConstructorParamsOverrides::default());
    let storage_a = build_storage_error(StorageErrorOverrides::default());
    let storage_b = build_storage_error(StorageErrorOverrides::default());
    let cas_a = build_cas_error(CasErrorConstructorParamsOverrides::default());
    let cas_b = build_cas_error(CasErrorConstructorParamsOverrides::default());

    // Act
    let err_h_from = NpmPackageHostError::from(hashing_a);
    let err_h_new =
        NpmPackageHostError::new(NpmPackageHostErrorConstructorParams::Hashing(hashing_b));
    let err_s_from = NpmPackageHostError::from(storage_a);
    let err_s_new =
        NpmPackageHostError::new(NpmPackageHostErrorConstructorParams::Storage(storage_b));
    let err_c_from = NpmPackageHostError::from(cas_a);
    let err_c_new = NpmPackageHostError::new(NpmPackageHostErrorConstructorParams::Cas(cas_b));

    // Assert
    assert_eq!(err_h_from, err_h_new);
    assert_eq!(err_s_from, err_s_new);
    assert_eq!(err_c_from, err_c_new);
    assert!(!err_h_from.has_misrouted_single_use_inputs());
    assert!(!err_s_from.has_misrouted_single_use_inputs());
    assert!(!err_c_from.has_misrouted_single_use_inputs());
} // inner_family_constructors_preserve_errors_with_zero_misrouted_wrappers

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-INSPECT-LOCAL-CAUSE-AND-SOURCE
/// Contract: inspectors expose local cause metadata, competing_roots on PR-02 CompetingAliasRoots, None for all inner-family accessors, and Error::source returning Some exclusively on AdapterDeclaration and PortDeclaration.
/// Arrange: local NpmPackageHostError instances for CompetingAliasRoots, AdapterDeclaration, and PortDeclaration.
/// Act: query all non-consuming inspectors and std::error::Error::source across the three local errors.
/// Assert: competing_roots and metadata match on CompetingAliasRoots with None source, while AdapterDeclaration and PortDeclaration expose downcastable declaration error sources.
#[test]
fn inspectors_and_error_source_behave_accurately_for_local_causes() {
    // Arrange
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let competing_roots =
        build_competing_asset_roots(CompetingAssetRootsConstructorParamsOverrides::default());
    let competing_err = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::CompetingAliasRoots {
            alias_key,
            evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
            competing_roots: competing_roots.clone(),
        },
        misrouted_single_use_inputs: BTreeMap::new(),
    });
    let adapter_decl_err = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::AdapterDeclaration(
            NpmPackageHostDeclarationError::IncompatibleStorageMember {
                actual_identifier: StorageIdentifier::Redb,
            },
        ),
        misrouted_single_use_inputs: BTreeMap::new(),
    });
    let port_decl_err = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::PortDeclaration(
            PackageHostDeclarationError::EmptyRawRequest,
        ),
        misrouted_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let member = competing_err.member_identifier();
    let disposition = competing_err.disposition();
    let category = competing_err.category();
    let cause_ref = competing_err.cause();
    let actual_roots = competing_err.competing_roots();
    let inner_family = competing_err.inner_family();
    let inner_h = competing_err.inner_hashing_error();
    let inner_s = competing_err.inner_storage_error();
    let inner_c = competing_err.inner_cas_error();
    let competing_source = competing_err.source();
    let adapter_source = adapter_decl_err.source();
    let port_source = port_decl_err.source();

    // Assert
    assert_eq!(member, PackageHostIdentifier::Npm);
    assert_eq!(disposition, PackageHostDisposition::ValueRefusal);
    assert_eq!(category, NpmPackageHostFailureCategory::CompetingAliasRoots);
    assert!(matches!(
        cause_ref,
        NpmPackageHostErrorCauseRef::Local(NpmPackageHostLocalCause::CompetingAliasRoots { .. })
    ));
    assert_eq!(actual_roots, Some(&competing_roots));
    assert_eq!(inner_family, None);
    assert_eq!(inner_h, None);
    assert_eq!(inner_s, None);
    assert_eq!(inner_c, None);
    assert!(competing_source.is_none());

    let Some(adapter_src) = adapter_source else {
        panic!("AdapterDeclaration must surface Some(source)");
    };
    assert_eq!(
        adapter_src.downcast_ref::<NpmPackageHostDeclarationError>(),
        Some(&NpmPackageHostDeclarationError::IncompatibleStorageMember {
            actual_identifier: StorageIdentifier::Redb,
        })
    );

    let Some(port_src) = port_source else {
        panic!("PortDeclaration must surface Some(source)");
    };
    assert_eq!(
        port_src.downcast_ref::<PackageHostDeclarationError>(),
        Some(&PackageHostDeclarationError::EmptyRawRequest)
    );
} // inspectors_and_error_source_behave_accurately_for_local_causes

/// Covers: XA-04@v2, BRANCH-INSPECT-INNER-FAMILY-CAUSE-AND-SOURCE
/// Contract: inspectors expose inner_family, exact inner_*_error reference, mapped disposition, None for local_cause/competing_roots, and Error::source downcastable to HashingError, StorageError, or CasError with intact nested opaque sources.
/// Arrange: post-custody HashingError, StorageError, and CasError fixtures carrying distinct synthetic member errors.
/// Act: wrap each inner error into NpmPackageHostError via from_hashing_error, from_storage_error, and from_cas_error.
/// Assert: every inspector, mapped disposition, nested downcast, and Error::source matches the exact inner family error.
#[test]
fn inspectors_and_error_source_preserve_inner_hashing_storage_and_cas_errors() {
    // Arrange
    let hashing_inner = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PostCustodyMember {
            disposition: HashingPostCustodyDisposition::SettledPostEffect,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(
                HashingSyntheticMemberErrorOverrides {
                    detail_code: Some(777),
                    ..Default::default()
                },
            )),
        }),
    });
    let storage_inner =
        StorageError::from_post_custody_member(build_post_custody_member_storage_error_params(
            PostCustodyMemberStorageErrorParamsOverrides {
                disposition: Some(StoragePostCustodyDisposition::AmbiguousInFlightFailure),
                ..Default::default()
            },
        ));
    let cas_inner = CasError::from_post_custody_member(CasPostCustodyMemberErrorParams {
        disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
        operation: cas_port::error::CasIrreversibleOperationTarget::FinalizeCommit,
        member: CasIdentifier::Filesystem,
        source: build_cas_member_error_source(CasSampleMemberErrorOverrides { code: Some(509) }),
    });

    // Act
    let err_h = NpmPackageHostError::from_hashing_error(hashing_inner);
    let err_s = NpmPackageHostError::from_storage_error(storage_inner);
    let err_c = NpmPackageHostError::from_cas_error(cas_inner);

    // Assert: Hashing
    assert_eq!(
        err_h.category(),
        NpmPackageHostFailureCategory::InnerHashing
    );
    assert_eq!(
        err_h.disposition(),
        PackageHostDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        err_h.inner_family(),
        Some(NpmPackageHostInnerFamily::Hashing)
    );
    assert_eq!(err_h.local_cause(), None);
    assert_eq!(err_h.competing_roots(), None);
    assert!(matches!(
        err_h.cause(),
        NpmPackageHostErrorCauseRef::Hashing(_)
    ));
    assert!(err_h.inner_storage_error().is_none());
    assert!(err_h.inner_cas_error().is_none());
    let Some(h_ref) = err_h.inner_hashing_error() else {
        panic!("expected inner HashingError");
    };
    assert_eq!(
        h_ref
            .downcast_member_source::<HashingSyntheticMemberError>()
            .map(|e| e.detail_code),
        Some(777)
    );
    let Some(h_src) = err_h.source() else {
        panic!("expected Error::source on InnerHashing");
    };
    assert!(h_src.downcast_ref::<HashingError>().is_some());

    // Assert: Storage
    assert_eq!(
        err_s.category(),
        NpmPackageHostFailureCategory::InnerStorage
    );
    assert_eq!(
        err_s.disposition(),
        PackageHostDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        err_s.inner_family(),
        Some(NpmPackageHostInnerFamily::Storage)
    );
    assert!(matches!(
        err_s.cause(),
        NpmPackageHostErrorCauseRef::Storage(_)
    ));
    assert!(err_s.inner_hashing_error().is_none());
    assert!(err_s.inner_cas_error().is_none());
    let Some(s_ref) = err_s.inner_storage_error() else {
        panic!("expected inner StorageError");
    };
    assert!(
        s_ref
            .downcast_member_source::<SyntheticStorageMemberError>()
            .is_some()
    );
    let Some(s_src) = err_s.source() else {
        panic!("expected Error::source on InnerStorage");
    };
    assert!(s_src.downcast_ref::<StorageError>().is_some());

    // Assert: Cas
    assert_eq!(err_c.category(), NpmPackageHostFailureCategory::InnerCas);
    assert_eq!(
        err_c.disposition(),
        PackageHostDisposition::SettledPostEffectFailure
    );
    assert_eq!(err_c.inner_family(), Some(NpmPackageHostInnerFamily::Cas));
    assert!(matches!(err_c.cause(), NpmPackageHostErrorCauseRef::Cas(_)));
    assert!(err_c.inner_hashing_error().is_none());
    assert!(err_c.inner_storage_error().is_none());
    let Some(c_ref) = err_c.inner_cas_error() else {
        panic!("expected inner CasError");
    };
    assert_eq!(
        c_ref
            .downcast_member_source::<CasSampleMemberError>()
            .map(|e| e.code),
        Some(509)
    );
    let Some(c_src) = err_c.source() else {
        panic!("expected Error::source on InnerCas");
    };
    assert!(c_src.downcast_ref::<CasError>().is_some());

    // Also check a pre-effect CasError maps to ValueRefusal
    let cas_pre = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::ServeHit),
        cause: Some(CasErrorCauseInput::Member {
            identifier: CasIdentifier::Filesystem,
            source: build_cas_member_error_source(CasSampleMemberErrorOverrides::default()),
        }),
        unconsumed_single_use_ticket: Some(None),
    });
    let err_c_pre = NpmPackageHostError::from_cas_error(cas_pre);
    assert_eq!(
        err_c_pre.disposition(),
        PackageHostDisposition::ValueRefusal
    );
} // inspectors_and_error_source_preserve_inner_hashing_storage_and_cas_errors

/// Covers: XA-02, XA-04@v2, BRANCH-INSPECT-MISROUTED-SINGLE-USE-FORMS
/// Contract: has_misrouted_single_use_inputs and misrouted_single_use_forms return deterministic slot-ordered SingleUseFormDescriptor projections without reading payload bytes.
/// Arrange: an NpmPackageHostError carrying two SingleUseWrappers inserted in reverse slot order and an empty local error.
/// Act: inspect misrouted_single_use_forms() and collect its keys in iteration order.
/// Assert: empty error reports false/empty while populated error yields deterministic ascending slot order with exact descriptors.
#[test]
fn misrouted_single_use_forms_preserve_deterministic_slot_order() {
    // Arrange
    let w_packument = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 16,
        }),
        material: Some(SingleUseMaterial::Public(vec![0x41; 16])),
    });
    let f_packument = w_packument.form_descriptor();
    let w_loopback = build_test_secret_single_use(0x33);
    let f_loopback = w_loopback.form_descriptor();

    let mut inputs = BTreeMap::new();
    inputs.insert(PackageHostInputSlot::PackumentSynthesisInput, w_packument);
    inputs.insert(PackageHostInputSlot::LoopbackInboundRequest, w_loopback);

    let err_with_inputs = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::MalformedHttpRequest {
            operation: PackageHostOperationKind::ServeLoopbackRequest,
            raw_byte_length: 12,
        },
        misrouted_single_use_inputs: inputs,
    });
    let err_empty = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::MalformedHttpRequest {
            operation: PackageHostOperationKind::ServeLoopbackRequest,
            raw_byte_length: 12,
        },
        misrouted_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let forms = err_with_inputs.misrouted_single_use_forms();
    let ordered_slots: Vec<_> = forms.keys().copied().collect();

    // Assert
    assert!(!err_empty.has_misrouted_single_use_inputs());
    assert!(err_empty.misrouted_single_use_forms().is_empty());
    assert!(err_with_inputs.has_misrouted_single_use_inputs());
    assert_eq!(
        ordered_slots,
        vec![
            PackageHostInputSlot::LoopbackInboundRequest,
            PackageHostInputSlot::PackumentSynthesisInput,
        ]
    );
    assert_eq!(
        forms.get(&PackageHostInputSlot::LoopbackInboundRequest),
        Some(&f_loopback)
    );
    assert_eq!(
        forms.get(&PackageHostInputSlot::PackumentSynthesisInput),
        Some(&f_packument)
    );
} // misrouted_single_use_forms_preserve_deterministic_slot_order
