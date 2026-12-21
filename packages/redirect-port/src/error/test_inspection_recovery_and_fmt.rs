//! Unit tests for [`super::RedirectError`] delegation, bounded source-chain traversal, and consuming single-use recovery.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::MerkleCommitmentError;

use crate::declaration::RedirectDeclarationError;

use super::interface::{
    MAX_ERROR_SOURCE_CHAIN_DEPTH, RedirectDisposition, RedirectError, RedirectErrorAdmissionError,
    RedirectErrorCause, RedirectErrorCauseKind, RedirectErrorValidationError,
    RedirectLiveRefusalDetail, RedirectPreEffectDisposition, RedirectReceiptSlot,
    RedirectRefusalDetail,
};
use super::mock::{
    RedirectErrorConstructorParamsOverrides, RedirectErrorPartsOverrides,
    RedirectErrorSingleUseSplitOverrides, RedirectPreEffectMemberErrorParamsOverrides,
    RedirectPreEffectRefusalDetailParamsOverrides, SampleRedirectMemberError,
    SampleRedirectMemberErrorOverrides, build_redirect_error, build_redirect_error_parts,
    build_redirect_error_single_use_split, build_redirect_pre_effect_member_error_params,
    build_redirect_pre_effect_refusal_detail_params, build_sample_redirect_member_error,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct DeepLeafError {
    marker: u16,
}

impl Display for DeepLeafError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "deep leaf error {}", self.marker)
    }
}

impl Error for DeepLeafError {}

#[derive(Debug)]
struct ChainHopError {
    inner: Box<dyn Error + Send + Sync + 'static>,
}

impl Display for ChainHopError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("chain hop wrapper")
    }
}

impl Error for ChainHopError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.inner.as_ref())
    }
}

#[derive(Debug)]
struct CyclicSourceError;

impl Display for CyclicSourceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("cyclic source error")
    }
}

impl Error for CyclicSourceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self)
    }
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-07, IC-06, XA-04, BRANCH-ERROR-DISPOSITION-CAUSE-AND-MEMBER-DELEGATION
/// Contract: RedirectError delegates disposition, cause_kind, cause, refusal_detail, declaration_error, member_source, and downcast_member_source consistently, and all error types satisfy Send + Sync + 'static.
/// Arrange: one MemberSource RedirectError and one ReceiptFormRefusal RedirectError carrying Some(RedirectDeclarationError).
/// Act: evaluate every accessor on both errors and verify Send + Sync + 'static compile-time bounds.
/// Assert: member error returns MemberSource and downcasts SampleRedirectMemberError while refusal error returns RefusalDetail, Some(detail), and Some(declaration_error).
#[test]
fn redirect_error_delegates_disposition_cause_declaration_error_and_member_source() {
    // Arrange
    assert_send_sync_static::<RedirectError>();
    assert_send_sync_static::<RedirectErrorCause>();
    assert_send_sync_static::<RedirectErrorAdmissionError>();
    assert_send_sync_static::<RedirectErrorValidationError>();

    let member = build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides {
        code: Some(604_u16),
        message: Some("npmrc_drift_detected".to_owned()),
    });
    let member_err = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: Some(RedirectErrorCause::MemberSource(Box::new(member.clone()))),
        unconsumed_single_use: Some(None),
    });
    let decl_err = RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 443_u16 };
    let refusal_err = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    declaration_error: Some(decl_err.clone()),
                }),
                unconsumed_single_use: Some(None),
            },
        ),
    );

    // Act
    let member_tuple = (
        member_err.disposition(),
        member_err.cause_kind(),
        member_err.cause().cause_kind(),
        member_err.refusal_detail().cloned(),
        member_err.declaration_error().cloned(),
        member_err.member_source().is_some(),
        member_err
            .downcast_member_source::<SampleRedirectMemberError>()
            .cloned(),
    );
    let refusal_tuple = (
        refusal_err.disposition(),
        refusal_err.cause_kind(),
        refusal_err.cause().cause_kind(),
        refusal_err.refusal_detail().cloned(),
        refusal_err.declaration_error().cloned(),
        refusal_err.member_source().is_none(),
        refusal_err
            .downcast_member_source::<SampleRedirectMemberError>()
            .cloned(),
    );

    // Assert
    assert_eq!(
        member_tuple,
        (
            RedirectDisposition::PreEffectFailure,
            RedirectErrorCauseKind::MemberSource,
            RedirectErrorCauseKind::MemberSource,
            None,
            None,
            true,
            Some(member),
        )
    );
    assert_eq!(
        refusal_tuple,
        (
            RedirectDisposition::ValueRefusal,
            RedirectErrorCauseKind::RefusalDetail,
            RedirectErrorCauseKind::RefusalDetail,
            Some(RedirectRefusalDetail::ReceiptFormRefusal {
                expected_slot: RedirectReceiptSlot::InputScopeTarget,
                declaration_error: Some(decl_err.clone()),
            }),
            Some(decl_err),
            true,
            None,
        )
    );
} // redirect_error_delegates_disposition_cause_declaration_error_and_member_source

/// Covers: SI-07, IC-06, XA-04, BRANCH-ERROR-FIND-SOURCE-IN-CHAIN-HIT
/// Contract: find_source_in_chain locates matching ancestor errors up to exact depth MAX_ERROR_SOURCE_CHAIN_DEPTH across member sources, RedirectDeclarationError, and upstream wrapper/product errors.
/// Arrange: ReceiptFormRefusal errors wrapping SecretWrapperError, SingleUseWrapperError, IdempotencyPrimitiveError, DeploymentIdentityError, and MerkleCommitmentError, plus a MemberSource chain of exact depth MAX_ERROR_SOURCE_CHAIN_DEPTH (32).
/// Act: call find_source_in_chain::<E>() for each nested upstream error type and for DeepLeafError at hop 32.
/// Assert: every upstream error and the hop-32 DeepLeafError are recovered intact by shared reference.
#[test]
fn find_source_in_chain_recovers_declaration_upstream_and_max_depth_errors() {
    // Arrange
    let secret_inner = SecretWrapperError::EmptyDigestKey;
    let single_use_inner = SingleUseWrapperError::ZeroDeclaredByteLength;
    let idempotency_inner = IdempotencyPrimitiveError::ZeroFencingToken;
    let deployment_inner = DeploymentIdentityError::EmptyProductEncoding;
    let merkle_inner = MerkleCommitmentError::EmptyCanonicalEncoding;

    let err_secret = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    declaration_error: Some(RedirectDeclarationError::SecretWrapper(secret_inner)),
                }),
                unconsumed_single_use: Some(None),
            },
        ),
    );
    let err_single_use = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    declaration_error: Some(RedirectDeclarationError::SingleUseWrapper(
                        single_use_inner,
                    )),
                }),
                unconsumed_single_use: Some(None),
            },
        ),
    );
    let err_idempotency = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    declaration_error: Some(RedirectDeclarationError::IdempotencyPrimitive(
                        idempotency_inner,
                    )),
                }),
                unconsumed_single_use: Some(None),
            },
        ),
    );
    let err_deployment = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    declaration_error: Some(RedirectDeclarationError::DeploymentIdentity(
                        deployment_inner.clone(),
                    )),
                }),
                unconsumed_single_use: Some(None),
            },
        ),
    );
    let err_merkle = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    declaration_error: Some(RedirectDeclarationError::MerkleCommitment(
                        merkle_inner.clone(),
                    )),
                }),
                unconsumed_single_use: Some(None),
            },
        ),
    );
    let mut max_depth_chain: Box<dyn Error + Send + Sync + 'static> =
        Box::new(DeepLeafError { marker: 32_u16 });
    for _ in 1..MAX_ERROR_SOURCE_CHAIN_DEPTH {
        max_depth_chain = Box::new(ChainHopError {
            inner: max_depth_chain,
        });
    }
    let err_at_max_depth =
        RedirectError::from_pre_effect_member(build_redirect_pre_effect_member_error_params(
            RedirectPreEffectMemberErrorParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
                member_source: Some(max_depth_chain),
                unconsumed_single_use: Some(None),
            },
        ));

    // Act
    let found_decl = err_secret
        .find_source_in_chain::<RedirectDeclarationError>()
        .cloned();
    let found_secret = err_secret
        .find_source_in_chain::<SecretWrapperError>()
        .copied();
    let found_single_use = err_single_use
        .find_source_in_chain::<SingleUseWrapperError>()
        .copied();
    let found_idempotency = err_idempotency
        .find_source_in_chain::<IdempotencyPrimitiveError>()
        .cloned();
    let found_deployment = err_deployment
        .find_source_in_chain::<DeploymentIdentityError>()
        .cloned();
    let found_merkle = err_merkle
        .find_source_in_chain::<MerkleCommitmentError>()
        .cloned();
    let found_max_depth = err_at_max_depth
        .find_source_in_chain::<DeepLeafError>()
        .cloned();

    // Assert
    assert_eq!(
        found_decl,
        Some(RedirectDeclarationError::SecretWrapper(secret_inner))
    );
    assert_eq!(found_secret, Some(secret_inner));
    assert_eq!(found_single_use, Some(single_use_inner));
    assert_eq!(found_idempotency, Some(idempotency_inner));
    assert_eq!(found_deployment, Some(deployment_inner));
    assert_eq!(found_merkle, Some(merkle_inner));
    assert_eq!(found_max_depth, Some(DeepLeafError { marker: 32_u16 }));
} // find_source_in_chain_recovers_declaration_upstream_and_max_depth_errors

/// Covers: SI-07, XA-04, BRANCH-ERROR-FIND-SOURCE-IN-CHAIN-EXHAUSTED-OR-BOUNDED
/// Contract: find_source_in_chain returns None when no ancestor matches, when the matching error lies beyond MAX_ERROR_SOURCE_CHAIN_DEPTH hops, or when an external Error::source implementation is cyclic.
/// Arrange: a RefusalDetail with None source, a MemberSource chain of depth MAX_ERROR_SOURCE_CHAIN_DEPTH + 1 (33), and a MemberSource wrapping CyclicSourceError.
/// Act: invoke find_source_in_chain::<DeepLeafError>() on all three errors.
/// Assert: all three return None and terminate deterministically within MAX_ERROR_SOURCE_CHAIN_DEPTH hops.
#[test]
fn find_source_in_chain_returns_none_when_absent_past_depth_cap_or_cyclic() {
    // Arrange
    let no_source_err = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::KeyPayloadMismatch),
                unconsumed_single_use: Some(None),
            },
        ),
    );
    let mut too_deep_chain: Box<dyn Error + Send + Sync + 'static> =
        Box::new(DeepLeafError { marker: 33_u16 });
    for _ in 1..MAX_ERROR_SOURCE_CHAIN_DEPTH.saturating_add(1) {
        too_deep_chain = Box::new(ChainHopError {
            inner: too_deep_chain,
        });
    }
    let too_deep_err =
        RedirectError::from_pre_effect_member(build_redirect_pre_effect_member_error_params(
            RedirectPreEffectMemberErrorParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
                member_source: Some(too_deep_chain),
                unconsumed_single_use: Some(None),
            },
        ));
    let cyclic_err =
        RedirectError::from_pre_effect_member(build_redirect_pre_effect_member_error_params(
            RedirectPreEffectMemberErrorParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
                member_source: Some(Box::new(CyclicSourceError)),
                unconsumed_single_use: Some(None),
            },
        ));

    // Act
    let absent_found = no_source_err.find_source_in_chain::<DeepLeafError>();
    let too_deep_found = too_deep_err.find_source_in_chain::<DeepLeafError>();
    let cyclic_found = cyclic_err.find_source_in_chain::<DeepLeafError>();

    // Assert
    assert_eq!(absent_found, None);
    assert_eq!(too_deep_found, None);
    assert_eq!(cyclic_found, None);
} // find_source_in_chain_returns_none_when_absent_past_depth_cap_or_cyclic

/// Covers: SI-07, IC-06, XA-04, BRANCH-ERROR-SINGLE-USE-DESCRIPTOR-INSPECTION
/// Contract: has_unconsumed_single_use, unconsumed_single_use_form, and unconsumed_secret_form project (false, None, None) when absent, (true, Some(pub_form), None) on PublicUnscoped, and (true, Some(sec_su_form), Some(secret_form)) on secret-backed SingleUseWrapper without consuming self.
/// Arrange: three RedirectError values holding None, a PublicUnscoped PresenceConfirmationNonce SingleUseWrapper, and an AssetScoped WrappingKey SingleUseWrapper.
/// Act: evaluate has_unconsumed_single_use, unconsumed_single_use_form, and unconsumed_secret_form on all three errors.
/// Assert: each triple matches the expected descriptor projection without consuming the errors.
#[test]
fn single_use_descriptor_inspection_projects_absent_public_and_secret_forms() {
    // Arrange
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 20,
    };
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let secret_su_form = SingleUseFormDescriptor::AssetScoped { secret_form };

    let none_err = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: None,
        unconsumed_single_use: Some(None),
    });
    let public_err = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::ValueRefusal),
        cause: None,
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(public_form),
                material: None,
            },
        ))),
    });
    let secret_err = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: None,
        unconsumed_single_use: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_su_form),
                material: None,
            },
        ))),
    });

    // Act
    let none_triple = (
        none_err.has_unconsumed_single_use(),
        none_err.unconsumed_single_use_form(),
        none_err.unconsumed_secret_form(),
    );
    let public_triple = (
        public_err.has_unconsumed_single_use(),
        public_err.unconsumed_single_use_form(),
        public_err.unconsumed_secret_form(),
    );
    let secret_triple = (
        secret_err.has_unconsumed_single_use(),
        secret_err.unconsumed_single_use_form(),
        secret_err.unconsumed_secret_form(),
    );

    // Assert
    assert_eq!(none_triple, (false, None, None));
    assert_eq!(public_triple, (true, Some(public_form), None));
    assert_eq!(
        secret_triple,
        (true, Some(secret_su_form), Some(secret_form))
    );
} // single_use_descriptor_inspection_projects_absent_public_and_secret_forms

/// Covers: SI-07, IC-06, XA-04, BRANCH-ERROR-CONSUMING-SINGLE-USE-RECOVERY
/// Contract: into_unconsumed_single_use moves out the wrapper, take_unconsumed_single_use splits out Option<SingleUseWrapper> while preserving RedirectError and its opaque member source intact with None remaining, and into_parts decomposes all three fields.
/// Arrange: three RedirectError instances built with SampleRedirectMemberError { code: 808 } and known 16-byte SingleUseWrapper payloads.
/// Act: consume the three errors with into_unconsumed_single_use, take_unconsumed_single_use, and into_parts.
/// Assert: every recovered wrapper matches by constant-time equality, take_unconsumed_single_use preserves disposition and SampleRedirectMemberError downcast while clearing unconsumed_single_use to None, and into_parts matches build_redirect_error_parts.
#[test]
fn consuming_single_use_recovery_preserves_error_cause_and_moves_wrapper_once() {
    // Arrange
    let presence_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let member = build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides {
        code: Some(808_u16),
        message: Some("pre_effect_lock_busy".to_owned()),
    });
    let err_into = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: Some(RedirectErrorCause::MemberSource(Box::new(member.clone()))),
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0xA1_u8; 16])),
            },
        ))),
    });
    let err_split = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: Some(RedirectErrorCause::MemberSource(Box::new(member.clone()))),
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0xA2_u8; 16])),
            },
        ))),
    });
    let err_parts = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: Some(RedirectErrorCause::MemberSource(Box::new(member.clone()))),
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0xA3_u8; 16])),
            },
        ))),
    });

    // Act
    let extracted_only = err_into.into_unconsumed_single_use();
    let split = err_split.take_unconsumed_single_use();
    let parts = err_parts.into_parts();

    // Assert
    assert_eq!(
        extracted_only,
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0xA1_u8; 16])),
            },
        ))
    );

    let expected_split =
        build_redirect_error_single_use_split(RedirectErrorSingleUseSplitOverrides {
            error: Some(build_redirect_error(
                RedirectErrorConstructorParamsOverrides {
                    disposition: Some(RedirectDisposition::PreEffectFailure),
                    cause: Some(RedirectErrorCause::MemberSource(Box::new(member.clone()))),
                    unconsumed_single_use: Some(None),
                },
            )),
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(presence_form),
                    material: Some(SingleUseMaterial::Public(vec![0xA2_u8; 16])),
                },
            ))),
        });
    assert_eq!(split, expected_split);
    assert!(!split.error.has_unconsumed_single_use());
    assert_eq!(
        split
            .error
            .downcast_member_source::<SampleRedirectMemberError>(),
        Some(&member)
    );

    let expected_parts = build_redirect_error_parts(RedirectErrorPartsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: Some(RedirectErrorCause::MemberSource(Box::new(member.clone()))),
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0xA3_u8; 16])),
            },
        ))),
    });
    assert_eq!(parts, expected_parts);
    assert_eq!(
        parts
            .cause
            .downcast_member_source::<SampleRedirectMemberError>(),
        Some(&member)
    );
} // consuming_single_use_recovery_preserves_error_cause_and_moves_wrapper_once
