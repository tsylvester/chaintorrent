//! Unit tests for `test-support` constant-time equality (`ct_eq` and `==`) across all secret views, secret/single-use products, and `*CommitError` types (`CR-07@v2`).

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use subtle::ConstantTimeEq;

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_deployment_id, build_deployment_id_view, build_parameter_set_digest,
    build_parameter_set_digest_view,
};
use crate::piece_geometry::{
    CounterLayout, GroupIndexConstructorParamsOverrides, build_group_index,
};

use super::mock::{wrap_derived_key_bytes, wrap_piece_group_key_bytes};
use super::{
    AES_256_PIECE_GROUP_KEY_BYTES, C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleAndKeyFormsError,
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    EncapsulatedKeyViewOverrides, PieceGroupKeyFormDescriptor,
    PieceGroupKeyProductConstructorParamsOverrides, PieceGroupKeyViewOverrides,
    SingleUseEncapsulatedKeyCommitErrorOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyCommitErrorOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_product,
    build_encapsulated_key_view, build_piece_group_key_product, build_piece_group_key_view,
    build_single_use_encapsulated_key_commit_error, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_commit_error, build_single_use_piece_group_key_product,
};

/// Covers: CR-07@v2, BRANCH-TEST-CT-EQ-MATCH, BRANCH-TEST-CT-EQ-MISMATCH
/// Contract: under test-support, ConstantTimeEq (ct_eq) and PartialEq (==) return Choice(1)/true for matching secret views, secret/single-use products, and *CommitError values, and Choice(0)/false when form descriptors, non-secret metadata (ParameterSetDigest, DeploymentId, GroupIndex, CounterLayout, or reason), or secret bytes alone differ.
/// Arrange: matching pairs, metadata/form/reason differing pairs, and secret-byte-only differing pairs across EncapsulatedKeyView, PieceGroupKeyView, EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct, PieceGroupKeyProduct, SingleUsePieceGroupKeyProduct, SingleUseEncapsulatedKeyCommitError, and SingleUsePieceGroupKeyCommitError.
/// Act: evaluate ct_eq and == across every matching pair, every form/metadata/reason difference, and every secret-byte-only difference across all 8 secret-bearing types.
/// Assert: every matching pair yields Choice::unwrap_u8() == 1 and == true, and every form, metadata, reason, or secret-byte-only difference across all 8 types yields Choice::unwrap_u8() == 0 and !=.
#[test]
fn test_support_constant_time_equality_matches_identical_and_rejects_metadata_and_secret_only_diffs()
 {
    // Arrange
    let alt_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    });
    let alt_dep = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0xDD_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let alt_group = build_group_index(GroupIndexConstructorParamsOverrides { index: Some(7) });
    let alt_ek_secret = wrap_derived_key_bytes(vec![0x19_u8; C12_MP_ENCAPSULATED_KEY_BYTES]);
    let alt_pgk_secret = wrap_piece_group_key_bytes(vec![0x28_u8; AES_256_PIECE_GROUP_KEY_BYTES]);

    let ek_view_1 = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        ..EncapsulatedKeyViewOverrides::default()
    });
    let ek_view_2 = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        ..EncapsulatedKeyViewOverrides::default()
    });
    let ek_view_diff_form = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
        ..EncapsulatedKeyViewOverrides::default()
    });
    let ek_view_diff_digest = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        parameter_set_digest: Some(alt_digest),
        key_material: None,
    });
    let ek_view_diff_secret = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        parameter_set_digest: None,
        key_material: Some(alt_ek_secret.clone()),
    });

    let pgk_view_1 = build_piece_group_key_view(PieceGroupKeyViewOverrides::default());
    let pgk_view_2 = build_piece_group_key_view(PieceGroupKeyViewOverrides::default());
    let pgk_view_diff_layout = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        ..PieceGroupKeyViewOverrides::default()
    });
    let pgk_view_diff_dep = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        deployment_id: Some(alt_dep),
        ..PieceGroupKeyViewOverrides::default()
    });
    let pgk_view_diff_group = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        group_index: Some(alt_group),
        ..PieceGroupKeyViewOverrides::default()
    });
    let pgk_view_diff_secret = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        key_material: Some(alt_pgk_secret.clone()),
        ..PieceGroupKeyViewOverrides::default()
    });

    let ek_1 = build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
        form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        view: None,
    });
    let ek_2 = ek_1.clone();
    let ek_diff_form =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
            view: None,
        });
    let ek_diff_secret =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: Some(ek_view_diff_secret.clone()),
        });

    let su_ek_1 = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: None,
        },
    );
    let su_ek_2 = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: None,
        },
    );
    let su_ek_diff_form = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement),
            view: None,
        },
    );
    let su_ek_diff_secret = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: Some(ek_view_diff_secret.clone()),
        },
    );

    let pgk_1 =
        build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides::default());
    let pgk_2 = pgk_1.clone();
    let pgk_diff_form =
        build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
            view: None,
        });
    let pgk_diff_secret =
        build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: Some(pgk_view_diff_secret.clone()),
        });

    let su_pgk_1 = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    );
    let su_pgk_2 = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
    );
    let su_pgk_diff_form = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
            view: None,
        },
    );
    let su_pgk_diff_secret = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: Some(pgk_view_diff_secret.clone()),
        },
    );

    let ek_err_1 = build_single_use_encapsulated_key_commit_error(
        SingleUseEncapsulatedKeyCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                    ),
                    view: None,
                },
            )),
        },
    );
    let ek_err_2 = build_single_use_encapsulated_key_commit_error(
        SingleUseEncapsulatedKeyCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                    ),
                    view: None,
                },
            )),
        },
    );
    let ek_err_diff_reason = build_single_use_encapsulated_key_commit_error(
        SingleUseEncapsulatedKeyCommitErrorOverrides {
            reason: Some(CapsuleAndKeyFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::EntitlementScope,
                },
            )),
            unconsumed: Some(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                    ),
                    view: None,
                },
            )),
        },
    );
    let ek_err_diff_secret = build_single_use_encapsulated_key_commit_error(
        SingleUseEncapsulatedKeyCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                    ),
                    view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                        form_descriptor: Some(
                            EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
                        ),
                        parameter_set_digest: None,
                        key_material: Some(alt_ek_secret),
                    })),
                },
            )),
        },
    );

    let pgk_err_1 = build_single_use_piece_group_key_commit_error(
        SingleUsePieceGroupKeyCommitErrorOverrides::default(),
    );
    let pgk_err_2 = build_single_use_piece_group_key_commit_error(
        SingleUsePieceGroupKeyCommitErrorOverrides::default(),
    );
    let pgk_err_diff_reason =
        build_single_use_piece_group_key_commit_error(SingleUsePieceGroupKeyCommitErrorOverrides {
            reason: Some(CapsuleAndKeyFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                },
            )),
            unconsumed: None,
        });
    let pgk_err_diff_secret =
        build_single_use_piece_group_key_commit_error(SingleUsePieceGroupKeyCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        key_material: Some(alt_pgk_secret),
                        ..PieceGroupKeyViewOverrides::default()
                    })),
                },
            )),
        });

    // Act
    let matching_choices = [
        ek_view_1.ct_eq(&ek_view_2).unwrap_u8(),
        pgk_view_1.ct_eq(&pgk_view_2).unwrap_u8(),
        ek_1.ct_eq(&ek_2).unwrap_u8(),
        su_ek_1.ct_eq(&su_ek_2).unwrap_u8(),
        pgk_1.ct_eq(&pgk_2).unwrap_u8(),
        su_pgk_1.ct_eq(&su_pgk_2).unwrap_u8(),
        ek_err_1.ct_eq(&ek_err_2).unwrap_u8(),
        pgk_err_1.ct_eq(&pgk_err_2).unwrap_u8(),
    ];
    let mismatch_choices = [
        ek_view_1.ct_eq(&ek_view_diff_form).unwrap_u8(),
        ek_view_1.ct_eq(&ek_view_diff_digest).unwrap_u8(),
        ek_view_1.ct_eq(&ek_view_diff_secret).unwrap_u8(),
        pgk_view_1.ct_eq(&pgk_view_diff_layout).unwrap_u8(),
        pgk_view_1.ct_eq(&pgk_view_diff_dep).unwrap_u8(),
        pgk_view_1.ct_eq(&pgk_view_diff_group).unwrap_u8(),
        pgk_view_1.ct_eq(&pgk_view_diff_secret).unwrap_u8(),
        ek_1.ct_eq(&ek_diff_form).unwrap_u8(),
        ek_1.ct_eq(&ek_diff_secret).unwrap_u8(),
        su_ek_1.ct_eq(&su_ek_diff_form).unwrap_u8(),
        su_ek_1.ct_eq(&su_ek_diff_secret).unwrap_u8(),
        pgk_1.ct_eq(&pgk_diff_form).unwrap_u8(),
        pgk_1.ct_eq(&pgk_diff_secret).unwrap_u8(),
        su_pgk_1.ct_eq(&su_pgk_diff_form).unwrap_u8(),
        su_pgk_1.ct_eq(&su_pgk_diff_secret).unwrap_u8(),
        ek_err_1.ct_eq(&ek_err_diff_reason).unwrap_u8(),
        ek_err_1.ct_eq(&ek_err_diff_secret).unwrap_u8(),
        pgk_err_1.ct_eq(&pgk_err_diff_reason).unwrap_u8(),
        pgk_err_1.ct_eq(&pgk_err_diff_secret).unwrap_u8(),
    ];

    // Assert
    assert_eq!(matching_choices, [1_u8; 8]);
    assert_eq!(mismatch_choices, [0_u8; 19]);
    assert_eq!(ek_view_1, ek_view_2);
    assert_ne!(ek_view_1, ek_view_diff_form);
    assert_ne!(ek_view_1, ek_view_diff_digest);
    assert_ne!(ek_view_1, ek_view_diff_secret);
    assert_eq!(pgk_view_1, pgk_view_2);
    assert_ne!(pgk_view_1, pgk_view_diff_layout);
    assert_ne!(pgk_view_1, pgk_view_diff_dep);
    assert_ne!(pgk_view_1, pgk_view_diff_group);
    assert_ne!(pgk_view_1, pgk_view_diff_secret);
    assert_eq!(ek_1, ek_2);
    assert_ne!(ek_1, ek_diff_form);
    assert_ne!(ek_1, ek_diff_secret);
    assert_eq!(su_ek_1, su_ek_2);
    assert_ne!(su_ek_1, su_ek_diff_form);
    assert_ne!(su_ek_1, su_ek_diff_secret);
    assert_eq!(pgk_1, pgk_2);
    assert_ne!(pgk_1, pgk_diff_form);
    assert_ne!(pgk_1, pgk_diff_secret);
    assert_eq!(su_pgk_1, su_pgk_2);
    assert_ne!(su_pgk_1, su_pgk_diff_form);
    assert_ne!(su_pgk_1, su_pgk_diff_secret);
    assert_eq!(ek_err_1, ek_err_2);
    assert_ne!(ek_err_1, ek_err_diff_reason);
    assert_ne!(ek_err_1, ek_err_diff_secret);
    assert_eq!(pgk_err_1, pgk_err_2);
    assert_ne!(pgk_err_1, pgk_err_diff_reason);
    assert_ne!(pgk_err_1, pgk_err_diff_secret);
} // test_support_constant_time_equality_matches_identical_and_rejects_metadata_and_secret_only_diffs
