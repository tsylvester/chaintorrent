//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders, `mock_derive_context_material`, and seeded `proptest` strategy re-exports for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct, PayloadCipherIv,
    PayloadCipherIvOverrides, ReleaseCompatibilitySetProduct, build_payload_cipher_iv,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, DeploymentId,
    DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    ParameterSetDigestConstructorParamsOverrides, SingleUseDeploymentId,
    build_compatibility_suite_id, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParamsOverrides,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_merkle_root, build_plaintext_root_commitment,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, ExtentWireWidth, GroupIndexForm,
    GroupIndexProductOverrides, MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryForm, PieceGeometryProductOverrides,
    PieceGeometryViewOverrides, PieceGroupSizeConstructorParamsOverrides,
    PieceSizeConstructorParamsOverrides, build_addressable_extent, build_group_index_product,
    build_piece_geometry, build_piece_geometry_product, build_piece_geometry_view,
    build_piece_group_size, build_piece_size,
};

use super::interface::{
    AesCtrCounterBlock128, AesCtrCounterBlock128ConstructorParams, ContextInputFingerprintParams,
    ContextKeyedDigestParams, DeploymentHashCardAlignmentReceipt, DerivationContext,
    DerivationContextConstructorParams, DerivationContextForm, DerivationRole,
    DerivationScopeParams, NonceDisjointnessClassification, RelatedDisjointDerivationContextPair,
    SingleUseDeploymentBindingReceipt, VerifyHashCardAlignmentParams,
    VerifySingleUseDeploymentBindingParams,
};
pub use super::mock_derive::{
    DeriveContextMaterialDepsOverrides, DeriveContextMaterialErrorConstructorParamsOverrides,
    DeriveContextMaterialErrorOverrides, DeriveContextMaterialParamsOverrides,
    DeriveContextMaterialPayloadOverrides, build_derive_context_material_deps,
    build_derive_context_material_error, build_derive_context_material_error_constructor_params,
    build_derive_context_material_params, build_derive_context_material_payload,
    mock_derive_context_material,
};
pub use super::mock_proptest::{
    arb_derivation_context, arb_derivation_context_for_form, arb_derivation_context_form,
    arb_disjoint_derivation_context_pair,
};

pub(super) const DEFAULT_ASSET_ROOT_FILL: u8 = 0x5A;
pub(super) const DEFAULT_CIPHERTEXT_ROOT_FILL: u8 = 0x7C;
pub(super) const DEFAULT_KEYED_PLAINTEXT_FILL: u8 = 0x6B;
pub(super) const DEFAULT_IV_FILL: u8 = 0x4D;
pub(super) const DEFAULT_MOCK_DIGEST_FILL: u8 = 0x42;

pub(super) const fn default_derivation_context_form() -> DerivationContextForm {
    DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    }
}

pub(super) fn canonical_root_bytes(
    scheme_id: CommitmentSchemeId,
    fill: u8,
) -> [u8; MERKLE_ROOT_BYTE_LENGTH] {
    match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [fill; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            bytes[..32].fill(fill);
            bytes
        }
    }
}

struct DefaultGroupScopeCommon {
    deployment_id: DeploymentId,
    ciphertext_root: MerkleRoot,
    plaintext_commitment: protocol_products::merkle_commitment::PlaintextRootCommitment,
    initialization_vector: PayloadCipherIv,
    piece_geometry: protocol_products::piece_geometry::PieceGeometryProduct,
    accepted_geometry_form: PieceGeometryForm,
    group_index: protocol_products::piece_geometry::GroupIndexProduct,
    accepted_group_index_form: GroupIndexForm,
}

fn build_default_group_scope_common(
    counter_layout: CounterLayout,
    deployment_commitment_scheme: CommitmentSchemeId,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode,
) -> DefaultGroupScopeCommon {
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let ciphertext_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(deployment_commitment_scheme),
        bytes: Some(canonical_root_bytes(
            deployment_commitment_scheme,
            DEFAULT_CIPHERTEXT_ROOT_FILL,
        )),
    });
    let root_bytes = match plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => canonical_root_bytes(
            CommitmentSchemeId::CtMerkle512_4kV1,
            DEFAULT_ASSET_ROOT_FILL,
        ),
        PlaintextRootDisclosureMode::Keyed => {
            canonical_root_bytes(deployment_commitment_scheme, DEFAULT_KEYED_PLAINTEXT_FILL)
        }
        PlaintextRootDisclosureMode::Absent => [0_u8; MERKLE_ROOT_BYTE_LENGTH],
    };
    let plaintext_commitment =
        build_plaintext_root_commitment(PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(plaintext_disclosure_mode),
            deployment_scheme_id: Some(deployment_commitment_scheme),
            root_bytes: Some(root_bytes),
        });
    let iv_width = match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
        CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
    };
    let initialization_vector = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(counter_layout),
        bytes: Some(vec![DEFAULT_IV_FILL; iv_width]),
    });
    let accepted_geometry_form = PieceGeometryForm::EvmAbi {
        counter_layout,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let geometry = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(MIN_PIECE_SIZE_BYTES),
        })),
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(counter_layout),
                total_bytes: Some(u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES) * 2),
            },
        )),
    });
    let piece_geometry = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(accepted_geometry_form),
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(geometry),
        })),
    });
    let accepted_group_index_form = GroupIndexForm::EvmAbi;
    let group_index = build_group_index_product(GroupIndexProductOverrides {
        form: Some(accepted_group_index_form),
        view: None,
    });
    DefaultGroupScopeCommon {
        deployment_id,
        ciphertext_root,
        plaintext_commitment,
        initialization_vector,
        piece_geometry,
        accepted_geometry_form,
        group_index,
        accepted_group_index_form,
    }
}

pub(super) fn default_scope_params_for_form(form: DerivationContextForm) -> DerivationScopeParams {
    let compatibility_suite_id =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default());
    let asset_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some(canonical_root_bytes(
            CommitmentSchemeId::CtMerkle512_4kV1,
            DEFAULT_ASSET_ROOT_FILL,
        )),
    });
    match form {
        DerivationContextForm::PublisherHierarchyRoot { .. } => {
            DerivationScopeParams::PublisherHierarchyRoot {
                compatibility_suite_id,
            }
        }
        DerivationContextForm::AssetSetup { .. } => DerivationScopeParams::AssetSetup {
            compatibility_suite_id,
            asset_root,
        },
        DerivationContextForm::DeploymentGroupKey {
            counter_layout,
            deployment_commitment_scheme,
            plaintext_disclosure_mode,
            ..
        } => {
            let common = build_default_group_scope_common(
                counter_layout,
                deployment_commitment_scheme,
                plaintext_disclosure_mode,
            );
            DerivationScopeParams::DeploymentGroupKey {
                compatibility_suite_id,
                asset_root,
                deployment_id: common.deployment_id,
                ciphertext_root: common.ciphertext_root,
                plaintext_commitment: common.plaintext_commitment,
                initialization_vector: common.initialization_vector,
                piece_geometry: common.piece_geometry,
                accepted_geometry_form: common.accepted_geometry_form,
                group_index: common.group_index,
                accepted_group_index_form: common.accepted_group_index_form,
            }
        }
        DerivationContextForm::ParameterSetGroup {
            role,
            counter_layout,
            deployment_commitment_scheme,
            plaintext_disclosure_mode,
            ..
        } => {
            let parameter_set_digest =
                build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
            let publisher_asset_root = if role == DerivationRole::PublisherCapsuleCoins {
                Some(asset_root)
            } else {
                None
            };
            let common = build_default_group_scope_common(
                counter_layout,
                deployment_commitment_scheme,
                plaintext_disclosure_mode,
            );
            DerivationScopeParams::ParameterSetGroup {
                compatibility_suite_id,
                parameter_set_digest,
                publisher_asset_root,
                deployment_id: common.deployment_id,
                ciphertext_root: common.ciphertext_root,
                plaintext_commitment: common.plaintext_commitment,
                initialization_vector: common.initialization_vector,
                piece_geometry: common.piece_geometry,
                accepted_geometry_form: common.accepted_geometry_form,
                group_index: common.group_index,
                accepted_group_index_form: common.accepted_group_index_form,
            }
        }
    }
}

/// Optional field overrides for [`build_aes_ctr_counter_block_128_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AesCtrCounterBlock128ConstructorParamsOverrides {
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement zero-based `16`-byte block counter index.
    pub block_index: Option<u64>,
}

/// Builds valid [`AesCtrCounterBlock128ConstructorParams`] with documented `64/64` IV defaults.
#[must_use]
pub fn build_aes_ctr_counter_block_128_constructor_params(
    overrides: AesCtrCounterBlock128ConstructorParamsOverrides,
) -> AesCtrCounterBlock128ConstructorParams {
    AesCtrCounterBlock128ConstructorParams {
        initialization_vector: overrides.initialization_vector.unwrap_or_else(|| {
            build_payload_cipher_iv(PayloadCipherIvOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                bytes: Some(vec![DEFAULT_IV_FILL; AES_CTR_64_IV_BYTES]),
            })
        }),
        block_index: overrides.block_index.unwrap_or(0_u64),
    }
}

/// Optional field overrides for [`build_aes_ctr_counter_block_128`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AesCtrCounterBlock128Overrides {
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement zero-based `16`-byte block counter index.
    pub block_index: Option<u64>,
}

/// Builds a validated real [`AesCtrCounterBlock128`] via [`AesCtrCounterBlock128::try_new`].
#[must_use]
pub fn build_aes_ctr_counter_block_128(
    overrides: AesCtrCounterBlock128Overrides,
) -> AesCtrCounterBlock128 {
    AesCtrCounterBlock128::try_new(build_aes_ctr_counter_block_128_constructor_params(
        AesCtrCounterBlock128ConstructorParamsOverrides {
            initialization_vector: overrides.initialization_vector,
            block_index: overrides.block_index,
        },
    ))
    .expect("built AesCtrCounterBlock128ConstructorParams satisfy layout counter bounds")
}

/// Optional field overrides for [`build_derivation_context_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DerivationContextConstructorParamsOverrides {
    /// Optional replacement [`DerivationContextForm`].
    pub form: Option<DerivationContextForm>,
    /// Optional replacement [`DerivationScopeParams`].
    pub scope: Option<DerivationScopeParams>,
}

/// Builds valid [`DerivationContextConstructorParams`], aligning `scope` with `form` when only `form` is overridden.
#[must_use]
pub fn build_derivation_context_constructor_params(
    overrides: DerivationContextConstructorParamsOverrides,
) -> DerivationContextConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(default_derivation_context_form);
    let scope = overrides
        .scope
        .unwrap_or_else(|| default_scope_params_for_form(form));
    DerivationContextConstructorParams { form, scope }
}

/// Optional field overrides for [`build_derivation_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DerivationContextOverrides {
    /// Optional replacement [`DerivationContextForm`].
    pub form: Option<DerivationContextForm>,
    /// Optional replacement [`DerivationScopeParams`].
    pub scope: Option<DerivationScopeParams>,
}

/// Builds a validated real [`DerivationContext`] via [`DerivationContext::try_new`].
#[must_use]
pub fn build_derivation_context(overrides: DerivationContextOverrides) -> DerivationContext {
    DerivationContext::try_new(build_derivation_context_constructor_params(
        DerivationContextConstructorParamsOverrides {
            form: overrides.form,
            scope: overrides.scope,
        },
    ))
    .expect("built DerivationContextConstructorParams satisfy DerivationContext invariants")
}

/// Unit overrides struct for [`build_context_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ContextKeyedDigestParamsOverrides;

/// Builds [`ContextKeyedDigestParams`] borrowing handed `secret`, `digest_key`, and `caller_context`.
#[must_use]
pub fn build_context_keyed_digest_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    caller_context: &'a [u8],
    _overrides: ContextKeyedDigestParamsOverrides,
) -> ContextKeyedDigestParams<'a> {
    ContextKeyedDigestParams {
        secret,
        digest_key,
        caller_context,
    }
}

/// Unit overrides struct for [`build_context_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ContextInputFingerprintParamsOverrides;

/// Builds [`ContextInputFingerprintParams`] borrowing handed `digest_key` and `secret_digests`.
#[must_use]
pub fn build_context_input_fingerprint_params<'a>(
    digest_key: &'a [u8],
    secret_digests: &'a [KeyedDigest],
    _overrides: ContextInputFingerprintParamsOverrides,
) -> ContextInputFingerprintParams<'a> {
    ContextInputFingerprintParams {
        digest_key,
        secret_digests,
    }
}

/// Optional field overrides for [`build_verify_hash_card_alignment_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyHashCardAlignmentParamsOverrides {
    /// Optional replacement [`DeploymentHashCardFormDescriptor`].
    pub accepted_hash_card_form: Option<DeploymentHashCardFormDescriptor>,
}

/// Builds [`VerifyHashCardAlignmentParams`] borrowing handed `hash_card` and `admitted_release_set`.
#[must_use]
pub fn build_verify_hash_card_alignment_params<'a>(
    hash_card: &'a DeploymentHashCardProduct,
    admitted_release_set: Option<&'a ReleaseCompatibilitySetProduct>,
    overrides: VerifyHashCardAlignmentParamsOverrides,
) -> VerifyHashCardAlignmentParams<'a> {
    VerifyHashCardAlignmentParams {
        accepted_hash_card_form: overrides
            .accepted_hash_card_form
            .unwrap_or_else(|| hash_card.form_descriptor()),
        hash_card,
        admitted_release_set,
    }
}

/// Optional field overrides for [`build_deployment_hash_card_alignment_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeploymentHashCardAlignmentReceiptOverrides {
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`CompatibilitySuiteId`].
    pub compatibility_suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement `live_sidecar_count`.
    pub live_sidecar_count: Option<usize>,
}

/// Builds a valid [`DeploymentHashCardAlignmentReceipt`].
#[must_use]
pub fn build_deployment_hash_card_alignment_receipt(
    overrides: DeploymentHashCardAlignmentReceiptOverrides,
) -> DeploymentHashCardAlignmentReceipt {
    DeploymentHashCardAlignmentReceipt {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        compatibility_suite_id: overrides.compatibility_suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        live_sidecar_count: overrides.live_sidecar_count.unwrap_or(1_usize),
    }
}

/// Unit overrides struct for [`build_verify_single_use_deployment_binding_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifySingleUseDeploymentBindingParamsOverrides;

/// Builds [`VerifySingleUseDeploymentBindingParams`] borrowing handed `single_use_deployment_id` and `single_use_initialization_vector`.
#[must_use]
pub fn build_verify_single_use_deployment_binding_params<'a>(
    single_use_deployment_id: &'a SingleUseDeploymentId,
    single_use_initialization_vector: Option<&'a SingleUseWrapper>,
    _overrides: VerifySingleUseDeploymentBindingParamsOverrides,
) -> VerifySingleUseDeploymentBindingParams<'a> {
    VerifySingleUseDeploymentBindingParams {
        single_use_deployment_id,
        single_use_initialization_vector,
    }
}

/// Optional field overrides for [`build_single_use_deployment_binding_receipt`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseDeploymentBindingReceiptOverrides {
    /// Optional replacement `deployment_id_form`.
    pub deployment_id_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement `initialization_vector_form`.
    pub initialization_vector_form: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds a valid [`SingleUseDeploymentBindingReceipt`].
#[must_use]
pub fn build_single_use_deployment_binding_receipt(
    overrides: SingleUseDeploymentBindingReceiptOverrides,
) -> SingleUseDeploymentBindingReceipt {
    SingleUseDeploymentBindingReceipt {
        deployment_id_form: overrides.deployment_id_form.unwrap_or_else(|| {
            DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor()
        }),
        initialization_vector_form: overrides.initialization_vector_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_related_disjoint_derivation_context_pair`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelatedDisjointDerivationContextPairOverrides {
    /// Optional replacement `left` [`DerivationContext`].
    pub left: Option<DerivationContext>,
    /// Optional replacement `right` [`DerivationContext`].
    pub right: Option<DerivationContext>,
    /// Optional replacement [`NonceDisjointnessClassification`].
    pub expected_classification: Option<NonceDisjointnessClassification>,
}

/// Builds a valid [`RelatedDisjointDerivationContextPair`] whose `left` and `right` contexts satisfy `verify_nonce_disjointness`.
#[must_use]
pub fn build_related_disjoint_derivation_context_pair(
    overrides: RelatedDisjointDerivationContextPairOverrides,
) -> RelatedDisjointDerivationContextPair {
    let expected_classification = overrides
        .expected_classification
        .unwrap_or(NonceDisjointnessClassification::DisjointGroupCounterSpans);
    let left = overrides
        .left
        .unwrap_or_else(|| build_derivation_context(DerivationContextOverrides::default()));
    let right = overrides.right.unwrap_or_else(|| match expected_classification {
        NonceDisjointnessClassification::DistinctDeployments => {
            let mut scope = default_scope_params_for_form(left.form());
            if let DerivationScopeParams::ParameterSetGroup { deployment_id, .. }
            | DerivationScopeParams::DeploymentGroupKey { deployment_id, .. } = &mut scope
            {
                *deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(protocol_products::deployment_identity::build_deployment_id_view(
                        protocol_products::deployment_identity::DeploymentIdViewOverrides {
                            bytes: Some([0xEE_u8; protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES]),
                        },
                    )),
                });
            }
            build_derivation_context(DerivationContextOverrides {
                form: Some(left.form()),
                scope: Some(scope),
            })
        }
        NonceDisjointnessClassification::DisjointGroupCounterSpans => {
            let mut scope = default_scope_params_for_form(left.form());
            if let DerivationScopeParams::ParameterSetGroup {
                group_index,
                accepted_group_index_form,
                ..
            }
            | DerivationScopeParams::DeploymentGroupKey {
                group_index,
                accepted_group_index_form,
                ..
            } = &mut scope
            {
                let next_group = protocol_products::piece_geometry::build_group_index(
                    protocol_products::piece_geometry::GroupIndexConstructorParamsOverrides {
                        index: Some(1_u64),
                    },
                );
                *group_index = build_group_index_product(GroupIndexProductOverrides {
                    form: Some(*accepted_group_index_form),
                    view: Some(protocol_products::piece_geometry::build_group_index_view(
                        protocol_products::piece_geometry::GroupIndexViewOverrides {
                            group_index: Some(next_group),
                        },
                    )),
                });
            }
            build_derivation_context(DerivationContextOverrides {
                form: Some(left.form()),
                scope: Some(scope),
            })
        }
        NonceDisjointnessClassification::SeparatedRoleOrParameterSet => {
            let separated_form = DerivationContextForm::ParameterSetGroup {
                role: DerivationRole::KemEncapsulation,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
            };
            build_derivation_context(DerivationContextOverrides {
                form: Some(separated_form),
                scope: None,
            })
        }
    });
    RelatedDisjointDerivationContextPair {
        left,
        right,
        expected_classification,
    }
}
