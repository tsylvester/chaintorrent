//! [`DerivationContext::try_new`] receipt decoding, Option C1 root-scheme validation, and counter-block resolution.

use protocol_products::compatibility_suite::PayloadCipherIv;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    DeploymentId, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, MerkleRoot, PlaintextRootCommitment,
    PlaintextRootCommitmentConstructorParams, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, DecodeGroupIndexReceiptParams, DecodePieceGeometryReceiptParams, GroupIndexForm,
    GroupIndexProduct, PieceGeometryForm, PieceGeometryProduct, ResolveGroupSpanParams,
};

use super::interface::{
    AesCtrCounterBlock128, AesCtrCounterBlock128ConstructorParams, DerivationContext,
    DerivationContextConstructorParams, DerivationContextError, DerivationContextForm,
    DerivationContextTryNewReturn, DerivationRole, DerivationScopeParams, DerivationScopeView,
};
use super::interface_error::{InternalGroupScopePartsReturn, ValidatedGroupScopeParts};
use super::transcript::encode_canonical_transcript;

struct RawGroupScopeInputs {
    compatibility_suite_id: CompatibilitySuiteId,
    deployment_id: DeploymentId,
    ciphertext_root: MerkleRoot,
    plaintext_commitment: PlaintextRootCommitment,
    initialization_vector: PayloadCipherIv,
    piece_geometry: PieceGeometryProduct,
    accepted_geometry_form: PieceGeometryForm,
    group_index: GroupIndexProduct,
    accepted_group_index_form: GroupIndexForm,
}

fn validate_group_scope_parts(
    expected_counter_layout: CounterLayout,
    deployment_commitment_scheme: CommitmentSchemeId,
    expected_disclosure_mode: PlaintextRootDisclosureMode,
    present_asset_root: Option<MerkleRoot>,
    inputs: RawGroupScopeInputs,
) -> InternalGroupScopePartsReturn {
    let compatibility_suite_id = inputs
        .compatibility_suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(DerivationContextError::DeploymentIdentity)?;
    let deployment_id = inputs
        .deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(DerivationContextError::DeploymentIdentity)?;
    let geometry_view = inputs
        .piece_geometry
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: inputs.accepted_geometry_form,
        })
        .map_err(DerivationContextError::PieceGeometry)?;
    let group_index_view = inputs
        .group_index
        .decode_receipt(DecodeGroupIndexReceiptParams {
            accepted_form: inputs.accepted_group_index_form,
        })
        .map_err(DerivationContextError::PieceGeometry)?;

    if inputs.ciphertext_root.scheme_id() != deployment_commitment_scheme {
        return Err(DerivationContextError::CiphertextRootSchemeMismatch {
            expected_scheme_id: deployment_commitment_scheme,
            actual_scheme_id: inputs.ciphertext_root.scheme_id(),
        });
    }

    let revalidated_pt =
        PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
            disclosure_mode: expected_disclosure_mode,
            deployment_scheme_id: deployment_commitment_scheme,
            root_bytes: inputs.plaintext_commitment.wire_root_bytes(),
        })
        .map_err(DerivationContextError::MerkleCommitment)?;
    if inputs.plaintext_commitment.disclosure_mode() != expected_disclosure_mode
        || revalidated_pt != inputs.plaintext_commitment
    {
        return Err(DerivationContextError::MerkleCommitment(
            MerkleCommitmentError::FormDescriptorMismatch,
        ));
    }

    if expected_disclosure_mode == PlaintextRootDisclosureMode::Public
        && let Some(asset_root) = present_asset_root
        && inputs.plaintext_commitment.root() != Some(asset_root)
    {
        return Err(DerivationContextError::AssetRootDisagreesWithPublicPlaintextCommitment);
    }

    let iv_layout = inputs.initialization_vector.counter_layout();
    let geometry_layout = geometry_view.geometry.counter_layout();
    if iv_layout != expected_counter_layout || geometry_layout != expected_counter_layout {
        return Err(DerivationContextError::CounterLayoutMismatch {
            expected_layout: expected_counter_layout,
            iv_layout,
            geometry_layout,
        });
    }

    let group_span = geometry_view
        .geometry
        .resolve_group(ResolveGroupSpanParams {
            group_index: group_index_view.group_index,
        })
        .map_err(DerivationContextError::PieceGeometry)?;
    let initial_counter_block =
        AesCtrCounterBlock128::try_new(AesCtrCounterBlock128ConstructorParams {
            initialization_vector: inputs.initialization_vector,
            block_index: group_span.starting_block_index,
        })?;
    let terminal_counter_block =
        AesCtrCounterBlock128::try_new(AesCtrCounterBlock128ConstructorParams {
            initialization_vector: inputs.initialization_vector,
            block_index: group_span.ending_block_index,
        })?;

    Ok(ValidatedGroupScopeParts {
        compatibility_suite_id,
        deployment_id,
        ciphertext_root: inputs.ciphertext_root,
        plaintext_commitment: inputs.plaintext_commitment,
        initialization_vector: inputs.initialization_vector,
        piece_geometry: geometry_view.geometry,
        group_index: group_index_view.group_index,
        group_span,
        initial_counter_block,
        terminal_counter_block,
    })
}

impl DerivationContext {
    /// Validates `params.form`, receipt-decodes every boundary product in `params.scope`, enforces Option C1 and `(IV, counter)` invariants, and encodes the injective `V1` canonical derivation transcript.
    pub fn try_new(params: DerivationContextConstructorParams) -> DerivationContextTryNewReturn {
        let form = params.form.validate()?;
        let expected_tier = form.scope_tier();
        let actual_tier = params.scope.scope_tier();
        if actual_tier != expected_tier {
            return Err(DerivationContextError::FormScopeMismatch {
                expected_tier,
                actual_tier,
            });
        }

        let scope_view = match (form, params.scope) {
            (
                DerivationContextForm::PublisherHierarchyRoot { .. },
                DerivationScopeParams::PublisherHierarchyRoot {
                    compatibility_suite_id,
                },
            ) => {
                let suite_view = compatibility_suite_id
                    .decode_receipt(CompatibilitySuiteIdReceiptParams {
                        accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(DerivationContextError::DeploymentIdentity)?;
                DerivationScopeView::PublisherHierarchyRoot {
                    compatibility_suite_id: suite_view,
                }
            }
            (
                DerivationContextForm::AssetSetup { .. },
                DerivationScopeParams::AssetSetup {
                    compatibility_suite_id,
                    asset_root,
                },
            ) => {
                let suite_view = compatibility_suite_id
                    .decode_receipt(CompatibilitySuiteIdReceiptParams {
                        accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(DerivationContextError::DeploymentIdentity)?;
                if asset_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
                    return Err(
                        DerivationContextError::PublisherAssetRootRequiresCtMerkle512 {
                            actual_scheme_id: asset_root.scheme_id(),
                        },
                    );
                }
                DerivationScopeView::AssetSetup {
                    compatibility_suite_id: suite_view,
                    asset_root,
                }
            }
            (
                DerivationContextForm::DeploymentGroupKey {
                    counter_layout,
                    deployment_commitment_scheme,
                    plaintext_disclosure_mode,
                    ..
                },
                DerivationScopeParams::DeploymentGroupKey {
                    compatibility_suite_id,
                    asset_root,
                    deployment_id,
                    ciphertext_root,
                    plaintext_commitment,
                    initialization_vector,
                    piece_geometry,
                    accepted_geometry_form,
                    group_index,
                    accepted_group_index_form,
                },
            ) => {
                if asset_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
                    let _ = compatibility_suite_id
                        .decode_receipt(CompatibilitySuiteIdReceiptParams {
                            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                        })
                        .map_err(DerivationContextError::DeploymentIdentity)?;
                    let _ = deployment_id
                        .decode_receipt(DeploymentIdReceiptParams {
                            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        })
                        .map_err(DerivationContextError::DeploymentIdentity)?;
                    let _ = piece_geometry
                        .decode_receipt(DecodePieceGeometryReceiptParams {
                            accepted_form: accepted_geometry_form,
                        })
                        .map_err(DerivationContextError::PieceGeometry)?;
                    let _ = group_index
                        .decode_receipt(DecodeGroupIndexReceiptParams {
                            accepted_form: accepted_group_index_form,
                        })
                        .map_err(DerivationContextError::PieceGeometry)?;
                    return Err(
                        DerivationContextError::PublisherAssetRootRequiresCtMerkle512 {
                            actual_scheme_id: asset_root.scheme_id(),
                        },
                    );
                }
                let parts = validate_group_scope_parts(
                    counter_layout,
                    deployment_commitment_scheme,
                    plaintext_disclosure_mode,
                    Some(asset_root),
                    RawGroupScopeInputs {
                        compatibility_suite_id,
                        deployment_id,
                        ciphertext_root,
                        plaintext_commitment,
                        initialization_vector,
                        piece_geometry,
                        accepted_geometry_form,
                        group_index,
                        accepted_group_index_form,
                    },
                )?;
                DerivationScopeView::DeploymentGroupKey {
                    compatibility_suite_id: parts.compatibility_suite_id,
                    asset_root,
                    deployment_id: parts.deployment_id,
                    ciphertext_root: parts.ciphertext_root,
                    plaintext_commitment: parts.plaintext_commitment,
                    initialization_vector: parts.initialization_vector,
                    piece_geometry: parts.piece_geometry,
                    group_index: parts.group_index,
                    group_span: parts.group_span,
                    initial_counter_block: parts.initial_counter_block,
                    terminal_counter_block: parts.terminal_counter_block,
                }
            }
            (
                DerivationContextForm::ParameterSetGroup {
                    role,
                    counter_layout,
                    deployment_commitment_scheme,
                    plaintext_disclosure_mode,
                    ..
                },
                DerivationScopeParams::ParameterSetGroup {
                    compatibility_suite_id,
                    parameter_set_digest,
                    publisher_asset_root,
                    deployment_id,
                    ciphertext_root,
                    plaintext_commitment,
                    initialization_vector,
                    piece_geometry,
                    accepted_geometry_form,
                    group_index,
                    accepted_group_index_form,
                },
            ) => {
                let param_digest_view = parameter_set_digest
                    .decode_receipt(ParameterSetDigestReceiptParams {
                        accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(DerivationContextError::DeploymentIdentity)?;
                let suite_check = compatibility_suite_id
                    .decode_receipt(CompatibilitySuiteIdReceiptParams {
                        accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(DerivationContextError::DeploymentIdentity)?;
                let _ = suite_check;
                if let Some(root) = publisher_asset_root
                    && root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1
                {
                    let _ = deployment_id
                        .decode_receipt(DeploymentIdReceiptParams {
                            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        })
                        .map_err(DerivationContextError::DeploymentIdentity)?;
                    let _ = piece_geometry
                        .decode_receipt(DecodePieceGeometryReceiptParams {
                            accepted_form: accepted_geometry_form,
                        })
                        .map_err(DerivationContextError::PieceGeometry)?;
                    let _ = group_index
                        .decode_receipt(DecodeGroupIndexReceiptParams {
                            accepted_form: accepted_group_index_form,
                        })
                        .map_err(DerivationContextError::PieceGeometry)?;
                    return Err(
                        DerivationContextError::PublisherAssetRootRequiresCtMerkle512 {
                            actual_scheme_id: root.scheme_id(),
                        },
                    );
                }
                match (role, publisher_asset_root) {
                    (DerivationRole::PublisherCapsuleCoins, None) => {
                        let _ = deployment_id
                            .decode_receipt(DeploymentIdReceiptParams {
                                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                            })
                            .map_err(DerivationContextError::DeploymentIdentity)?;
                        let _ = piece_geometry
                            .decode_receipt(DecodePieceGeometryReceiptParams {
                                accepted_form: accepted_geometry_form,
                            })
                            .map_err(DerivationContextError::PieceGeometry)?;
                        let _ = group_index
                            .decode_receipt(DecodeGroupIndexReceiptParams {
                                accepted_form: accepted_group_index_form,
                            })
                            .map_err(DerivationContextError::PieceGeometry)?;
                        return Err(
                            DerivationContextError::MissingPublisherAssetRootForCapsuleCoins,
                        );
                    }
                    (DerivationRole::PublisherCapsuleCoins, Some(_)) => {}
                    (
                        DerivationRole::KemEncapsulation
                        | DerivationRole::SidecarKeyWrap
                        | DerivationRole::DualKemCombine
                        | DerivationRole::PublisherRoot
                        | DerivationRole::AssetSeed
                        | DerivationRole::IssuanceSecretSeed
                        | DerivationRole::ParameterSetPublicCoins
                        | DerivationRole::PublisherPieceGroupKey,
                        Some(_),
                    ) => {
                        let _ = deployment_id
                            .decode_receipt(DeploymentIdReceiptParams {
                                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                            })
                            .map_err(DerivationContextError::DeploymentIdentity)?;
                        let _ = piece_geometry
                            .decode_receipt(DecodePieceGeometryReceiptParams {
                                accepted_form: accepted_geometry_form,
                            })
                            .map_err(DerivationContextError::PieceGeometry)?;
                        let _ = group_index
                            .decode_receipt(DecodeGroupIndexReceiptParams {
                                accepted_form: accepted_group_index_form,
                            })
                            .map_err(DerivationContextError::PieceGeometry)?;
                        return Err(DerivationContextError::UnexpectedPublisherAssetRoot { role });
                    }
                    (
                        DerivationRole::KemEncapsulation
                        | DerivationRole::SidecarKeyWrap
                        | DerivationRole::DualKemCombine
                        | DerivationRole::PublisherRoot
                        | DerivationRole::AssetSeed
                        | DerivationRole::IssuanceSecretSeed
                        | DerivationRole::ParameterSetPublicCoins
                        | DerivationRole::PublisherPieceGroupKey,
                        None,
                    ) => {}
                }
                let parts = validate_group_scope_parts(
                    counter_layout,
                    deployment_commitment_scheme,
                    plaintext_disclosure_mode,
                    publisher_asset_root,
                    RawGroupScopeInputs {
                        compatibility_suite_id,
                        deployment_id,
                        ciphertext_root,
                        plaintext_commitment,
                        initialization_vector,
                        piece_geometry,
                        accepted_geometry_form,
                        group_index,
                        accepted_group_index_form,
                    },
                )?;
                DerivationScopeView::ParameterSetGroup {
                    compatibility_suite_id: parts.compatibility_suite_id,
                    parameter_set_digest: param_digest_view,
                    publisher_asset_root,
                    deployment_id: parts.deployment_id,
                    ciphertext_root: parts.ciphertext_root,
                    plaintext_commitment: parts.plaintext_commitment,
                    initialization_vector: parts.initialization_vector,
                    piece_geometry: parts.piece_geometry,
                    group_index: parts.group_index,
                    group_span: parts.group_span,
                    initial_counter_block: parts.initial_counter_block,
                    terminal_counter_block: parts.terminal_counter_block,
                }
            }
            (
                DerivationContextForm::PublisherHierarchyRoot { .. }
                | DerivationContextForm::AssetSetup { .. }
                | DerivationContextForm::DeploymentGroupKey { .. }
                | DerivationContextForm::ParameterSetGroup { .. },
                DerivationScopeParams::PublisherHierarchyRoot { .. }
                | DerivationScopeParams::AssetSetup { .. }
                | DerivationScopeParams::DeploymentGroupKey { .. }
                | DerivationScopeParams::ParameterSetGroup { .. },
            ) => {
                return Err(DerivationContextError::FormScopeMismatch {
                    expected_tier,
                    actual_tier,
                });
            }
        };

        let canonical_transcript = encode_canonical_transcript(form, &scope_view)?;
        Ok(Self {
            form,
            scope_view,
            canonical_transcript,
        })
    }
}
