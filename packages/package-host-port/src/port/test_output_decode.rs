//! Unit tests covering `PackageHostOutput::decode_verified_output`.

use std::collections::BTreeMap;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AliasEvidencePolicy, AliasResolutionRecordView, ClientEvidenceAliasFormDescriptor,
    ClientEvidenceAliasProductConstructorParamsOverrides, DecodeClientEvidenceAliasParams,
    DecodeLoopbackRegistryParams, DecodePortablePackumentParams, LoopbackOutboundResponseView,
    LoopbackRegistryFormDescriptor, LoopbackRegistryProductConstructorParamsOverrides,
    PackageHostAuthorityScope, PackageHostDeclarationError, PackageHostOperationKind,
    PackageHostOutputSlot, PackageHostStagePlanParamsOverrides, PackageNamespaceIdentifier,
    PortablePackumentProductConstructorParamsOverrides, UpstreamRegistryAvailability,
    arb_malformed_client_evidence_alias_product, arb_malformed_loopback_registry_product,
    arb_malformed_portable_packument_product, build_assembled_packument_view,
    build_client_evidence_alias_product, build_loopback_registry_product, build_package_alias_key,
    build_package_host_stage_plan_params, build_portable_packument_product,
};
use crate::error::{
    PackageHostError, PackageHostSlot, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams,
};

use super::interface::{PackageHostOutput, VerifiedPackageHostOutputView};
use super::mock::{PackageHostPortParamsOverrides, build_package_host_port_params};

const MAX_MALFORMED_DRAW_ATTEMPTS: usize = 64;

fn draw_malformed_declaration_error<P, V, S, F>(
    runner: &mut TestRunner,
    strategy: S,
    decode: F,
) -> (P, PackageHostDeclarationError)
where
    S: Strategy<Value = P>,
    F: Fn(&P) -> Result<V, PackageHostDeclarationError>,
{
    for _ in 0..MAX_MALFORMED_DRAW_ATTEMPTS {
        let candidate = strategy
            .new_tree(runner)
            .expect("deterministic strategy draw succeeds")
            .current();
        if let Err(err) = decode(&candidate)
            && err != PackageHostDeclarationError::FormDescriptorMismatch
            && err != PackageHostDeclarationError::ViewDoesNotMatchForm
        {
            return (candidate, err);
        }
    }
    panic!("malformed strategy did not emit non-form declaration error within bounded draws");
}

/// Covers: PR-02, PR-09, BRANCH-OUTPUT-DECODE-POSTURE-REFUSAL
/// Contract: decode_verified_output refuses Blake3Bao1k commitment posture ahead of output-slot comparison or receipt decoding.
/// Arrange: PackageHostPortParams with ServeLoopbackRequest and Blake3Bao1k, paired with an alias output whose slot also differs.
/// Act: call alias_output.decode_verified_output(params).
/// Assert: returns Err matching whole expected UnsupportedCommitmentOrDeploymentForm (not ReceiptFormRefusal) with empty single-use inputs.
#[test]
fn output_decode_refuses_unsupported_commitment_posture_before_slot_check() {
    // Arrange
    let alias = PackageHostOutput::ClientEvidenceAliasResolved {
        alias_resolution: build_client_evidence_alias_product(
            ClientEvidenceAliasProductConstructorParamsOverrides {
                form_descriptor: Some(ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                    namespace: PackageNamespaceIdentifier::Npm,
                    evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                }),
                view: None,
            },
        ),
    };
    let params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ServeLoopbackRequest),
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..Default::default()
            },
        )),
    });
    let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
            namespace: PackageNamespaceIdentifier::Npm,
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        unconsumed_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let result = alias.decode_verified_output(params);

    // Assert
    assert_eq!(result, Err(expected));
    if let Err(err) = result {
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    }
} // output_decode_refuses_unsupported_commitment_posture_before_slot_check

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-OUTPUT-DECODE-SLOT-OR-FORM-REFUSAL
/// Contract: decode_verified_output refuses output-slot mismatches and output form-descriptor mismatches with ReceiptFormRefusal naming expected output slot.
/// Arrange: cross-slot mismatch (packument output for loopback params) and form-descriptor mismatches across loopback, alias, and packument outputs.
/// Act: call decode_verified_output for each mismatched case.
/// Assert: every call returns Err matching whole expected ReceiptFormRefusal naming PackageHostSlot::Output(expected_slot) with empty single-use inputs.
#[test]
fn output_decode_refuses_slot_mismatch_and_form_descriptor_mismatch() {
    // Arrange
    let cases = [
        (
            "cross_slot_packument_output_for_loopback_params",
            "BRANCH-OUTPUT-DECODE-SLOT-OR-FORM-REFUSAL",
            build_package_host_port_params(PackageHostPortParamsOverrides::default()),
            PackageHostOutput::PortablePackumentSynthesized {
                assembled_packument: build_portable_packument_product(
                    PortablePackumentProductConstructorParamsOverrides::default(),
                ),
            },
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Output(
                        PackageHostOutputSlot::LoopbackOutboundResponse,
                    ),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
        (
            "inverted_inbound_loopback_descriptor_on_outbound_slot",
            "BRANCH-OUTPUT-DECODE-SLOT-OR-FORM-REFUSAL",
            build_package_host_port_params(PackageHostPortParamsOverrides::default()),
            PackageHostOutput::LoopbackRequestServed {
                loopback_response: build_loopback_registry_product(
                    LoopbackRegistryProductConstructorParamsOverrides::default(),
                ),
            },
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Output(
                        PackageHostOutputSlot::LoopbackOutboundResponse,
                    ),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
        (
            "mismatched_alias_evidence_policy_form_descriptor",
            "BRANCH-OUTPUT-DECODE-SLOT-OR-FORM-REFUSAL",
            build_package_host_port_params(PackageHostPortParamsOverrides {
                plan_params: Some(build_package_host_stage_plan_params(
                    PackageHostStagePlanParamsOverrides {
                        operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                        evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
                        ..Default::default()
                    },
                )),
            }),
            PackageHostOutput::ClientEvidenceAliasResolved {
                alias_resolution: build_client_evidence_alias_product(
                    ClientEvidenceAliasProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                                namespace: PackageNamespaceIdentifier::Npm,
                                evidence_policy:
                                    AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                            },
                        ),
                        view: None,
                    },
                ),
            },
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Output(
                        PackageHostOutputSlot::AliasResolutionRecord,
                    ),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
        (
            "mismatched_packument_upstream_availability_form_descriptor",
            "BRANCH-OUTPUT-DECODE-SLOT-OR-FORM-REFUSAL",
            build_package_host_port_params(PackageHostPortParamsOverrides {
                plan_params: Some(build_package_host_stage_plan_params(
                    PackageHostStagePlanParamsOverrides {
                        operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                        upstream_availability: Some(UpstreamRegistryAvailability::Outage),
                        ..Default::default()
                    },
                )),
            }),
            PackageHostOutput::PortablePackumentSynthesized {
                assembled_packument: build_portable_packument_product(
                    PortablePackumentProductConstructorParamsOverrides::default(),
                ),
            },
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Output(
                        PackageHostOutputSlot::AssembledPortablePackument,
                    ),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, output, expected)| {
            (
                case_name,
                branch_tag,
                output.decode_verified_output(params),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, result, expected) in outcomes {
        assert_eq!(
            result,
            Err(expected),
            "case `{case_name}` ({branch_tag}) must refuse with ReceiptFormRefusal"
        );
        if let Err(err) = result {
            assert!(
                err.into_unconsumed_single_use_inputs().is_empty(),
                "case `{case_name}` ({branch_tag}) must carry empty unconsumed single-use inputs"
            );
        }
    }
} // output_decode_refuses_slot_mismatch_and_form_descriptor_mismatch

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-OUTPUT-DECODE-DECLARATION-REFUSAL
/// Contract: decode_verified_output preserves non-form-mismatch PackageHostDeclarationError variants inside ValueRefusal Declaration across all three product kinds.
/// Arrange: deterministically drawn malformed loopback, alias, and packument outbound products matching expected output form descriptors.
/// Act: call decode_verified_output on each malformed output.
/// Assert: every call returns Err matching whole expected Declaration(declaration_error) with Error::source preserving declaration_error and empty single-use inputs.
#[test]
fn output_decode_preserves_declaration_errors_for_malformed_frames() {
    // Arrange
    let mut runner = TestRunner::deterministic();
    let loopback_params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
    let alias_params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                ..Default::default()
            },
        )),
    });
    let packument_params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                ..Default::default()
            },
        )),
    });

    let loopback_form = loopback_params.expected_output_forms().loopback_response;
    let alias_form = alias_params.expected_output_forms().alias_resolution;
    let packument_form = packument_params.expected_output_forms().assembled_packument;

    let (malformed_loopback, expected_lb_decl) = draw_malformed_declaration_error(
        &mut runner,
        arb_malformed_loopback_registry_product(loopback_form),
        |product| {
            product.decode_receipt(DecodeLoopbackRegistryParams {
                accepted_form: loopback_form,
            })
        },
    );
    let (malformed_alias, expected_al_decl) = draw_malformed_declaration_error(
        &mut runner,
        arb_malformed_client_evidence_alias_product(alias_form),
        |product| {
            product.decode_receipt(DecodeClientEvidenceAliasParams {
                accepted_form: alias_form,
            })
        },
    );
    let (malformed_packument, expected_pk_decl) = draw_malformed_declaration_error(
        &mut runner,
        arb_malformed_portable_packument_product(packument_form),
        |product| {
            product.decode_receipt(DecodePortablePackumentParams {
                accepted_form: packument_form,
            })
        },
    );

    let cases = [
        (
            "malformed_loopback_outbound_frame",
            "BRANCH-OUTPUT-DECODE-DECLARATION-REFUSAL",
            loopback_params,
            PackageHostOutput::LoopbackRequestServed {
                loopback_response: malformed_loopback,
            },
            expected_lb_decl,
        ),
        (
            "malformed_alias_resolution_frame",
            "BRANCH-OUTPUT-DECODE-DECLARATION-REFUSAL",
            alias_params,
            PackageHostOutput::ClientEvidenceAliasResolved {
                alias_resolution: malformed_alias,
            },
            expected_al_decl,
        ),
        (
            "malformed_assembled_packument_frame",
            "BRANCH-OUTPUT-DECODE-DECLARATION-REFUSAL",
            packument_params,
            PackageHostOutput::PortablePackumentSynthesized {
                assembled_packument: malformed_packument,
            },
            expected_pk_decl,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, output, expected_decl)| {
            let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::Declaration(expected_decl.clone()),
                unconsumed_single_use_inputs: BTreeMap::new(),
            });
            (
                case_name,
                branch_tag,
                output.decode_verified_output(params),
                expected,
                expected_decl,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, result, expected, expected_decl) in outcomes {
        assert_eq!(
            result,
            Err(expected),
            "case `{case_name}` ({branch_tag}) must preserve PackageHostDeclarationError"
        );
        if let Err(err) = result {
            let source_decl = err
                .source()
                .and_then(|src| src.downcast_ref::<PackageHostDeclarationError>());
            assert_eq!(
                source_decl,
                Some(&expected_decl),
                "case `{case_name}` ({branch_tag}) must preserve Error::source"
            );
            assert!(
                err.into_unconsumed_single_use_inputs().is_empty(),
                "case `{case_name}` ({branch_tag}) must carry empty unconsumed single-use inputs"
            );
        }
    }
} // output_decode_preserves_declaration_errors_for_malformed_frames

/// Covers: PR-01, PR-02, PR-09, BRANCH-OUTPUT-DECODE-VERIFIED-VIEW
/// Contract: decode_verified_output maps valid loopback, alias, and packument outputs into matching VerifiedPackageHostOutputView arms.
/// Arrange: valid loopback, alias, and packument outbound outputs paired with matching PackageHostPortParams.
/// Act: call decode_verified_output on all three outputs.
/// Assert: each output decodes to Ok(VerifiedPackageHostOutputView::{LoopbackResponse, AliasResolution, AssembledPackument}).
#[test]
fn output_decode_returns_verified_views_for_all_operations() {
    // Arrange
    let loopback_params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
    let alias_params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                ..Default::default()
            },
        )),
    });
    let packument_params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                ..Default::default()
            },
        )),
    });
    let loopback = PackageHostOutput::LoopbackRequestServed {
        loopback_response: build_loopback_registry_product(
            LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(LoopbackRegistryFormDescriptor::OutboundResponse {
                    namespace: PackageNamespaceIdentifier::Npm,
                    authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                }),
                view: None,
            },
        ),
    };
    let alias = PackageHostOutput::ClientEvidenceAliasResolved {
        alias_resolution: build_client_evidence_alias_product(
            ClientEvidenceAliasProductConstructorParamsOverrides {
                form_descriptor: Some(ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                    namespace: PackageNamespaceIdentifier::Npm,
                    evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                }),
                view: None,
            },
        ),
    };
    let packument = PackageHostOutput::PortablePackumentSynthesized {
        assembled_packument: build_portable_packument_product(
            PortablePackumentProductConstructorParamsOverrides::default(),
        ),
    };

    // Act
    let lb_view = loopback.decode_verified_output(loopback_params);
    let al_view = alias.decode_verified_output(alias_params);
    let pk_view = packument.decode_verified_output(packument_params);

    // Assert
    assert_eq!(
        lb_view,
        Ok(VerifiedPackageHostOutputView::LoopbackResponse(
            LoopbackOutboundResponseView::ReadinessAck {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            }
        ))
    );
    assert_eq!(
        al_view,
        Ok(VerifiedPackageHostOutputView::AliasResolution(
            AliasResolutionRecordView::AbsentFromLedger {
                alias_key: build_package_alias_key(Default::default()),
            }
        ))
    );
    assert_eq!(
        pk_view,
        Ok(VerifiedPackageHostOutputView::AssembledPackument(
            build_assembled_packument_view(Default::default())
        ))
    );
} // output_decode_returns_verified_views_for_all_operations
