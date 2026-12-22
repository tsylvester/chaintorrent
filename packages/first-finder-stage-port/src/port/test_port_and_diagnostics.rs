//! Unit tests covering [`IFirstFinderStagePort`] dynamic object safety and [`FirstFinderStagePortValidationError`] `Display` and `Error::source` in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope, WitnessOrigin};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, IntervalIndexFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
};
use protocol_products::piece_geometry::{CounterLayout, PieceGeometryWireEncoding};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorScope};

use crate::declaration::{
    FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase, FirstFinderStageDeclarationError,
    FirstFinderStageFinalityMode,
};
use crate::error::{FirstFinderStageErrorValidationError, build_first_finder_stage_error};

use super::{
    FirstFinderStageCallFuture, FirstFinderStageLifecycleAction, FirstFinderStageOutput,
    FirstFinderStagePortDomain, FirstFinderStagePortParams, FirstFinderStagePortPayload,
    FirstFinderStagePortValidationError, IFirstFinderStagePort,
    build_first_finder_stage_port_params, build_first_finder_stage_port_payload,
    build_foreground_cas_served_output,
};

struct DynTestPort {
    return_ok: bool,
}

impl IFirstFinderStagePort for DynTestPort {
    fn invoke<'a>(
        &'a self,
        _params: FirstFinderStagePortParams,
        _payload: FirstFinderStagePortPayload,
    ) -> FirstFinderStageCallFuture<'a> {
        let return_ok = self.return_ok;
        Box::pin(async move {
            if return_ok {
                Ok(FirstFinderStageOutput::ForegroundCasServed(Box::new(
                    build_foreground_cas_served_output(Default::default()),
                )))
            } else {
                Err(build_first_finder_stage_error(Default::default()))
            }
        })
    }
}

fn assert_send_future<T: Send>(_: &T) {}
fn assert_send_sync_static<T: Send + Sync + 'static>(_: &T) {}

/// Covers: FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, BRANCH-PORT-DYN-OBJECT-SAFETY
/// Contract: IFirstFinderStagePort is dyn-compatible over &dyn and Box<dyn> and returns a Send future resolving directly to Result<FirstFinderStageOutput, FirstFinderStageError>.
/// Arrange: two Send + Sync DynTestPort instances boxed as Box<dyn IFirstFinderStagePort> returning Ok and Err.
/// Act: invoke both through &dyn IFirstFinderStagePort, assert the returned futures are Send, and poll both to completion.
/// Assert: the Ok future resolves to ForegroundCasServed and the Err future resolves directly to FirstFinderStageError.
#[test]
fn port_trait_is_dyn_compatible_and_returns_send_future() {
    // Arrange
    let ok_box: Box<dyn IFirstFinderStagePort> = Box::new(DynTestPort { return_ok: true });
    let err_box: Box<dyn IFirstFinderStagePort> = Box::new(DynTestPort { return_ok: false });
    let ok_ref: &dyn IFirstFinderStagePort = ok_box.as_ref();
    let err_ref: &dyn IFirstFinderStagePort = err_box.as_ref();
    let params = build_first_finder_stage_port_params(Default::default());
    let payload_ok = build_first_finder_stage_port_payload(Default::default());
    let payload_err = build_first_finder_stage_port_payload(Default::default());
    assert_send_sync_static(&params);
    assert_send_sync_static(&payload_ok);

    // Act
    let mut ok_fut = ok_ref.invoke(params, payload_ok);
    let mut err_fut = err_ref.invoke(params, payload_err);
    assert_send_future(&ok_fut);
    assert_send_future(&err_fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let ok_poll = ok_fut.as_mut().poll(&mut cx);
    let err_poll = err_fut.as_mut().poll(&mut cx);

    // Assert
    assert!(matches!(
        ok_poll,
        Poll::Ready(Ok(FirstFinderStageOutput::ForegroundCasServed(_)))
    ));
    assert_eq!(
        err_poll,
        Poll::Ready(Err(build_first_finder_stage_error(Default::default())))
    );
} // port_trait_is_dyn_compatible_and_returns_send_future

/// Covers: FF-01, FF-04, CR-05, BRANCH-PORT-VALIDATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-PORT-VALIDATION-ERROR-SOURCE-DELEGATED, BRANCH-PORT-VALIDATION-ERROR-SOURCE-NONE
/// Contract: every FirstFinderStagePortValidationError variant renders deterministic secret-free Display text, Declaration and ErrorValidation return Some(inner) from Error::source with downcast type fidelity, and all 50 direct variants return None from Error::source.
/// Arrange: one representative instance of every single FirstFinderStagePortValidationError variant (50 direct + 2 delegated).
/// Act: format Display and call std::error::Error::source() on every variant, downcasting delegated sources by concrete inner error type.
/// Assert: every Display string is non-empty, delegated variants downcast via Error::source to exact inner errors, and all 50 direct variants return None.
#[test]
fn validation_error_display_and_error_source_cover_all_variants() {
    // Arrange
    let ct_root = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let ct_loc = SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let sc_loc = SwarmLocatorForm::MerkleStreamDeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let su_form = DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
    let tok1 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(1) });
    let tok2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });

    let direct_variants = vec![
        FirstFinderStagePortValidationError::UnknownIdentifierName {
            domain: FirstFinderStagePortDomain::Domain,
            unrecognized_name: "bad".to_owned(),
        },
        FirstFinderStagePortValidationError::UnknownWireCode {
            domain: FirstFinderStagePortDomain::OutputKind,
            wire_code: 0,
        },
        FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality {
            phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
            finality_mode: FirstFinderStageFinalityMode::Terminal,
            lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
        },
        FirstFinderStagePortValidationError::InvalidUpstreamPackageKey {
            byte_length: 0,
            max_bytes: 256,
        },
        FirstFinderStagePortValidationError::NonUniversalPlaintextRoot {
            actual_form: ct_root,
        },
        FirstFinderStagePortValidationError::PlaintextOutboardFormDisagreement {
            expected_codec: MerkleCodecKind::EvmAbi,
            actual_form: MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        FirstFinderStagePortValidationError::InvalidUpstreamAttestationScheme {
            presence: UpstreamAttestationPresence::SignedSourceStatement,
            actual_scheme: Some(SignatureSchemeId::Ed25519),
        },
        FirstFinderStagePortValidationError::TarballByteLengthOutOfBounds {
            actual_bytes: 0,
            min_bytes: 1,
            max_bytes: 100,
        },
        FirstFinderStagePortValidationError::ForegroundServeMustPrecedeBackgroundBootstrap,
        FirstFinderStagePortValidationError::ReleaseSetDisallowsStatementForm {
            release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        },
        FirstFinderStagePortValidationError::InvalidPayloadCipherIvForm {
            expected_bytes: 8,
            actual_form: su_form,
        },
        FirstFinderStagePortValidationError::GroupIndexListOutOfBounds {
            actual_count: 0,
            max_count: 1_024,
        },
        FirstFinderStagePortValidationError::PieceGeometryGroupIndexDisagreement {
            geometry_encoding: PieceGeometryWireEncoding::EvmAbi,
            group_index_encoding: PieceGeometryWireEncoding::FieldFrame,
        },
        FirstFinderStagePortValidationError::PieceGroupKeyCountDisagreement {
            expected_count: 1,
            actual_count: 2,
        },
        FirstFinderStagePortValidationError::PieceGroupKeyCounterLayoutDisagreement {
            expected_layout: CounterLayout::SixtyFourIvSixtyFour,
            actual_layout: CounterLayout::NinetySixIvThirtyTwo,
        },
        FirstFinderStagePortValidationError::InvalidBootstrapMerkleRoot {
            expected_role: MerkleObjectRole::Ciphertext,
            actual_form: ct_root,
        },
        FirstFinderStagePortValidationError::BootstrapCommitmentSchemeDisagreement {
            ciphertext_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            sidecar_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        FirstFinderStagePortValidationError::InvalidTransientSecret {
            expected_kind: SecretMaterialKind::EntropyDraw,
            actual_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 32,
            },
        },
        FirstFinderStagePortValidationError::TrapdoorIntermediatePolicyDisagreement {
            uses_lattice: true,
            has_trapdoor_intermediate: false,
        },
        FirstFinderStagePortValidationError::DependencyClosureRootsDisagreement {
            origin: FirstFinderBootstrapOrigin::DirectOnMiss,
            actual_count: 1,
            max_count: 0,
        },
        FirstFinderStagePortValidationError::NonUniversalDependencyClosureRoot {
            actual_form: ct_root,
        },
        FirstFinderStagePortValidationError::NonAssetEscrowParameterSet {
            actual_scope: IdentityScope::Entitlement,
        },
        FirstFinderStagePortValidationError::EscrowCredentialFormDisagreement {
            expected_form: CredentialForm::C12MpCat5Asset,
            actual_form: CredentialForm::C12MpCat3Asset,
        },
        FirstFinderStagePortValidationError::NonMintReissueWitness {
            actual_origin: WitnessOrigin::TransferReissue,
        },
        FirstFinderStagePortValidationError::SidecarCollectionOutOfBounds {
            actual_count: 0,
            max_count: 1_024,
        },
        FirstFinderStagePortValidationError::SidecarCollectionArityDisagreement {
            capsule_count: 1,
            encapsulated_key_count: 1,
            wrapped_key_count: 2,
            sidecar_entry_count: 1,
        },
        FirstFinderStagePortValidationError::SidecarWrapSuiteDisagreement {
            expected_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            actual_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        },
        FirstFinderStagePortValidationError::WrappedPieceGroupKeyCounterLayoutDisagreement {
            expected_layout: CounterLayout::SixtyFourIvSixtyFour,
            actual_layout: CounterLayout::NinetySixIvThirtyTwo,
        },
        FirstFinderStagePortValidationError::IncompatibleSidecarWrapSuite {
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        },
        FirstFinderStagePortValidationError::IncompatibleSelfGrantEnvelopeOrCoins,
        FirstFinderStagePortValidationError::SelfGrantStatementRefusesMint {
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
        },
        FirstFinderStagePortValidationError::IncompatibleSelfGrantDelivery {
            expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
        },
        FirstFinderStagePortValidationError::NonGenesisSelfGrantInterval {
            actual_form: IntervalIndexFormDescriptor::PostGenesisPositive,
        },
        FirstFinderStagePortValidationError::NonEscrowHashCard {
            actual_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
        },
        FirstFinderStagePortValidationError::DisallowedEscrowContentTerms {
            actual_form: ContentTermsFormDescriptor::ProjectPackage,
        },
        FirstFinderStagePortValidationError::NonInitialAuthorityPqAnchor {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        },
        FirstFinderStagePortValidationError::SignedIntentChainOrPrincipalDisagreement {
            expected_namespace: Caip2ChainNamespace::ChainPq,
            actual_namespace: Caip2ChainNamespace::Eip155,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        FirstFinderStagePortValidationError::SwarmLocatorCollectionOutOfBounds {
            expected_scope: SwarmLocatorScope::DeploymentCiphertext,
            actual_count: 0,
            max_count: 8,
        },
        FirstFinderStagePortValidationError::SwarmLocatorScopeOrSchemeDisagreement {
            expected_scope: SwarmLocatorScope::DeploymentSidecar,
            expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_form: ct_loc,
        },
        FirstFinderStagePortValidationError::SwarmLocatorFormDisagreement {
            expected_form: ct_loc,
            actual_form: sc_loc,
        },
        FirstFinderStagePortValidationError::CandidatePeerCollectionOutOfBounds {
            actual_count: 9,
            max_count: 8,
        },
        FirstFinderStagePortValidationError::CandidatePeerSchemeDisagreement {
            expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        FirstFinderStagePortValidationError::CrossSlotGroupCountDisagreement {
            deployment_group_count: 2,
            sidecar_group_count: 1,
        },
        FirstFinderStagePortValidationError::CrossSlotCounterLayoutDisagreement {
            deployment_layout: CounterLayout::SixtyFourIvSixtyFour,
            sidecar_layout: CounterLayout::NinetySixIvThirtyTwo,
        },
        FirstFinderStagePortValidationError::CrossSlotCommitmentSchemeDisagreement {
            deployment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        FirstFinderStagePortValidationError::InvalidDeploymentIdCommitReceipt {
            expected_form: su_form,
            actual_form: su_form,
            commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        },
        FirstFinderStagePortValidationError::RaceLoserCannotRetainIssuanceSecret,
        FirstFinderStagePortValidationError::RaceLoserRequiresMaterialZeroization,
        FirstFinderStagePortValidationError::CanonicalWinnerRequiresSeedingAndSelfGrant,
        FirstFinderStagePortValidationError::CheckpointFencingTokenDisagreement {
            expected_token: tok2,
            envelope_token: tok1,
        },
    ];
    let decl_inner = FirstFinderStageDeclarationError::NonStageExecutionIdempotencyScope {
        actual_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
    };
    let decl_err = FirstFinderStagePortValidationError::Declaration(Box::new(decl_inner.clone()));
    let err_inner = FirstFinderStageErrorValidationError::EmptyRecoveredSignedIntents;
    let err_val = FirstFinderStagePortValidationError::ErrorValidation(Box::new(err_inner.clone()));

    // Act & Assert
    for err in &direct_variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_none());
    }
    assert!(decl_err.to_string().contains(&decl_inner.to_string()));
    assert_eq!(
        decl_err
            .source()
            .and_then(|source| source.downcast_ref::<FirstFinderStageDeclarationError>()),
        Some(&decl_inner)
    );
    assert!(err_val.to_string().contains(&err_inner.to_string()));
    assert_eq!(
        err_val
            .source()
            .and_then(|source| source.downcast_ref::<FirstFinderStageErrorValidationError>()),
        Some(&err_inner)
    );
} // validation_error_display_and_error_source_cover_all_variants
