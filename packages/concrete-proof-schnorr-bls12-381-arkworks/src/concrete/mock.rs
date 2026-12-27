//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::ready;
use std::sync::Arc;

use chain_forms_port::call::{
    ChainFormsCallDeps, ChainFormsCallDepsOverrides, build_chain_forms_call_deps,
};
use chain_forms_port::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};
use chain_forms_port::error::{
    ChainFormsError, ChainFormsErrorContext, ChainFormsErrorDomain, ChainFormsErrorIdentifierError,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsMemberContext,
    ChainFormsPreEffectCause, ChainFormsPreEffectDisposition, ChainFormsStageKeyContext,
};
use chain_forms_port::port::{
    AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
    DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
    EncodeStatementTranscriptParams, EncodeStatementTranscriptPayload,
    EncodeStatementTranscriptReturn, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptPayload, EncodeUnsignedIntentTranscriptReturn,
    ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptReturn, IChainFormsPort,
};
use entropy_port::call::{EntropyCallDeps, EntropyCallDepsOverrides, build_entropy_call_deps};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::port::IEntropyPort;
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteInitialState,
    build_entropy_port_substitute,
};
use envelope_port::call::{EnvelopeCallDeps, EnvelopeMemberMap};
use envelope_port::declaration::{EnvelopeIdentifier, EnvelopeOperation};
use envelope_port::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs,
};
use envelope_port::port::{
    EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
    EnvelopeUnwrapCallFuture, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
    EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
    EnvelopeWrapCallFuture, EnvelopeWrapParams, EnvelopeWrapPayload, IEnvelopePort,
};
use hashing_port::call::{
    HashingCallDeps, HashingCallDepsOverrides, HashingCallMember, HashingCallMemberOverrides,
    build_hashing_call_deps, build_hashing_call_member,
};
use hashing_port::declaration::{HashingIdentifier, build_hashing_output};
use hashing_port::port::{HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort};
use kem_port::call::{KemCallDeps, KemCallDepsOverrides, build_kem_call_deps};

use crate::declaration::{
    SchnorrBls12_381ArkworksDeclaration, SchnorrBls12_381ArkworksDeclarationOverrides,
    build_schnorr_bls12_381_arkworks_declaration,
};

use super::interface::{
    SchnorrBls12_381ArkworksConcrete, SchnorrBls12_381ArkworksConcreteDeps,
    SchnorrBls12_381ArkworksConcreteParams,
};

struct StubHashingPort;

impl IHashingPort for StubHashingPort {
    fn invoke(
        &self,
        _params: HashingPortParams,
        _payload: HashingPortPayload,
    ) -> HashingPortReturn {
        Ok(build_hashing_output(Default::default()))
    }
}

struct StubChainFormsPort;

impl StubChainFormsPort {
    fn refusal(operation: ChainFormsOperationKind) -> ChainFormsError {
        ChainFormsError::new(ChainFormsErrorParams {
            context: ChainFormsErrorContext {
                member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm),
                operation,
                stage_key: ChainFormsStageKeyContext::Absent,
            },
            classification: ChainFormsFailureClassification::PreEffectRecovered {
                disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                cause: ChainFormsPreEffectCause::from_member_error(
                    ChainFormsErrorIdentifierError::InvalidWireCode {
                        domain: ChainFormsErrorDomain::InputSlot,
                        wire_code: 0,
                    },
                ),
                unconsumed_inputs: Vec::new(),
            },
        })
    }
}

impl IChainFormsPort for StubChainFormsPort {
    fn derive_principal(
        &self,
        _params: DerivePrincipalParams,
        _payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        Err(Self::refusal(ChainFormsOperationKind::DerivePrincipal))
    }

    fn encode_statement_transcript(
        &self,
        _params: EncodeStatementTranscriptParams,
        _payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        Err(Self::refusal(
            ChainFormsOperationKind::EncodeStatementTranscript,
        ))
    }

    fn encode_unsigned_intent_transcript(
        &self,
        _params: EncodeUnsignedIntentTranscriptParams,
        _payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        Err(Self::refusal(
            ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
        ))
    }

    fn assemble_signed_intent(
        &self,
        _params: AssembleSignedIntentParams,
        _payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        Err(Self::refusal(ChainFormsOperationKind::AssembleSignedIntent))
    }

    fn extract_signed_intent_transcript(
        &self,
        _params: ExtractSignedIntentTranscriptParams,
        _payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        Err(Self::refusal(
            ChainFormsOperationKind::ExtractSignedIntentTranscript,
        ))
    }
}

struct StubEnvelopePort;

impl StubEnvelopePort {
    fn refusal(operation: EnvelopeOperation) -> EnvelopeError {
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    }
}

impl IEnvelopePort for StubEnvelopePort {
    fn generate_keys<'a>(
        &'a self,
        _params: EnvelopeGenerateKeysParams,
        _payload: EnvelopeGenerateKeysPayload,
    ) -> EnvelopeGenerateKeysCallFuture<'a> {
        Box::pin(ready(Err(Self::refusal(EnvelopeOperation::GenerateKeys))))
    }

    fn verify_pop<'a>(
        &'a self,
        _params: EnvelopeVerifyPopParams,
        _payload: EnvelopeVerifyPopPayload,
    ) -> EnvelopeVerifyPopCallFuture<'a> {
        Box::pin(ready(Err(Self::refusal(EnvelopeOperation::VerifyPop))))
    }

    fn wrap<'a>(
        &'a self,
        _params: EnvelopeWrapParams,
        _payload: EnvelopeWrapPayload,
    ) -> EnvelopeWrapCallFuture<'a> {
        Box::pin(ready(Err(Self::refusal(EnvelopeOperation::Wrap))))
    }

    fn unwrap<'a>(
        &'a self,
        _params: EnvelopeUnwrapParams,
        _payload: EnvelopeUnwrapPayload,
    ) -> EnvelopeUnwrapCallFuture<'a> {
        Box::pin(ready(Err(Self::refusal(EnvelopeOperation::Unwrap))))
    }
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_concrete_deps`].
#[derive(Clone, Debug, Default)]
pub struct SchnorrBls12_381ArkworksConcreteDepsOverrides {
    /// Optional replacement `entropy-port` call deps.
    pub entropy_call_deps: Option<EntropyCallDeps>,
    /// Optional replacement `hashing-port` call deps.
    pub hashing_call_deps: Option<HashingCallDeps>,
    /// Optional replacement `chain-forms-port` call deps.
    pub chain_forms_call_deps: Option<ChainFormsCallDeps>,
    /// Optional replacement `kem-port` call deps.
    pub kem_call_deps: Option<KemCallDeps>,
    /// Optional replacement `envelope-port` call deps.
    pub envelope_call_deps: Option<EnvelopeCallDeps>,
}

/// Builds valid [`SchnorrBls12_381ArkworksConcreteDeps`] wired with a seeded healthy [`entropy_port::port_substitute::EntropyPortSubstitute`] and all five declared inner family collaborators.
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_concrete_deps(
    overrides: SchnorrBls12_381ArkworksConcreteDepsOverrides,
) -> SchnorrBls12_381ArkworksConcreteDeps {
    let default_decl = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let entropy_call_deps = overrides.entropy_call_deps.unwrap_or_else(|| {
        let substitute: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
            EntropyPortSubstituteConstructorParamsOverrides {
                handle_scope: Some(default_decl.inner_selections().entropy_handle_scope()),
                initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 42_u64 }),
                ..EntropyPortSubstituteConstructorParamsOverrides::default()
            },
        ));
        let mut members: BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>> = BTreeMap::new();
        members.insert(EntropyIdentifier::Os, substitute);
        build_entropy_call_deps(members, EntropyCallDepsOverrides::default())
    });
    let hashing_call_deps = overrides.hashing_call_deps.unwrap_or_else(|| {
        let member: HashingCallMember = build_hashing_call_member(
            Arc::new(StubHashingPort),
            HashingCallMemberOverrides::default(),
        );
        build_hashing_call_deps(HashingCallDepsOverrides {
            members: Some(BTreeMap::from([(HashingIdentifier::CtMerkle, member)])),
        })
    });
    let chain_forms_call_deps = overrides.chain_forms_call_deps.unwrap_or_else(|| {
        let mut members: BTreeMap<ChainFormsIdentifier, Arc<dyn IChainFormsPort>> = BTreeMap::new();
        members.insert(ChainFormsIdentifier::Evm, Arc::new(StubChainFormsPort));
        build_chain_forms_call_deps(members, ChainFormsCallDepsOverrides::default())
    });
    let kem_call_deps = overrides
        .kem_call_deps
        .unwrap_or_else(|| build_kem_call_deps(KemCallDepsOverrides::default()));
    let envelope_call_deps = overrides.envelope_call_deps.unwrap_or_else(|| {
        let mut members: EnvelopeMemberMap = BTreeMap::new();
        members.insert(
            EnvelopeIdentifier::ElgamalBls12_381Arkworks,
            Arc::new(StubEnvelopePort),
        );
        EnvelopeCallDeps { members }
    });
    SchnorrBls12_381ArkworksConcreteDeps {
        entropy_call_deps,
        hashing_call_deps,
        chain_forms_call_deps,
        kem_call_deps,
        envelope_call_deps,
    }
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_concrete_params`] and [`build_schnorr_bls12_381_arkworks_concrete`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksConcreteParamsOverrides {
    /// Optional replacement validated [`SchnorrBls12_381ArkworksDeclaration`].
    pub declaration: Option<SchnorrBls12_381ArkworksDeclaration>,
}

/// Builds valid [`SchnorrBls12_381ArkworksConcreteParams`] defaulting to [`build_schnorr_bls12_381_arkworks_declaration`].
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_concrete_params(
    overrides: SchnorrBls12_381ArkworksConcreteParamsOverrides,
) -> SchnorrBls12_381ArkworksConcreteParams {
    SchnorrBls12_381ArkworksConcreteParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_schnorr_bls12_381_arkworks_declaration(
                SchnorrBls12_381ArkworksDeclarationOverrides::default(),
            )
        }),
    }
}

/// Builds a ready [`SchnorrBls12_381ArkworksConcrete`] over handed `deps` ahead of `overrides`.
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_concrete(
    deps: SchnorrBls12_381ArkworksConcreteDeps,
    overrides: SchnorrBls12_381ArkworksConcreteParamsOverrides,
) -> SchnorrBls12_381ArkworksConcrete {
    let params = build_schnorr_bls12_381_arkworks_concrete_params(overrides);
    SchnorrBls12_381ArkworksConcrete::try_new(deps, params)
        .expect("build_schnorr_bls12_381_arkworks_concrete must succeed with valid deps and params")
}
