//! `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

use chain_forms_port::call::ChainFormsCallDeps;
use chain_port::call::{
    ChainCallDeps, ChainEndpointOrdinal, ChainEndpointOrdinalConstructorParamsOverrides,
    build_chain_endpoint_ordinal,
};
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use identity_port::declaration::{
    IdentityMemberDeclarationConstructorParamsOverrides, build_identity_member_declaration,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::SignatureIdentifier;

use crate::settings::{
    PublisherAuthorityIdentitySettings, PublisherAuthorityIdentitySettingsOverrides,
    build_publisher_authority_identity_settings,
};

use super::interface::{
    PublisherAuthorityIdentityConcrete, PublisherAuthorityIdentityConcreteParams,
    PublisherAuthorityIdentityConcretePayload, PublisherAuthorityIdentityDeps,
};

/// Optional field overrides for [`build_publisher_authority_identity_deps`].
#[derive(Clone, Debug, Default)]
pub struct PublisherAuthorityIdentityDepsOverrides {
    /// Optional replacement `hashing-port` family-call dependency table.
    pub hashing_call_deps: Option<HashingCallDeps>,
    /// Optional replacement `signature-port` family-call dependency table.
    pub signature_call_deps: Option<SignatureCallDeps>,
    /// Optional replacement `chain-forms-port` family-call dependency table.
    pub chain_forms_call_deps: Option<ChainFormsCallDeps>,
    /// Optional replacement `chain-port` family-call dependency table.
    pub chain_call_deps: Option<ChainCallDeps>,
}

/// Builds a [`PublisherAuthorityIdentityDeps`] from handed inner family-call dependency tables and optional overrides.
#[must_use]
pub fn build_publisher_authority_identity_deps(
    hashing_call_deps: HashingCallDeps,
    signature_call_deps: SignatureCallDeps,
    chain_forms_call_deps: ChainFormsCallDeps,
    chain_call_deps: ChainCallDeps,
    overrides: PublisherAuthorityIdentityDepsOverrides,
) -> PublisherAuthorityIdentityDeps {
    PublisherAuthorityIdentityDeps {
        hashing_call_deps: overrides.hashing_call_deps.unwrap_or(hashing_call_deps),
        signature_call_deps: overrides.signature_call_deps.unwrap_or(signature_call_deps),
        chain_forms_call_deps: overrides
            .chain_forms_call_deps
            .unwrap_or(chain_forms_call_deps),
        chain_call_deps: overrides.chain_call_deps.unwrap_or(chain_call_deps),
    }
}

/// Optional field overrides for [`build_publisher_authority_identity_concrete_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentityConcreteParamsOverrides {
    /// Optional replacement `hashing-port` member identifier (defaults to `HashingIdentifier::CtMerkle`).
    pub hashing_identifier: Option<HashingIdentifier>,
    /// Optional replacement `signature-port` `ML-DSA-87` member identifier (defaults to `SignatureIdentifier::MlDsa87`).
    pub ml_dsa_87_signature_identifier: Option<SignatureIdentifier>,
    /// Optional replacement `chain-port` endpoint ordinal (defaults to `PRIMARY_CHAIN_ENDPOINT_INDEX`).
    pub chain_endpoint_ordinal: Option<ChainEndpointOrdinal>,
    /// Optional replacement minimum settlement tier (defaults to `SettlementTierIdentifier::Soft`).
    pub minimum_chain_settlement_tier: Option<SettlementTierIdentifier>,
}

/// Builds a valid [`PublisherAuthorityIdentityConcreteParams`] defaulting to `CtMerkle`, `MlDsa87`, `PRIMARY_CHAIN_ENDPOINT_INDEX`, and `Soft`.
#[must_use]
pub fn build_publisher_authority_identity_concrete_params(
    overrides: PublisherAuthorityIdentityConcreteParamsOverrides,
) -> PublisherAuthorityIdentityConcreteParams {
    PublisherAuthorityIdentityConcreteParams {
        hashing_identifier: overrides
            .hashing_identifier
            .unwrap_or(HashingIdentifier::CtMerkle),
        ml_dsa_87_signature_identifier: overrides
            .ml_dsa_87_signature_identifier
            .unwrap_or(SignatureIdentifier::MlDsa87),
        chain_endpoint_ordinal: overrides.chain_endpoint_ordinal.unwrap_or_else(|| {
            build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default())
        }),
        minimum_chain_settlement_tier: overrides
            .minimum_chain_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_publisher_authority_identity_concrete_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentityConcretePayloadOverrides {
    /// Optional replacement admitted [`PublisherAuthorityIdentitySettings`].
    pub settings: Option<PublisherAuthorityIdentitySettings>,
}

/// Builds a valid [`PublisherAuthorityIdentityConcretePayload`] composing [`build_publisher_authority_identity_settings`].
#[must_use]
pub fn build_publisher_authority_identity_concrete_payload(
    overrides: PublisherAuthorityIdentityConcretePayloadOverrides,
) -> PublisherAuthorityIdentityConcretePayload {
    PublisherAuthorityIdentityConcretePayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_publisher_authority_identity_settings(
                PublisherAuthorityIdentitySettingsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_publisher_authority_identity_concrete`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentityConcreteOverrides {
    /// Optional replacement [`PublisherAuthorityIdentityConcreteParams`].
    pub params: Option<PublisherAuthorityIdentityConcreteParams>,
    /// Optional replacement [`PublisherAuthorityIdentityConcretePayload`].
    pub payload: Option<PublisherAuthorityIdentityConcretePayload>,
}

/// Builds a valid [`PublisherAuthorityIdentityConcrete`] from handed [`PublisherAuthorityIdentityDeps`] and optional overrides.
#[must_use]
pub fn build_publisher_authority_identity_concrete(
    deps: PublisherAuthorityIdentityDeps,
    overrides: PublisherAuthorityIdentityConcreteOverrides,
) -> PublisherAuthorityIdentityConcrete {
    let params = overrides.params.unwrap_or_else(|| {
        build_publisher_authority_identity_concrete_params(
            PublisherAuthorityIdentityConcreteParamsOverrides::default(),
        )
    });
    let payload = overrides.payload.unwrap_or_else(|| {
        build_publisher_authority_identity_concrete_payload(
            PublisherAuthorityIdentityConcretePayloadOverrides::default(),
        )
    });
    match PublisherAuthorityIdentityConcrete::try_new(deps.clone(), params, payload) {
        Ok(concrete) => concrete,
        Err(_) => PublisherAuthorityIdentityConcrete {
            declaration: build_identity_member_declaration(
                IdentityMemberDeclarationConstructorParamsOverrides::default(),
            ),
            deps,
            params,
        },
    }
}
