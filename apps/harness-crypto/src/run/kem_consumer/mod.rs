#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test_basic;
#[cfg(test)]
mod test_error;

use chain::{IChainAdapter, IEntitlementStateAdapter};
use chain_forms::IChainForms;
use encoding::{EncodingDeclaration, IEncoderAdapter};
use envelope::{
    CreateKeyAgreementDeps, CreateKeyAgreementParams, CreateKeyAgreementPayload,
    create_key_agreement,
};
use kem::{
    ConsumeKemParams, ConsumeKemPayload, ICredentialKemAdapter, IKemConsumer, KemIdentity,
    SetupScope,
};
use pairing::{IPairingArithmetic, IPairingReference};

use crate::run::provides::{KeyAgreementConsumer, KeyAgreementConsumerConstructorParams};
use interface::{
    KemConsumer, KemConsumerConstructorParams, KemConsumerErrorReturn, KemConsumerReturn,
    KemConsumerTryNewReturn, PairedIdentities,
};

use crate::config::provides::{AdmittedIdentities, AdmittedIdentity};
use crate::delivery::provides::AdmittedKemIdentity;

#[cfg(test)]
pub(super) fn pair_identities(identities: &AdmittedIdentities) -> PairedIdentities<'_> {
    fn pair(identity: &AdmittedIdentity) -> AdmittedKemIdentity<'_> {
        match identity {
            AdmittedIdentity::Entitlement { canonical } => AdmittedKemIdentity {
                setup_scope: SetupScope::Entitlement,
                identity: KemIdentity::Entitlement {
                    canonical: canonical.as_slice(),
                },
            },
            AdmittedIdentity::Asset { root } => AdmittedKemIdentity {
                setup_scope: SetupScope::Asset { root },
                identity: KemIdentity::Asset { root },
            },
        }
    }
    pair_identities_impl(identities, pair)
}

#[cfg(not(test))]
fn pair_identities(identities: &AdmittedIdentities) -> PairedIdentities<'_> {
    fn pair(identity: &AdmittedIdentity) -> AdmittedKemIdentity<'_> {
        match identity {
            AdmittedIdentity::Entitlement { canonical } => AdmittedKemIdentity {
                setup_scope: SetupScope::Entitlement,
                identity: KemIdentity::Entitlement {
                    canonical: canonical.as_slice(),
                },
            },
            AdmittedIdentity::Asset { root } => AdmittedKemIdentity {
                setup_scope: SetupScope::Asset { root },
                identity: KemIdentity::Asset { root },
            },
        }
    }
    pair_identities_impl(identities, pair)
}

fn pair_identities_impl<'a>(
    identities: &'a AdmittedIdentities,
    pair: fn(&'a AdmittedIdentity) -> AdmittedKemIdentity<'a>,
) -> PairedIdentities<'a> {
    PairedIdentities {
        proof_identity: pair(&identities.proof),
        identities: identities.mapping.iter().map(pair).collect(),
    }
}

impl<'a, P, C, E, F> KemConsumer<'a, P, C, E, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    E: IEncoderAdapter,
    F: IChainForms,
{
    pub fn try_new(
        params: KemConsumerConstructorParams<'a, P, C, E, F>,
    ) -> KemConsumerTryNewReturn<'a, P, C, E, F> {
        Ok(KemConsumer {
            pairing: params.pairing,
            chain: params.chain,
            hash_to_scalar: params.hash_to_scalar,
            encoder: params.encoder,
            random: params.random,
            pairing_declaration: params.pairing_declaration,
            chain_declaration: params.chain_declaration,
            encoding_declaration: params.encoding_declaration,
            chain_forms_declaration: params.chain_forms_declaration,
            kem_concrete: params.kem_concrete,
            mint: params.mint,
            transfer: params.transfer,
            identities: params.identities,
            key_agreement: params.key_agreement,
            delivery_proof: params.delivery_proof,
            generate: params.generate,
            verifier: params.verifier,
            deployment_record: params.deployment_record,
            statement_version: params.statement_version,
            iterations: params.iterations,
        })
    }
}

impl<'a, P, C, E, F> IKemConsumer<P> for KemConsumer<'a, P, C, E, F>
where
    P: IPairingArithmetic + IPairingReference,
    C: IChainAdapter + IEntitlementStateAdapter<Forms = F>,
    E: IEncoderAdapter,
    F: IChainForms,
{
    type Output = KemConsumerReturn;

    fn consume_kem<K: ICredentialKemAdapter<Pairing = P>>(
        &self,
        _params: ConsumeKemParams,
        payload: ConsumeKemPayload<K>,
    ) -> Self::Output {
        let PairedIdentities {
            proof_identity,
            identities,
        } = pair_identities(self.identities);
        let Ok(consumer) = KeyAgreementConsumer::try_new(KeyAgreementConsumerConstructorParams {
            pairing: self.pairing,
            chain: self.chain,
            hash_to_scalar: self.hash_to_scalar,
            encoder: self.encoder,
            random: self.random,
            kem: &payload.adapter,
            pairing_declaration: self.pairing_declaration,
            chain_declaration: self.chain_declaration,
            encoding_declaration: EncodingDeclaration {
                concrete: self.encoding_declaration.concrete,
                identifier: self.encoding_declaration.identifier,
                adapter_version: self.encoding_declaration.adapter_version,
                interface_version: self.encoding_declaration.interface_version,
                type_name: self.encoding_declaration.type_name,
            },
            chain_forms_declaration: self.chain_forms_declaration,
            kem_concrete: self.kem_concrete,
            key_agreement_concrete: self.key_agreement.concrete.clone(),
            mint: self.mint.clone(),
            transfer: self.transfer.clone(),
            identities,
            proof_identity,
            delivery_proof: self.delivery_proof,
            generate: self.generate.clone(),
            verifier: self.verifier.clone(),
            deployment_record: self.deployment_record.clone(),
            statement_version: self.statement_version,
            iterations: self.iterations,
        });
        let output = match create_key_agreement(
            &CreateKeyAgreementDeps {
                pairing: self.pairing,
                hash_to_scalar: self.hash_to_scalar,
                encoder: self.encoder,
                random: self.random,
                consumer,
            },
            CreateKeyAgreementParams {
                concrete: self.key_agreement.concrete.clone(),
            },
            CreateKeyAgreementPayload,
        ) {
            Err(error) => return Err(KemConsumerErrorReturn::KeyAgreement(error)),
            Ok(success) => success.output,
        };
        match output {
            Err(error) => Err(KemConsumerErrorReturn::KeyAgreementConsumer(error)),
            Ok(success) => Ok(success),
        }
    }
}
