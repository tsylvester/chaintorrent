//! Shared configurable `IChainPort` test double (`QuorumTestChainPort`) and bounded future polling helper for [`super`] unit tests.

use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};

use crate::declaration::ChainOperation;
use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainValidErrorParams, ChainValidFailureEnvelope,
    SampleChainMemberErrorOverrides, build_sample_chain_member_error,
};
use crate::ledger_views::{
    ChainIdentifier, CtJmtStateProofPacket, CtJmtStateProofPacketConstructorParams,
    SettlementReference, VerifiedChainProofBundle, VerifiedChainProofBundleConstructorParams,
};
use crate::port::{IChainPort, StateProofSlotQuery};

pub(super) struct YieldOnceFuture<T> {
    yields_remaining: u8,
    value: Option<T>,
}

impl<T: Unpin> Future for YieldOnceFuture<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.yields_remaining > 0_u8 {
            this.yields_remaining = this.yields_remaining.saturating_sub(1_u8);
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        match this.value.take() {
            Some(val) => Poll::Ready(val),
            None => Poll::Pending,
        }
    }
}

pub(super) fn poll_to_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..64_u8 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
    }
    unreachable!("bounded quorum test future must resolve within 64 polls")
}

#[derive(Clone, Debug)]
pub(super) enum QuorumPortBehavior {
    Healthy {
        head: SettlementReference,
        view_tau_soft_seconds: Option<u32>,
        valid_until_unix_seconds: Option<u64>,
        divergence_tag: u8,
        pending_polls: u8,
    },
    TransportUnreachable,
    LaggingTierRefusal,
    ReorgReplaced {
        head: SettlementReference,
        replacement: Box<SettlementReference>,
    },
    ReorgUnreplacedError {
        head: SettlementReference,
    },
    CorruptChainPqProofValueRefusal {
        head: SettlementReference,
    },
    OmitChainPqProofQuery {
        head: SettlementReference,
    },
    ValueRefusalOnPrimaryQuery {
        head: SettlementReference,
    },
    TransportFailureOnPrimaryQuery {
        head: SettlementReference,
    },
}

#[derive(Clone, Debug)]
pub(super) struct QuorumTestChainPort {
    pub(super) chain: ChainIdentifier,
    pub(super) behavior: QuorumPortBehavior,
}

impl QuorumTestChainPort {
    pub(super) fn healthy(
        chain: ChainIdentifier,
        head: SettlementReference,
    ) -> Arc<dyn IChainPort> {
        Arc::new(Self {
            chain,
            behavior: QuorumPortBehavior::Healthy {
                head,
                view_tau_soft_seconds: None,
                valid_until_unix_seconds: None,
                divergence_tag: 0_u8,
                pending_polls: 0_u8,
            },
        })
    }

    pub(super) fn with_behavior(
        chain: ChainIdentifier,
        behavior: QuorumPortBehavior,
    ) -> Arc<dyn IChainPort> {
        Arc::new(Self { chain, behavior })
    }

    pub(super) fn head_ref(&self) -> Option<SettlementReference> {
        match &self.behavior {
            QuorumPortBehavior::Healthy { head, .. }
            | QuorumPortBehavior::ReorgReplaced { head, .. }
            | QuorumPortBehavior::ReorgUnreplacedError { head }
            | QuorumPortBehavior::CorruptChainPqProofValueRefusal { head }
            | QuorumPortBehavior::OmitChainPqProofQuery { head }
            | QuorumPortBehavior::ValueRefusalOnPrimaryQuery { head }
            | QuorumPortBehavior::TransportFailureOnPrimaryQuery { head } => Some(*head),
            QuorumPortBehavior::TransportUnreachable | QuorumPortBehavior::LaggingTierRefusal => {
                None
            }
        }
    }

    pub(super) fn pending_polls(&self) -> u8 {
        match &self.behavior {
            QuorumPortBehavior::Healthy { pending_polls, .. } => *pending_polls,
            QuorumPortBehavior::TransportUnreachable
            | QuorumPortBehavior::LaggingTierRefusal
            | QuorumPortBehavior::ReorgReplaced { .. }
            | QuorumPortBehavior::ReorgUnreplacedError { .. }
            | QuorumPortBehavior::CorruptChainPqProofValueRefusal { .. }
            | QuorumPortBehavior::OmitChainPqProofQuery { .. }
            | QuorumPortBehavior::ValueRefusalOnPrimaryQuery { .. }
            | QuorumPortBehavior::TransportFailureOnPrimaryQuery { .. } => 0_u8,
        }
    }

    pub(super) fn divergence_tag(&self) -> u8 {
        match &self.behavior {
            QuorumPortBehavior::Healthy { divergence_tag, .. } => *divergence_tag,
            QuorumPortBehavior::TransportUnreachable
            | QuorumPortBehavior::LaggingTierRefusal
            | QuorumPortBehavior::ReorgReplaced { .. }
            | QuorumPortBehavior::ReorgUnreplacedError { .. }
            | QuorumPortBehavior::CorruptChainPqProofValueRefusal { .. }
            | QuorumPortBehavior::OmitChainPqProofQuery { .. }
            | QuorumPortBehavior::ValueRefusalOnPrimaryQuery { .. }
            | QuorumPortBehavior::TransportFailureOnPrimaryQuery { .. } => 0_u8,
        }
    }

    pub(super) fn view_tau_soft(&self) -> Option<u32> {
        match &self.behavior {
            QuorumPortBehavior::Healthy {
                view_tau_soft_seconds,
                ..
            } => *view_tau_soft_seconds,
            QuorumPortBehavior::TransportUnreachable
            | QuorumPortBehavior::LaggingTierRefusal
            | QuorumPortBehavior::ReorgReplaced { .. }
            | QuorumPortBehavior::ReorgUnreplacedError { .. }
            | QuorumPortBehavior::CorruptChainPqProofValueRefusal { .. }
            | QuorumPortBehavior::OmitChainPqProofQuery { .. }
            | QuorumPortBehavior::ValueRefusalOnPrimaryQuery { .. }
            | QuorumPortBehavior::TransportFailureOnPrimaryQuery { .. } => None,
        }
    }

    pub(super) fn valid_until(&self) -> Option<u64> {
        match &self.behavior {
            QuorumPortBehavior::Healthy {
                valid_until_unix_seconds,
                ..
            } => *valid_until_unix_seconds,
            QuorumPortBehavior::TransportUnreachable
            | QuorumPortBehavior::LaggingTierRefusal
            | QuorumPortBehavior::ReorgReplaced { .. }
            | QuorumPortBehavior::ReorgUnreplacedError { .. }
            | QuorumPortBehavior::CorruptChainPqProofValueRefusal { .. }
            | QuorumPortBehavior::OmitChainPqProofQuery { .. }
            | QuorumPortBehavior::ValueRefusalOnPrimaryQuery { .. }
            | QuorumPortBehavior::TransportFailureOnPrimaryQuery { .. } => None,
        }
    }

    pub(super) fn member_error(
        &self,
        disposition: ChainPreEffectDisposition,
        operation: ChainOperation,
        code: u16,
    ) -> ChainError {
        ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::PreEffectMember {
                disposition,
                member: self.chain,
                operation,
                source: Box::new(build_sample_chain_member_error(
                    SampleChainMemberErrorOverrides {
                        member: Some(self.chain),
                        operation: Some(operation),
                        code: Some(code),
                    },
                )),
                recovered_input: None,
            },
            observation_context: None,
        })
    }

    pub(super) fn check_primary_fault(&self, operation: ChainOperation) -> Option<ChainError> {
        match &self.behavior {
            QuorumPortBehavior::TransportUnreachable
            | QuorumPortBehavior::TransportFailureOnPrimaryQuery { .. } => {
                Some(self.member_error(ChainPreEffectDisposition::PreEffectFailure, operation, 503))
            }
            QuorumPortBehavior::LaggingTierRefusal
            | QuorumPortBehavior::ValueRefusalOnPrimaryQuery { .. } => {
                Some(self.member_error(ChainPreEffectDisposition::ValueRefusal, operation, 409))
            }
            QuorumPortBehavior::Healthy { .. }
            | QuorumPortBehavior::ReorgReplaced { .. }
            | QuorumPortBehavior::ReorgUnreplacedError { .. }
            | QuorumPortBehavior::CorruptChainPqProofValueRefusal { .. }
            | QuorumPortBehavior::OmitChainPqProofQuery { .. } => None,
        }
    }

    pub(super) fn wrap_ready<'a, T: Send + Unpin + 'a>(
        &self,
        value: T,
    ) -> Pin<Box<dyn Future<Output = T> + Send + 'a>> {
        let yields = self.pending_polls();
        if yields == 0_u8 {
            Box::pin(ready(value))
        } else {
            Box::pin(YieldOnceFuture {
                yields_remaining: yields,
                value: Some(value),
            })
        }
    }
}

pub(super) fn build_matching_pq_bundle(
    reference: SettlementReference,
    state_slot_queries: &[StateProofSlotQuery],
    omit_first: bool,
    divergence_tag: u8,
) -> Option<VerifiedChainProofBundle> {
    let mut packets = Vec::new();
    let skip_count = usize::from(omit_first);
    for query in state_slot_queries.iter().skip(skip_count) {
        let leaf_byte = 0x77_u8.wrapping_add(divergence_tag);
        let packet = CtJmtStateProofPacket::try_new(CtJmtStateProofPacketConstructorParams {
            settlement_reference: reference,
            target_principal_64b: query.account_principal.clone(),
            slot_key_64b: query.storage_slot_key_64b,
            is_inclusion: true,
            proved_leaf_value_64b: Some([leaf_byte; BYTES64_IDENTIFIER_BYTES]),
            ancestry_mmr_peak_bytes: vec![0xAA_u8; 64],
            jmt_proof_bytes: vec![0xBB_u8; 128],
        })
        .ok()?;
        packets.push(packet);
    }
    if packets.is_empty() {
        let fallback_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..PrincipalIdConstructorParamsOverrides::default()
        });
        let packet = CtJmtStateProofPacket::try_new(CtJmtStateProofPacketConstructorParams {
            settlement_reference: reference,
            target_principal_64b: fallback_principal,
            slot_key_64b: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
            is_inclusion: true,
            proved_leaf_value_64b: Some([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
            ancestry_mmr_peak_bytes: vec![0xAA_u8; 64],
            jmt_proof_bytes: vec![0xBB_u8; 128],
        })
        .ok()?;
        packets.push(packet);
    }
    VerifiedChainProofBundle::try_new(VerifiedChainProofBundleConstructorParams {
        settlement_reference: reference,
        state_proofs: packets,
        event_proofs: Vec::new(),
    })
    .ok()
}
