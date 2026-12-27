//! Structural outer [`PartialEq`]/[`Eq`], secret-free diagnostics-only [`fmt::Display`],
//! and [`Error::source`] implementations for [`DhtDiscoveryError`].

use std::error::Error;
use std::fmt;

use discovery_port::declaration::DiscoveryIdentifier;

use super::interface::{DhtDiscoveryError, DhtDiscoveryErrorRepr};

impl PartialEq for DhtDiscoveryError {
    fn eq(&self, other: &Self) -> bool {
        *self.repr == *other.repr
    }
}

impl Eq for DhtDiscoveryError {}

impl fmt::Display for DhtDiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = DiscoveryIdentifier::Dht.name();
        let kind = self.kind().name();
        let disposition = self.disposition().name();
        let recovery = self.recovery_action().name();
        match &*self.repr {
            DhtDiscoveryErrorRepr::ClockDependency { operation, source } => write!(
                f,
                "discovery member={member} kind={kind} disposition={disposition} recovery={recovery} operation={}: {source}",
                operation.name()
            ),
            DhtDiscoveryErrorRepr::DeclarationInvariant { source } => write!(
                f,
                "discovery member={member} kind={kind} disposition={disposition} recovery={recovery}: {source}"
            ),
            DhtDiscoveryErrorRepr::UdpSocketIo {
                phase,
                io_kind,
                raw_os_code,
            } => match raw_os_code {
                Some(code) => write!(
                    f,
                    "discovery member={member} kind={kind} disposition={disposition} recovery={recovery} phase={} io_kind={} raw_os_code={code}",
                    phase.name(),
                    io_kind.name()
                ),
                None => write!(
                    f,
                    "discovery member={member} kind={kind} disposition={disposition} recovery={recovery} phase={} io_kind={}",
                    phase.name(),
                    io_kind.name()
                ),
            },
            DhtDiscoveryErrorRepr::KrpcProtocolRefusal {
                reason,
                datagram_byte_length,
            } => write!(
                f,
                "discovery member={member} kind={kind} disposition={disposition} recovery={recovery} reason={} datagram_byte_length={datagram_byte_length}",
                reason.name()
            ),
            DhtDiscoveryErrorRepr::BootstrapUnreachable {
                attempted_bootstrap_nodes,
                deadline_millis,
            } => write!(
                f,
                "discovery member={member} kind={kind} disposition={disposition} recovery={recovery} attempted_bootstrap_nodes={attempted_bootstrap_nodes} deadline_millis={deadline_millis}"
            ),
            DhtDiscoveryErrorRepr::CallDeadlineExpired {
                deadline_millis,
                attempts_completed,
            } => write!(
                f,
                "discovery member={member} kind={kind} disposition={disposition} recovery={recovery} deadline_millis={deadline_millis} attempts_completed={attempts_completed}"
            ),
            DhtDiscoveryErrorRepr::RetryBudgetExhausted {
                max_retry_attempts,
                deadline_millis,
            } => write!(
                f,
                "discovery member={member} kind={kind} disposition={disposition} recovery={recovery} max_retry_attempts={max_retry_attempts} deadline_millis={deadline_millis}"
            ),
        }
    }
}

impl Error for DhtDiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.repr {
            DhtDiscoveryErrorRepr::ClockDependency { source, .. } => Some(source),
            DhtDiscoveryErrorRepr::DeclarationInvariant { source } => Some(source),
            DhtDiscoveryErrorRepr::UdpSocketIo { .. }
            | DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. }
            | DhtDiscoveryErrorRepr::BootstrapUnreachable { .. }
            | DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }
}
