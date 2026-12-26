//! Secret-free `Debug` implementations for registered member and deps containers in [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};

use crate::declaration::IngestIdentifier;

use super::interface::{IngestCallDeps, IngestRegisteredMember};
#[cfg(any(test, feature = "test-support"))]
use super::interface::{IngestConsumerContractDeps, IngestProducerContractDeps};

struct DebugMembersMap<'a>(&'a BTreeMap<IngestIdentifier, IngestRegisteredMember>);

impl Debug for DebugMembersMap<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (identifier, member) in self.0 {
            map.entry(&identifier.name(), member);
        }
        map.finish()
    }
}

impl Debug for IngestRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestRegisteredMember")
            .field("identifier", &self.declaration.identifier().name())
            .field("declaration", &self.declaration)
            .field("port", &"<dyn IIngestPort>")
            .finish()
    }
}

impl Debug for IngestCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestCallDeps")
            .field("members", &DebugMembersMap(&self.members))
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IngestProducerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestProducerContractDeps")
            .field("member", &"<dyn IIngestPort>")
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IngestConsumerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestConsumerContractDeps")
            .field("member", &"<dyn IIngestPort>")
            .finish()
    }
}
