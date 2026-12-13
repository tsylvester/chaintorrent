# The document walk

Part of [Planning documents](../planning-documents.md).

The document walk is performed directly over the planning documents, the owner records, and the research areas, with no script, stored state, marker, or checkbox:

- A chain document is **done** when it is written and its [validate-document](../../../process/roles/document/validate-document.md) run reports it clean.
- A chain document is **ready** when every earlier chain document it reads is done and every research area whose requirements file names it as the gated document is concluded.
- An **upstream change** is any change to an owner record, a research conclusion, or a done chain document. It makes every later chain document stale: each is amended and validated again, in chain order.
- The chain is **complete** when the regenerated `dependency_map` and every document before it are done.

A validated chain document is ready for the owner's document commit.
