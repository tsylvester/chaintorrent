# The document walk

Part of [Planning documents](../planning-documents.md).

The document walk is performed directly over the planning documents, the owner records, and the research areas, with no script, stored state, marker, or checkbox:

- A chain document is **done** when it is written and its [validate-document](../../../process/roles/document/validate-document.md) run reports it clean. Once `business_case` (`business-case.md`), `business_case_critique` (`business-case-critique.md`), and `business-case-revised.md` (where present) exist on disk, they are preserved as-is across later revision passes and treated as done without amendment or re-validation.
- A chain document in the active layout ([authors](authors.md)) is **ready** when every earlier chain document it reads is done and every research area whose requirements file names it as the gated document is concluded. Multi-author comparison-vector and pairwise/document synthesis stages are part of the walk only when two or more authors are configured.
- An **upstream change** is any change to an owner record, a research conclusion, or a done chain document. It makes every later revisable chain document stale — excluding `business-case.md`, `business-case-critique.md`, and `business-case-revised.md`, which are preserved as-is once written — so each later revisable document is amended and validated again, in chain order.
- The chain is **complete** when the regenerated `dependency_map` and every active chain document before it are done.

A validated chain document is ready for the owner's document commit.
