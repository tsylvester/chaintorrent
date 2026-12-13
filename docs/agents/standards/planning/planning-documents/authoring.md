# Authoring

Part of [Planning documents](../planning-documents.md).

A chain document reads the owner records, every earlier chain document, and the conclusion and deferred requirements of every concluded research area; a review-stage document reads the proposal documents (at `docs/planning/<output>` in single-author mode, or the proposal set it reviews in multi-author mode; see [authors](authors.md)). It fills every section of its template from those sources and states each element's source. An element no source supports is an open question: either a question for the owner or an outcome that needs research.

Amending a document changes only what the driving change alters and leaves the rest as it stands. Once written on disk, `business-case.md`, `business-case-critique.md`, and `business-case-revised.md` (where present) are preserved as-is and are never amended during later revision passes; where a later owner record, research conclusion, or rule update supersedes a statement in a preserved business-case document, downstream chain documents follow the current owner records, research conclusions, and rules without editing the business-case documents.
