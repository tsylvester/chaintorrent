---
name: authordocument
description: authorDocument
disable-model-invocation: true
---
Author one chain document. You run the [author-document role](../../../docs/agents/process/roles/document/author-document.md). The document you are handed (with its author, and the proposal author it reviews where it is a review-stage document, when in multi-author mode), and the upstream change that drives it in amend mode, is the scope.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Fill every section of the template from those sources. Every value, name, and set comes from a source; name each element's source before writing it. Where no source supports an element, write no substitute: state it as an open question, either a question for the owner or an outcome that needs research. In amend mode, change only what the upstream change alters and leave the rest as it stands (`business-case.md`, `business-case-critique.md`, and `business-case-revised.md` are preserved as-is once written and are never amended).

Write the document at its output, as `docs/agents/standards/planning/planning-documents.md` declares for single-author or multi-author mode; never convert a single-author flat `docs/planning/` project into a multi-author `docs/planning/authors/` layout. Write nothing else.

End with the report of the role in `docs/agents/process/roles/document/author-document.md`, and sign.
