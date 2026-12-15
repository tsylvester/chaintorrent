---
name: authordocument
description: authorDocument
disable-model-invocation: true
---
Author one chain document. You run the [author-document role](../../../docs/agents/process/roles/document/author-document.md). The document you are handed (with its author, and the proposal author it reviews where it is a review-stage document, when in multi-author mode), the upstream changes that drive it in amend mode, and each finding a `validate-document` run held for it, is the scope.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Fill every section of the template from those sources, as the document's line in `docs/templates/Document descriptors.md` describes it. Every value, name, and set comes from a source; name each element's source before writing it. Where no source supports an element, write no substitute: state it as an open question, either a question for the owner or an outcome that needs research. Apply each held finding as part of the driving change. For `business_case_revised`, read `business-case.md` and `business-case-critique.md` and write, from the business case's template, a revision that answers each point of the critique.

In amend mode, change only what the driving change alters and leave the rest as it stands; where it alters nothing in the document, write nothing and report the document unchanged. `business-case.md`, `business-case-critique.md`, and `business-case-revised.md` are preserved as-is once written and are never amended. Keep each section the document links out to an entry, and each refined row of the dependency map, as it stands (`docs/agents/standards/planning/planning-documents/authoring.md`, "Move and link"); report an amendment that would change one as a finding against its entry or row.

Write the document at its output, as `docs/agents/standards/planning/planning-documents.md` declares for single-author or multi-author mode; never convert a single-author flat `docs/planning/` project into a multi-author `docs/planning/authors/` layout. Write nothing else.

Halt with a discovery report (`docs/agents/process/turn/document-halt.md`) when completing the document needs a write outside it.

End with the report of the role in `docs/agents/process/roles/document/author-document.md`, and sign.
