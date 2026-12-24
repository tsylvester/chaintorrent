# Development flow

```mermaid
flowchart TD
  classDef newRole fill:#dbeafe,stroke:#1d4ed8,color:#111
  classDef oldRole fill:#e5e7eb,stroke:#374151,color:#111
  classDef doc fill:#fef9c3,stroke:#a16207,color:#111
  classDef outside fill:#f3f4f6,stroke:#9ca3af,stroke-dasharray:2 2,color:#6b7280
  classDef person fill:#dcfce7,stroke:#15803d,color:#111

  USER(["User / owner"]):::person
  OQ[["Owner queue ledger<br/>docs/owner-queue/, one file per item"]]:::doc
  HO[["Handoff<br/>.agent/handoffs/, archive/ when superseded"]]:::doc

  subgraph ROOT["Root sessions (user-facing)"]
    IV["interview<br/>concept · feature · open-questions"]:::newRole
    OP["orchestrate-planning"]:::newRole
    ORC["orchestrate"]:::oldRole
  end

  subgraph CFG["Configuration"]
    ORD[("Chain order<br/>Document descriptors")]:::doc
    AUTH[("Author list")]:::doc
  end

  USER <-->|answers| IV
  OQ -->|questions and decisions| IV
  IV -->|answered; unanswerable becomes research| OQ
  CR[("Concept record")]:::doc
  FR[("Feature record")]:::doc
  IV --> CR
  IV --> FR

  subgraph RES["Research area (one per area)"]
    RT[("Research templates<br/>extracted from the cryptography area")]:::doc
    RQ[("Requirements file<br/>objective · requirements · concessions · gated document")]:::doc
    RF["research-frame"]:::newRole
    NB[("Notebook<br/>backward chain · queue · registers")]:::doc
    CP[("Critical path")]:::doc
    QN["research-question<br/>one run per queue item, concurrent"]:::newRole
    SP[("Scratchpad subfolder")]:::doc
    SRC[("Source captures")]:::doc
    RI["research-integrate<br/>one push at a time"]:::newRole
    RW["research-walk<br/>walks the chain · reconciles the re-derivation"]:::newRole
    RD["research-rederive<br/>blind: requirements and other conclusions only"]:::newRole
    RDV[("Re-derivation")]:::doc
    RC["research-conclude"]:::newRole
    CON[("Conclusion")]:::doc
    DEF[("Deferred requirements")]:::doc
  end

  IV -->|outcome without a method| RQ
  IV -->|concession on a residual| RQ
  RT --> RF
  RQ --> RF
  RF --> NB & CP
  NB -->|queue item| QN
  QN --> SP & SRC
  SP --> RI --> NB
  RQ & NB & CP & SRC --> RW
  RW -->|step status| CP
  RW -->|new questions| NB
  RW -->|residual needs a decision| OQ
  RW -->|stable, no current re-derivation| RD
  RQ -->|handed whole| RD
  CON -.->|other areas' conclusions, handed whole| RD
  RD --> RDV & SRC
  RDV --> RW
  RW -->|stable, re-derivation reconciled| RC
  RC --> CON & DEF

  subgraph DOC["Planning document chain"]
    TPL[("Templates<br/>proposal · review · refinement · planning")]:::doc
    BC[("Business case · Critique · Revised business case<br/>every mode; preserved as-is once written")]:::doc
    PS[("Feature spec · Success metrics · Technical approach<br/>per author only in multi-author mode")]:::doc
    RV[("Feasibility · Risk register · NFR<br/>per author only in multi-author mode")]:::doc
    PRD[("Product requirements")]:::doc
    AR[("System architecture · Tech stack")]:::doc
    TRD[("Technical requirements")]:::doc
    MP[("Master plan")]:::doc
    MS[("Milestones")]:::doc
    DM[("Dependency map + subgroup files")]:::doc
    HX[("Checklist · Advisor recommendations · Updated master plan<br/>human-facing, outside the walk")]:::outside
  end

  AD["author-document<br/>template · author · new or amend"]:::newRole
  VD["validate-document"]:::newRole

  CR --> BC --> PS --> RV
  PS -->|review stage: presumptive shape| DM
  RV --> PRD --> AR --> TRD --> MP --> MS
  MS -->|regenerated after milestones| DM
  DM -.->|regenerated map differs: loop pass from presumptive map through milestones| OP
  MP -.-> HX
  CON -->|gates its declared document| DOC
  DEF --> DOC
  FR -->|amend| AD
  TPL & ORD & AUTH --> AD
  AD -->|writes each document| DOC
  AD -->|question for the user or need for research| OQ
  DOC --> VD
  VD -->|clean: ready for document commit| USER
  VD -->|finding| PC
  VD -->|settled finding against another document: its next amendment| AD
  VD -->|owner question| OQ

  PC -->|writes| DOC
  PC -->|upstream change, document view| OP
  PC & REP & REF -->|upstream change, build view| ORC
  ORC -->|document pass: amends each written document out of step| AD
  VD -->|document pass, clean: planning-document commit| ORC
  FR -->|upstream change| OP
  OP -->|walks the change through every later document| AD

  OP -.->|dispatches| RES
  OP -.->|dispatches| AD & VD
  OP -->|chain complete: report, session ends| USER
  OP & ORC <-->|entry state, wrap-up| HO
  OP & ORC <-->|create, amend, delete when resolved| OQ
  USER -->|starts building when ready| ORC

  subgraph BUILD["Build loop (existing)"]
    REF["refine"]:::oldRole
    FRM["frame"]:::oldRole
    PLN["plan"]:::oldRole
    GEN["generate"]:::oldRole
    VAL["validate"]:::oldRole
    IMP["implement"]:::oldRole
    REP["fix · revise · lint-complaint · test-failure · optimize · correction"]:::oldRole
    PC["planning-correction"]:::oldRole
    VDI["validate-discovery<br/>finding · solution · reach · grounding"]:::newRole
  end

  MS & DM --> REF
  REF -->|entries and subgroup files| VD
  VD -->|refine entries clean: planning-document commit| ORC
  REF --> FRM --> PLN --> GEN --> VAL
  VAL -->|planned, clean| ORC
  ORC -->|walk: plan-only folder ready| IMP --> VAL
  VAL & IMP -->|findings, failures| REP --> VAL
  VAL -->|built, clean| ORC
  ORC -->|planning commit · node commit · ledger commit| ORC
  BUILD -->|discovery report · proposed correction| OQ
  OQ -->|before the owner is asked| VDI
  VDI -->|validated: released; defective: revised| REP
  VDI -->|not a discovery: the halted run resumes| ORC
  VDI -->|owner decision| OQ
  OQ -->|owner releases| REP
  OQ -->|answered, awaiting planning update; finding against a build-view entry| PC
  ORC -.->|dispatches| BUILD
  ORC -->|Entry milestones documented: next milestone| REF
```
