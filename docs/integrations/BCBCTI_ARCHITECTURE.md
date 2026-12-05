# BCBCTI architecture

BCBCTI's ASP.NET entry point wires controllers, ingestion, status, a Registry client, and object storage. Provider families documented include file system, S3 and Azure Blob. The application persists submitted objects, journals, registration operations and receipts. It reconciles pending operations in a hosted loop and makes confirmed objects visible in manifests. The sample integrated configuration sets maximum concurrent ingestions to one. This setting does not coordinate writes from other producers. [Startup](https://github.com/compellio/bcbcti/blob/0670c345a2ebb01cdeb5ce041bb587f8a0d63871/Program.cs#L26-L79) · [Reconciliation](https://github.com/compellio/bcbcti/blob/0670c345a2ebb01cdeb5ce041bb587f8a0d63871/Services/Ingestion/ReconciliationHostedService.cs#L28-L70) · [Architecture](https://github.com/compellio/bcbcti/blob/0670c345a2ebb01cdeb5ce041bb587f8a0d63871/docs/architecture.md#L82-L149)

```mermaid
sequenceDiagram
    participant V as VERITRACE
    participant T as TAXII controller
    participant S as Object and journal storage
    participant R as Registry
    V->>T: Submit STIX envelope
    T->>S: Record objects and processing evidence
    T->>R: Register or update artifact TAR
    T-->>V: 202 and status
    T->>R: Reconcile by receipt where needed
    V->>T: Poll status and read manifest
    T-->>V: Object/version and TAR/version links
```

This logical sequence describes the code and documentation. Some work can occur before 202. Do not infer an immediate enqueue-only response. Terminal status must be checked per object. [Submission action](https://github.com/compellio/bcbcti/blob/0670c345a2ebb01cdeb5ce041bb587f8a0d63871/Controllers/CollectionController.cs#L55-L69) · [Status mapping](https://github.com/compellio/bcbcti/blob/0670c345a2ebb01cdeb5ce041bb587f8a0d63871/Services/Taxii/Mappers/StatusMapper.cs#L12-L69)