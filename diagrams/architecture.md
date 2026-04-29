# Architecture Diagrams

## System Overview

```mermaid
flowchart TD
    A[Security Signals] --> B[Normalization Layer]
    B --> C[Security Knowledge Graph]
    C --> D[Risk Scoring Engine]
    D --> E[Defender Agent Planner]

    E --> F[Policy Decision Point]
    F -->|Allowed low-risk action| G[Execution Broker]
    F -->|Needs approval| H[Human Review Queue]
    F -->|Denied| I[No Action + Audit Log]

    G --> J[Remediation Tools]
    J --> K[Verification Engine]
    K --> L[Rollback / Close Finding]

    M[Audit + Telemetry] --> C
    G --> M
    H --> M
    K --> M
```

## Security Knowledge Graph

```mermaid
graph TD
    Service[Service: payments-api] --> Bucket[S3 Bucket]
    Service --> IAMRole[IAM Role]
    Service --> Cluster[EKS Cluster]
    IAMRole --> Permission[s3:*]
    Bucket --> Data[Restricted Customer Data]
    Service --> Owner[Team: Payments]
    Cluster --> Runtime[Runtime: Kubernetes]
```

## Verification and Rollback Loop

```mermaid
sequenceDiagram
    participant Agent
    participant Policy
    participant Broker
    participant Cloud
    participant Verifier
    participant Audit

    Agent->>Policy: Request remediation
    Policy->>Broker: Approved action
    Broker->>Cloud: Apply fix
    Cloud->>Verifier: New state
    Verifier->>Audit: Record result
    Verifier-->>Broker: Success or rollback required
```

## Safe Remediation Model

| Action | Automation level |
|---|---|
| Add missing security label | Fully automated |
| Open ticket with fix recommendation | Fully automated |
| Block public access on non-prod bucket | Automated with verification |
| Rotate low-risk secret | Automated with owner notification |
| Change production IAM policy | Human approval required |
| Delete production resource | Denied by default |
| Modify network path or firewall in prod | Human approval required |
