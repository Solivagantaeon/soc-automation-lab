# Architecture

> Documentation baseline: 18 October 2026. The diagram and [communication matrix](../../infrastructure/README.md#2-communication-matrix) use the same component names and transport assumptions. Solid lines indicate observed ingestion or implemented/tested paths; dashed lines represent architecture/integration paths whose individual results are validated separately.

## Network segmentation

| Segment | Subnet | Role |
|---|---|---|
| Management | `10.10.99.0/24` | Proxmox and OPNsense administration |
| VICTIM | `10.10.10.0/24` | AD domain and Windows endpoints |
| SOC | `10.10.20.0/24` | SIEM, SOAR, enrichment, case management |
| ATTACK | `10.10.30.0/24` | Kali attack simulation |
| VPN | `10.10.250.0/24` | WireGuard access for administrators |

Refer to [lab setup](../../infrastructure/lab-setup.md) for segmentation and policies. The lab is isolated from the home network.

## Component communication diagram

```mermaid
flowchart LR
    subgraph VICTIM["VICTIM network"]
        SYS["Sysmon: Windows hosts"]
        WINA["Wazuh agents: Windows"]
        LINA["Wazuh agent: SOC-LIN-01"]
        SYS -->|"local EventChannel"| WINA
    end
    subgraph FW["OPNsense"]
        SUR["Suricata IDS"]
        FWA["Wazuh agent: opnsense"]
        SUR -->|"local IDS logs"| FWA
    end
    subgraph SOC["SOC network"]
        WAZ["Wazuh: 10.10.20.243"]
        SH["Shuffle: 10.10.20.245"]
        CTX["Cortex: 10.10.20.247"]
        MISP["MISP: 10.10.20.50"]
        TH["TheHive: 10.10.20.247"]
        A["Authorized SOC analyst"]
    end
    WINA -->|"1514/TCP: agent key"| WAZ
    WINA -.->|"1515/TCP: enrollment"| WAZ
    LINA -->|"1514/TCP: agent key"| WAZ
    FWA -->|"1514/TCP: agent key"| WAZ
    WAZ -->|"HTTPS 3443: webhook"| SH
    SH -.->|"9001/TCP: API key"| CTX
    SH -.->|"443/TCP: API key"| MISP
    SH -->|"9000/TCP default or proxy: API key"| TH
    TH -.->|"9001/TCP internal: API key"| CTX
    A -->|"443/TCP: Wazuh Dashboard session"| WAZ
```

**Matrix scope:** endpoints may also use `1515/TCP` during registration; Wazuh Dashboard is exposed via `443/TCP`, Manager REST API via `55000/TCP`. The default Cortex/TheHive service ports are private service conventions, not substitutes for inspecting Docker's actual published ports.

## Triage workflow

```mermaid
sequenceDiagram
    autonumber
    participant W as Wazuh manager
    participant S as Shuffle
    participant C as Cortex
    participant M as MISP
    participant T as TheHive
    participant A as Analyst
    W->>S: Selected alert JSON to private webhook
    S->>S: Normalize fields, extract observables and deduplicate
    opt Enabled analyzer route
        S->>C: Submit authorized analyzer job
        C-->>S: Report / verdict
    end
    opt MISP lookup route
        S->>M: Search for matching observables
        M-->>S: Matches or no-match result
    end
    S->>S: Score, group and select triage outcome
    S->>T: Create analyst-facing alert/case record
    T-->>A: Alert available for review
```

Workflow overview screenshot: [Shuffle editor](../images/shuffle/06-shuffle-running.png). TheHive output screenshot: [test alerts](../images/thehive/06-thehive-running.png). Successful operation of specific enrichment providers requires validation of their corresponding workflow executions.

## Ollama pilot

The n8n worker sends a review packet with the TheHive alert fields, eligible observables and evidence references. The gateway restricts access to the configured n8n sources and verifies the bearer token. n8n validates the gateway's TLS certificate.

```mermaid
sequenceDiagram
    participant N as n8n worker
    participant G as Private HTTPS gateway
    participant O as Ollama API
    N->>G: POST /api/chat with bearer token
    G->>O: Forward review request
    O-->>G: Model response
    G-->>N: Response for validation
```

The main n8n instance uses `GET /api/tags` to check the credential and list models. The worker calls `POST /api/chat` during review. Both services need access to the gateway and trust its certificate.

n8n records the review and adds it to the TheHive alert. An unavailable or invalid response is marked `pending_review` and the alert continues to TheHive. The pilot runs in a copy of the released n8n workflow. The deterministic outcome controls delivery, and the analyst decides whether to open a case.

[Ollama API setup](../runbooks/ollama-deploy.md) · [Pilot nodes and validation](../runbooks/n8n-triage.md#11-ollama-advisory-review)

## Key design decisions

1. **Alert routing:** all Wazuh alerts (level ≥ 3) are sent to Shuffle; filtering, deduplication and enrichment happen in the workflow (ADR 0001).
2. **Human-in-the-loop:** enrich, group and prioritize automatically; a human decides on response and escalation.
3. **Case management:** use TheHive as the integration target; DFIR-IRIS was evaluated as an alternative and is no longer deployed.
4. **Security:** do not store tokens, webhook URLs, API keys, private credentials or public IPs in the repository.
5. **Clock alignment:** OPNsense NTP, DC and domain-member synchronization, and Linux time synchronization provide correlated event timestamps (see [Issue #5](https://github.com/Solivagantaeon/soc-automation-lab/issues/5)).

## Component reference

Deployment, ports, independent health checks and troubleshooting are documented in the README of each component:

| Stage | Component README |
|---|---|
| Detection | [Wazuh](../../detection/wazuh/README.md), [Sysmon](../../detection/sysmon/README.md), [Suricata](../../detection/suricata/README.md) |
| SOAR | [n8n](../../soar/n8n/README.md) |
| Enrichment | [Cortex](../../enrichment/cortex/README.md), [MISP](../../enrichment/misp/README.md) |
| Advisory review | [Ollama](../../enrichment/ollama/README.md) |
| Case management | [TheHive](../../case-management/thehive/README.md) |
