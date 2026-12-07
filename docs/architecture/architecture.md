# Architecture

The core SOC Automation Lab runs on a single Proxmox VE 9.2 host. OPNsense routes and filters traffic between network segments. Wazuh detects security events, n8n runs the active SOAR workflow, and analysts investigate the resulting alerts in TheHive.

## Network segmentation

| Segment | VLAN | Subnet | Role |
|---|---|---|---|
| Management | — | `10.10.99.0/24` | Proxmox and OPNsense administration |
| VICTIM | 10 | `10.10.10.0/24` | Active Directory and monitored Windows and Linux endpoints |
| SOC | 20 | `10.10.20.0/24` | Wazuh, n8n, Cortex, MISP, TheHive, and internal DNS |
| ATTACK | 30 | `10.10.30.0/24` | Kali Linux for controlled lab tests |
| VPN | — | `10.10.250.0/24` | WireGuard access for administrators |

See the [lab setup guide](../../infrastructure/lab-setup.md) for the host inventory and network configuration.

## Component communication diagram

![SOC Automation Lab network topology and alert flow](../images/architecture/lab-overview.png)

## Triage workflow

1. **Collect and detect.** Wazuh agents collect Windows events, including Sysmon, Linux system logs, and Suricata logs from OPNsense. Agents send events to the Wazuh manager over `1514/TCP`. Agent enrollment uses `1515/TCP`.
2. **Forward and normalize.** The default Wazuh integration forwards alerts with a rule level of 12 or higher as JSON to the authenticated n8n HTTPS webhook. n8n normalizes the alert, extracts observables, and checks for duplicates.
3. **Enrich and score.** For new alerts, n8n checks observables against MISP and runs applicable Cortex analyzers. It combines the enrichment results with the Wazuh rule level to calculate a score.
4. **Decide and route.** The `Decision` node uses the score, analysis completeness, and asset inventory to select an outcome.

| Outcome | Workflow action |
|---|---|
| `closed` | Record the reason in `SOC_Audit` and update the workflow counters. |
| `analyst_review` | Create a TheHive alert for analyst investigation. |
| `malicious` | Create a TheHive alert with the supporting evidence. |

For alerts sent to TheHive, n8n applies TLP and PAP markings and attaches any eligible observables. The analyst decides whether to open a case.

[Workflow runbook](../runbooks/n8n-triage.md) · [Design decisions](../decisions/0003-n8n-triage-workflow.md) · [End-to-end lab validation](../validation/poc-live-workflow.md)

## Ollama pilot

Theb pilot runs in the n8n triage workflow. After `Build TheHive Alert`, n8n calls the `Ollama - TheHive Review` sub-workflow with the prepared alert, its observables, and the supporting evidence. The review adds a recommendation, evidence references, and a suggested next check to the TheHive alert.

n8n connects to Ollama through a private HTTPS gateway restricted to configured n8n sources. The gateway requires a bearer token, and n8n validates its TLS certificate. The main instance uses `GET /api/tags` to test the credential and list available models. The worker uses `POST /api/chat` to request a review.

The sub-workflow records review results in `SOC_LLM_Review` when it reaches the audit step. If the review is unavailable or invalid, n8n marks it `pending_review` and delivers the original alert with its eligible observables. The deterministic decision controls delivery, including when Ollama suggests a likely false positive.

[Ollama deployment](../runbooks/ollama-deploy.md) · [Pilot workflow](../runbooks/n8n-triage.md#11-ollama-advisory-review) · [Manual replay](../runbooks/n8n-triage.md#manual-replay)

## Archived Shuffle workflow

Shuffle was the SOAR engine in v0.1. The archived export and its test evidence are available for historical reference. [Shuffle archive](../../soar/shuffle/README.md) · [Original integration decision](../decisions/0001-wazuh-integration-shuffle.md)

## Key design decisions

- **Network isolation.** OPNsense filters traffic between the lab segments. Administrative access uses the management network or the WireGuard VPN.
- **Credential handling.** Integrations use scoped credentials stored in deployment configuration. The repository contains sanitized examples. [Repository security policy](../../SECURITY.md)
- **Clock alignment.** OPNsense NTP and host time synchronization keep event timestamps comparable across Windows, Linux, and the SOC services. [Time sync runbook](../runbooks/time-sync.md)

## Component reference

| Stage | Documentation |
|---|---|
| Detection | [Wazuh](../../detection/wazuh/README.md), [Sysmon](../../detection/sysmon/README.md), [Suricata](../../detection/suricata/README.md) |
| SOAR | [n8n](../../soar/n8n/README.md) |
| Enrichment | [Cortex](../../enrichment/cortex/README.md), [MISP](../../enrichment/misp/README.md) |
| Advisory review | [Ollama](../../enrichment/ollama/README.md) |
| Alert and case management | [TheHive](../../case-management/thehive/README.md) |
