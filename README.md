# SOC Alert Triage Automation Lab

A home SOC lab where an n8n workflow triages Wazuh alerts: it drops repeats, checks indicators in MISP and Cortex, then closes the alert with a recorded reason or sends it to TheHive with the evidence attached.

![Wazuh 4.14](https://img.shields.io/badge/SIEM-Wazuh_4.14-1f6feb)
![n8n](https://img.shields.io/badge/SOAR-n8n_2.44-ea4b71)
![TheHive](https://img.shields.io/badge/cases-TheHive_5.8-f5a623)
![MISP and Cortex](https://img.shields.io/badge/threat_intel-MISP_%2B_Cortex-2ea44f)
![Release](https://img.shields.io/github/v/release/Solivagantaeon/soc-automation-lab)
![The n8n triage workflow, from the Wazuh alert to the decision](docs/images/n8n/105-workflow-overview.png)
<sub>The triage workflow in n8n: receive the alert and drop duplicates, look up external indicators in MISP and five Cortex analyzers, score, decide.</sub>

<table>
<tr>
<td width="33%" valign="top"><img src="docs/images/n8n/105-tile-closed.png" alt="An alert closed automatically, with the reason in the audit table"><br><sub>When a likely false positive meets the closure policy, the workflow records its score, verdict and reason in the audit table.</sub></td>
<td width="33%" valign="top"><img src="docs/images/thehive/105-tile-escalated.png" alt="A TheHive alert with the decision, the reason and the evidence"><br><sub>TheHive alerts include the decision reason, MISP references, Cortex summaries and eligible observables.</sub></td>
<td width="33%" valign="top"><img src="docs/images/n8n/105-tile-dedup.png" alt="A repeated alert stops at the duplicate check"><br><sub>Events with a matching deduplication key are counted and dropped within the 7-minute window.</sub></td>
</tr>
</table>

**28 November 2026 lab run:** 1,199 Wazuh alerts in 13 minutes → 15 forwarded to n8n → 6 duplicates dropped, 1 closed automatically → 8 alerts in TheHive. [Run report](docs/validation/poc-live-workflow.md#re-run-on-28-november-2026), [All three outcomes in the proof of concept](docs/validation/poc-live-workflow.md)

---

## The problem

A Wazuh alert contains the rule that triggered it and the event that has not yet been processed. However, it does not indicate whether a file’s hash matches that of known malware, whether the target IP is listed in an abuse list, or whether the same alert was triggered just one minute earlier. Consequently, the analyst must manually check MISP, Cortex and the affected host for each alert. The workflow carries out these queries before the analyst sees the alert. Duplicates are filtered out; results that are clearly harmless on a host that permits this are closed with a logged reason; and all remaining alerts are sent to TheHive along with the attached query results.

## How it works

```mermaid
flowchart LR
    WAZ["Wazuh alert<br/>level 12+"] --> DD
    subgraph N8N["n8n triage workflow"]
        DD(["Normalize,<br/>drop repeats"]) --> EN["Enrich<br/>MISP + Cortex"] --> DE(["Score 0–100,<br/>decide"])
    end
    DD -.-> DROP["repeat:<br/>dropped"]
    DE --> AUD[("closed:<br/>audit log")]
    DE --> TH1["analyst_review:<br/>TheHive alert"]
    DE --> TH2["malicious:<br/>TheHive alert"]
```

| Stage | What happens | Where |
|---|---|---|
| **Detect** | Sysmon, Suricata and Linux agents send events to Wazuh. 28 noise-reduction rules drop known-benign events before they become alerts. Custom rules cover gaps in the default ruleset. | [`detection/`](detection/wazuh/rules/) |
| **Forward** | The `custom-n8n` integration sends alerts of level 12 and above over HTTPS, with a token in a request header. | [`detection/wazuh/integrations/`](detection/wazuh/integrations/) |
| **Normalize** | The workflow converts Wazuh alerts to its [normalized format](docs/runbooks/n8n-triage.md#2-normalize), extracts observables and builds the deduplication key. | [`normalize.js`](soar/n8n/nodes/normalize.js) |
| **Deduplicate** | Alerts with the same key are counted and dropped within 7 minutes of the first occurrence. For web rules with a source IP, the key groups different request paths from that source. | [`dedup.js`](soar/n8n/nodes/dedup.js) |
| **Enrich** | All observables are looked up in MISP. External ones go to the matching Cortex analyzer: IP to AbuseIPDB, domain to Maltiverse, hash to Team Cymru MHR and CIRCL Hashlookup, URL to VirusTotal. Internal addresses, host names and users stay in the lab. | [`enrichment/`](enrichment/) |
| **Score** | Configurable weights add up to a score from 0 to 100, a verdict and *coverage* (the share of sources that answered). Every point has a written reason. | [`score.js`](soar/n8n/nodes/score.js), [`score-config.json`](soar/n8n/nodes/score-config.json) |
| **Decide** | The score is combined with an asset inventory, and the alert gets one of three outcomes: `closed`, `analyst_review` or `malicious`. | [`decision.js`](soar/n8n/nodes/decision.js) |
| **Hand over** | `analyst_review` and `malicious` go to TheHive with a severity, TLP/PAP markings, MISP references, Cortex summaries and eligible observables. The audit table records each `closed` outcome and its reason. | [`case-management/thehive/`](case-management/thehive/) |

Automatic closure is deliberately narrow: it needs complete analysis, a `likely_false_positive` verdict and one non-critical host that allows it, so the domain controller and the firewall are never closed automatically. Every closure is stored in the audit table with its reason, and responding to incidents stays with the analysts ([full decision policy](docs/decisions/0003-n8n-triage-workflow.md#6-decision)).

The [workflow export](soar/n8n/workflows/soc-wazuh-alert-triage.json) was tested with n8n 2.44.6. Use the [import guide](soar/n8n/README.md#import-the-triage-workflow) to configure credentials, data tables and Cortex analyzers. [ADR 0003](docs/decisions/0003-n8n-triage-workflow.md) explains the design choices.

### Ollama review

In a v1.0 triage workflow, n8n sends selected alert candidates to Ollama through a private HTTPS gateway. The gateway restricts access to n8n and requires a bearer token. n8n adds the checked recommendation to the TheHive alert for analyst review. The deterministic decision controls alert delivery. [v1.0 release](https://github.com/Solivagantaeon/soc-automation-lab/releases/tag/v1.0)

[Ollama pilot](enrichment/ollama/) · [Connect the Ollama API](docs/runbooks/ollama-deploy.md) · [Configure and test the review](docs/runbooks/n8n-triage.md#11-ollama-advisory-review)

## Tech stack

| Layer | Tools |
|---|---|
| Virtualization | Proxmox VE 9.2, single host |
| Network and security | OPNsense (VLANs, firewall, NTP, WireGuard), Suricata IDS |
| SIEM and telemetry | Wazuh 4.14.9 (manager, indexer, dashboard), Sysmon 15 with sysmon-modular |
| SOAR | n8n 2.44.6 in queue mode, PostgreSQL 17, Redis 7.4, Caddy 2.11 (Docker Compose) |
| Threat intelligence | MISP (misp-docker), Cortex 4.1.0 |
| Case management | TheHive 5.8.0 |
| Advisory review | Ollama `qwen2.5:1.5b` through a private HTTPS gateway |
| Endpoints | Windows Server 2022 (AD DS, DNS), Windows 10 and 11, Ubuntu 24.04 with nginx and DVWA |
| Attack simulation | Kali Linux |
| Repository tooling | GitHub Actions, gitleaks, pre-commit, Python and Node.js test scripts |
| Writing support | AI tools are used to refine wording and improve readability. |
| Secret scanning | AI tools helped refine the script that scans the repository for exposed secrets. |

Everything runs on one Proxmox host. OPNsense separates the management, victim, SOC and attacker networks and provides a WireGuard VPN for the team; the attacker network cannot reach the SOC or management networks. Details are in [`infrastructure/lab-setup.md`](infrastructure/lab-setup.md).

The first version, [`v0.1`](https://github.com/Solivagantaeon/soc-automation-lab/tree/v0.1), ran on Shuffle and is archived in [`soar/shuffle/`](soar/shuffle/). We moved to n8n because Shuffle's on-premises run limit counts workflow steps, not alerts ([comparison of four SOAR engines](docs/research/soar-engine-comparison.md#72-findings)).

## Where to find what

| If you want to... | Start with |
|---|---|
| See the pipeline working | [Proof-of-concept report](docs/validation/poc-live-workflow.md) and the other [validation reports](docs/validation/) |
| Understand the design | [ADR 0003](docs/decisions/0003-n8n-triage-workflow.md), the [architecture](docs/architecture/architecture.md) and the other [decision records](docs/decisions/) |
| Read the workflow code | [`soar/n8n/nodes/`](soar/n8n/nodes/), starting with [`score.js`](soar/n8n/nodes/score.js) and [`decision.js`](soar/n8n/nodes/decision.js) |
| Run the workflow yourself | [Deploy n8n](docs/runbooks/n8n-deploy.md) → [import the workflow](soar/n8n/README.md#import-the-triage-workflow) → [build and test each node](docs/runbooks/n8n-triage.md) |
| Add the Ollama review | [Ollama runbook](docs/runbooks/ollama-deploy.md) and [pilot nodes](docs/runbooks/n8n-triage.md#11-ollama-advisory-review) |
| See the detection rules | [`detection/`](detection/): Wazuh rules and integration, Sysmon and Suricata notes |
| See the threat intelligence and case setup | [`enrichment/`](enrichment/) for MISP and Cortex, [`case-management/`](case-management/) for TheHive |
| Rebuild the lab | [`infrastructure/`](infrastructure/), the [lab setup](infrastructure/lab-setup.md) and the [runbooks](docs/runbooks/) |
| Use sample data | [`samples/`](samples/) for anonymized alerts and enrichment results, [`metrics/`](metrics/) for alert-volume measurements |
| See how the repository is kept clean | [`SECURITY.md`](SECURITY.md), [`scripts/`](scripts/) and [`tests/`](tests/): secret, personal-data and screenshot checks, unit tests |

## Team

We are a group of friends building this as a side project to get better at cybersecurity, on our own hardware and time, with no employer systems or data. Every change goes through an issue, a pull request and a review, and each workflow stage has its own owner ([ADR 0003](docs/decisions/0003-n8n-triage-workflow.md#decision), [contributors](https://github.com/Solivagantaeon/soc-automation-lab/graphs/contributors)).

## Disclaimer

This is a non-commercial learning project in an isolated home lab. Attacks were simulated only against machines we own, and DVWA is intentionally vulnerable and never exposed outside the lab. Review the configurations before using them anywhere else. To report a security issue, see [`SECURITY.md`](SECURITY.md).

## License

[MIT](LICENSE)
