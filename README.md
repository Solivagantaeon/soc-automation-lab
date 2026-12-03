# SOC Alert Triage Automation Lab

**A SOC lab where n8n triages alerts forwarded by Wazuh. The workflow checks threat intelligence, scores the evidence and records why it closed an alert or sent it to TheHive. Analysts decide how to respond.**

![Wazuh 4.14](https://img.shields.io/badge/SIEM-Wazuh_4.14-1f6feb)
![n8n](https://img.shields.io/badge/SOAR-n8n_2.44-ea4b71)
![TheHive](https://img.shields.io/badge/cases-TheHive_5.8-f5a623)
![MISP and Cortex](https://img.shields.io/badge/threat_intel-MISP_%2B_Cortex-2ea44f)

![The n8n triage workflow, from the Wazuh alert to the decision](docs/images/n8n/105-workflow-overview.png)

<sub>The triage workflow in n8n: receive the alert and drop duplicates, look up external indicators in MISP and five Cortex analyzers, score, decide.</sub>

<table>
<tr>
<td width="33%" valign="top"><img src="docs/images/n8n/105-tile-closed.png" alt="An alert closed automatically, with the reason in the audit table"><br><sub>When a likely false positive meets the closure policy, the workflow records its score, verdict and reason in the audit table.</sub></td>
<td width="33%" valign="top"><img src="docs/images/thehive/105-tile-escalated.png" alt="A TheHive alert with the decision, the reason and the evidence"><br><sub>TheHive alerts include the decision reason, MISP references, Cortex summaries and eligible observables.</sub></td>
<td width="33%" valign="top"><img src="docs/images/n8n/105-tile-dedup.png" alt="A repeated alert stops at the duplicate check"><br><sub>Events with a matching deduplication key are counted and dropped within the 7-minute window.</sub></td>
</tr>
</table>

**Project overview**

- **Detection:** Wazuh with Sysmon on Windows hosts, Suricata IDS on the firewall, and file integrity and web logs on Linux.
- **Triage:** an n8n workflow normalizes the alert and drops duplicates. It looks up the indicators in MISP and sends external IPs, domains, URLs and hashes to five Cortex analyzers. Then it scores the result from 0 to 100 and records a reason for every point.
- **Decision:** each alert that passes deduplication gets one of three outcomes. The workflow records `closed` in the audit table and sends `analyst_review` and `malicious` alerts to TheHive with the supporting evidence.
- **Environment:** a segmented home lab on Proxmox with an AD domain, Windows and Linux endpoints, an attacker VLAN and a separate SOC VLAN.


**28 November 2026 lab run.** Wazuh recorded 1,199 alerts in 13 minutes. The forwarding rules sent 15 alerts to n8n. n8n dropped six duplicates and closed one alert automatically. TheHive received the remaining eight alerts. [Run details and screenshots](docs/validation/poc-live-workflow.md#re-run-on-28-november-2026)

---

## The problem

A Wazuh alert contains the rule that fired and the raw event. It does not say whether a file hash is known malware, whether a destination IP is reported for abuse, or whether the same alert fired a minute earlier. To answer that, an analyst queries MISP, runs Cortex analyzers and checks which host is affected, by hand, for every alert. Many alerts turn out to be repeats or benign activity: package installs, web scanners, scheduled Windows tasks.

The pipeline runs these lookups before an analyst sees the alert. Repeats are dropped, external indicators are checked in MISP and Cortex, and the result is scored and recorded. An alert is closed automatically only when the lookups give a clear benign result on a host that allows it. Every other alert reaches TheHive with the lookup results attached.

## How it works

```mermaid
flowchart TB
    SYS["Sysmon<br/>Windows hosts"] --> WAZ
    SUR["Suricata IDS<br/>on OPNsense"] --> WAZ
    LIN["File integrity and web logs<br/>Linux server"] --> WAZ
    WAZ["Wazuh 4.14<br/>rules and noise reduction"]

    WAZ -- "HTTPS + token, level 12 and above" --> WH

    subgraph N8N["n8n triage workflow"]
        WH["Webhook"] --> NO["Normalize and extract IOCs"]
        NO --> DD(["Duplicate check<br/>7-minute window"])
        DD -- "new" --> EN["Enrich: MISP and Cortex"]
        EN --> SC["Score 0-100<br/>with a reason per point"]
        SC --> DE(["Decide<br/>score + asset inventory"])
    end

    DD -- "repeat" --> CNT[("Counted<br/>and dropped")]
    EN <--> MISP[("MISP")]
    EN <--> CTX["Cortex: AbuseIPDB, Maltiverse,<br/>Team Cymru MHR, CIRCL, VirusTotal"]

    DE -- "closed" --> AUD[("Audit log<br/>with the reason")]
    DE -- "analyst_review" --> TH1["TheHive alert<br/>for an analyst"]
    DE -- "malicious" --> TH2["TheHive alert<br/>marked malicious"]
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

The [workflow export](soar/n8n/workflows/soc-wazuh-alert-triage.json) was tested with n8n 2.44.6. Use the [import guide](soar/n8n/README.md#import-the-triage-workflow) to configure credentials, data tables and Cortex analyzers. [ADR 0003](docs/decisions/0003-n8n-triage-workflow.md) explains the design choices.

## Three live triage outcomes

To test the whole chain, we caused three real events on lab machines on 14–15 November 2026, one for each outcome. Wazuh raised the alerts and the live workflow handled them. The [full report](docs/validation/poc-live-workflow.md) has every alert, execution and decision with screenshots.

| | Event on a lab machine | What the threat intelligence said | Outcome |
|---|---|---|---|
| **1** | Admin copied jQuery from the Ubuntu package to the web root<br/><sub>rule 554, file added, level 5</sub> | CIRCL Hashlookup: a known file, trust 100. MISP: no match. | **`closed`**, score 0. Recorded with its reason in the audit log; nothing reached the analyst. |
| **2** | A renamed `curl.exe` ran from a user's Temp folder and connected to 8.8.8.8<br/><sub>custom rule 100921, level 12, T1105</sub> | MISP: the file name appears in a report on Lazarus. AbuseIPDB: 8.8.8.8 is whitelisted. | **`analyst_review`**, score 44. TheHive alert, severity Medium, with both findings listed. |
| **3** | The EICAR test file was written to the web root<br/><sub>rule 554, file added, level 5</sub> | Team Cymru MHR: 97% antivirus detection. CIRCL: a known file. | **`malicious`**, score 25. TheHive alert, severity High, with the three hashes attached. |

Scenarios 1 and 3 used the same Wazuh rule, host and asset policy. The workflow closed the jQuery alert. It sent the EICAR alert to TheHive as `malicious` because the analysis was complete and the Team Cymru MHR detection met the threshold even at a score of 25.

![TheHive alert created for the EICAR file](docs/images/thehive/92-s3-thehive-alert.png)

<sub>Scenario 3 in TheHive: severity High, the reason for the decision, each hash with its verdict, and all six Cortex results. The analyst does not need to open n8n.</sub>

<details>
<summary>Scenario 2 in TheHive: analyst review</summary>

![TheHive alert created for scenario 2](docs/images/thehive/92-s2-thehive-alert.png)

MISP matched the filename `Updater.exe`, and AbuseIPDB whitelisted the destination IP. The workflow routed the alert to analyst review with a score of 44. This screenshot is from the original PoC. A later regression run verified the corrected verdict for an IP with conflicting evidence. [Regression check #97](docs/validation/regression-after-bug-fixes.md#97-thehive-shows-conflicting-evidence-for-an-ip)

</details>

Rule 554 is level 5, below the default level-12 filter, so for scenarios 1 and 3 a second integration block forwarded that one rule ([details](docs/validation/poc-live-workflow.md#wazuh-integration-for-the-poc)). Each run also showed something to fix. The fixes and their re-tests are in [`regression-after-bug-fixes.md`](docs/validation/regression-after-bug-fixes.md).

## Design principles

- **Automatic closure requires complete analysis and a matching asset policy.** The alert needs a `likely_false_positive` verdict, an eligible external observable, and one matching non-critical asset that allows automatic closure. Conflicting evidence or a strong malicious signal prevents closure.
- **Critical assets are never closed automatically.** In this lab that means the domain controller and the firewall.
- **Strong signals can override a low score.** With complete analysis, an eligible observable and no conflicting evidence, a strong signal or a `high` scoring verdict routes the alert to `malicious`. Strong signals include a `soc-lab:malicious` MISP tag, a malicious Maltiverse classification, at least 50% detection in Team Cymru MHR or at least 10 VirusTotal detections.
- **Every automatic closure has a reason.** It is stored in an audit table: outcome, reason code, score and execution ID.
- **MISP and Cortex failures are recorded.** After retries, failures go to an error branch and the other sources can still return results. Incomplete analysis routes the alert to `analyst_review`.
- **Cortex receives eligible indicators.** The workflow filters observables before sending IPs, domains, URLs and hashes to Cortex. MISP lookups run in the lab.
- **Analysts decide on incident response.** The workflow handles triage and records why it closed or routed an alert.

## What this project demonstrates

| Skill | Evidence in this repository |
|---|---|
| Detection engineering | A custom Sysmon rule for a common dropper pattern (Temp executable connecting out, T1105) and 28 scoped noise-reduction rules documented with their matching conditions. [Wazuh rules](detection/wazuh/rules/) |
| SOAR engineering | A 10-stage n8n workflow with 17 JavaScript Code nodes, deployed in queue mode (main, worker, task runner, PostgreSQL, Redis) behind Caddy: [`soar/n8n/`](soar/n8n/) |
| Threat intelligence | MISP and five Cortex analyzers, with explicit rules for weak indicators (a file name counts less than a hash) and for sources that disagree: [`enrichment/`](enrichment/) |
| Explainable decisions | Scoring with configurable weights and a reason for every point, plus a decision policy based on asset criticality: [`score.js`](soar/n8n/nodes/score.js), [`decision.js`](soar/n8n/nodes/decision.js) |
| Testing and validation | A live proof of concept, regression tests after the fixes, unit tests and a test suite for the scoring logic: [`docs/validation/`](docs/validation/), [`tests/`](tests/) |
| Secure development | Secret scanning of the full history (gitleaks), a check for personal data in every commit, OCR scanning of every screenshot, pre-commit hooks and sanitized workflow exports: [`.github/workflows/checks.yml`](.github/workflows/checks.yml), [`scripts/`](scripts/), [`SECURITY.md`](SECURITY.md) |
| Engineering judgement | Architecture decision records and a comparison of four SOAR engines (Shuffle, n8n, Tracecat, StackStorm): [`docs/decisions/`](docs/decisions/), [`soar-engine-comparison.md`](docs/research/soar-engine-comparison.md) |
| Teamwork | Issue → branch → pull request with review, one owner per workflow stage, [`CONTRIBUTING.md`](CONTRIBUTING.md) |

## Tech stack

| Layer | Tools |
|---|---|
| Virtualization | Proxmox VE 9.2, single host |
| Network and security | OPNsense (VLANs, firewall, NTP, WireGuard), Suricata IDS |
| SIEM and telemetry | Wazuh 4.14.9 (manager, indexer, dashboard), Sysmon 15 with sysmon-modular |
| SOAR | n8n 2.44.6 in queue mode, PostgreSQL 17, Redis 7.4, Caddy 2.11 (Docker Compose) |
| Threat intelligence | MISP (misp-docker), Cortex 4.1.0 |
| Case management | TheHive 5.8.0 |
| Endpoints | Windows Server 2022 (AD DS, DNS), Windows 10 and 11, Ubuntu 24.04 with nginx and DVWA |
| Attack simulation | Kali Linux |
| Repository tooling | GitHub Actions, gitleaks, pre-commit, Python and Node.js test scripts |

## Lab environment

The lab runs on one Proxmox host. OPNsense routes and filters traffic between the network segments:

| Segment | Role |
|---|---|
| Management | Proxmox and OPNsense administration |
| VICTIM | AD domain, Windows and Linux endpoints, an intentionally vulnerable web app |
| SOC | Wazuh, n8n, MISP, Cortex and TheHive |
| ATTACK | Kali Linux. It can reach VICTIM, but not the SOC or management networks. |
| VPN | WireGuard access for the team |

All addresses are private lab ranges. The lab setup is in [`infrastructure/lab-setup.md`](infrastructure/lab-setup.md), and the connections between components are in [`docs/architecture/architecture.md`](docs/architecture/architecture.md).

## Where to start

| If you want to... | Start with |
|---|---|
| See the pipeline working | [Live proof of concept](docs/validation/poc-live-workflow.md) |
| Understand the design | [ADR 0003: triage workflow](docs/decisions/0003-n8n-triage-workflow.md), then [architecture](docs/architecture/architecture.md) |
| Know why n8n and not Shuffle | [SOAR engine comparison](docs/research/soar-engine-comparison.md#72-findings) |
| Read the code | [`soar/n8n/nodes/`](soar/n8n/nodes/), starting with [`score.js`](soar/n8n/nodes/score.js) and [`decision.js`](soar/n8n/nodes/decision.js) |
| Run the workflow yourself | [Deploy n8n](docs/runbooks/n8n-deploy.md) → [import the workflow](soar/n8n/README.md#import-the-triage-workflow) → [build and test each node](docs/runbooks/n8n-triage.md) |
| Rebuild the lab | [Lab setup](infrastructure/lab-setup.md) and the [runbooks](docs/runbooks/) |

## Repository map

| Folder | Contents |
|---|---|
| [`detection/`](detection/) | Wazuh rules and integration, Sysmon and Suricata notes |
| [`soar/`](soar/) | n8n deployment, workflow export, Code node sources and the shared alert schema. Shuffle v0.1 is kept as an archive. |
| [`enrichment/`](enrichment/) | MISP and Cortex configuration and analyzer notes |
| [`case-management/`](case-management/) | TheHive configuration and alert format |
| [`infrastructure/`](infrastructure/) | Proxmox host, VLANs, virtual machines |
| [`docs/`](docs/) | Architecture, decision records, research, runbooks, validation reports, screenshots |
| [`samples/`](samples/) | Anonymized sample alerts and enrichment results |
| [`metrics/`](metrics/) | Alert-volume measurements and collection scripts |
| [`scripts/`](scripts/), [`tests/`](tests/) | Repository checks: secret and personal-data scanner, screenshot OCR check, syntax validation, unit tests |

## Project history

| When | Milestone |
|---|---|
| October 2026 | Lab built: network segmentation, Wazuh agents on every host, Sysmon, Suricata, TheHive and Cortex, MISP. |
| October 2026 | **v0.1:** the first pipeline on Shuffle. It is frozen under the tag [`v0.1`](https://github.com/Solivagantaeon/soc-automation-lab/tree/v0.1) and archived in [`soar/shuffle/`](soar/shuffle/). |
| 22 October 2026 | Switched to n8n. Shuffle's on-premises run limit counts workflow steps, not alerts, so a pipeline with several enrichment calls per alert used it up quickly ([findings](docs/research/soar-engine-comparison.md#72-findings)). |
| 31 October 2026 | First complete run: a web attack from Kali raised a Wazuh alert that went through MISP and Cortex into TheHive ([report](docs/validation/e2e-first-run.md)). |
| November 2026 | The team built the workflow stage by stage, one owner per stage ([ADR 0003](docs/decisions/0003-n8n-triage-workflow.md)). |
| 14–15 November 2026 | Live proof of concept with all three outcomes, followed by fixes and regression tests. |
| 28 November 2026 | Lab workflow synchronized with the repository and re-tested ([report](docs/validation/poc-live-workflow.md#re-run-on-28-november-2026)). |

## Next steps

Planned:
- Wazuh Active Response with a timeout, used only after an analyst approves it.
- A local LLM (Ollama) to help the analyst with alerts sent for review.
- Grouping related alerts into cases in TheHive.

## Team

We’re a group of friends who all want to get better at cybersecurity.

It is a side project, separate from our jobs. We built it on our own hardware, in our own time, and it uses no employer systems or data.

We run it like a real team. Work starts as an issue, every change goes through a pull request and a review, and each workflow stage has its own owner (listed in [ADR 0003](docs/decisions/0003-n8n-triage-workflow.md#decision)). Everyone who contributed is on the [contributors page](https://github.com/Solivagantaeon/soc-automation-lab/graphs/contributors).

## Disclaimer

This is a non-commercial learning project in an isolated home lab. Attacks were simulated only against machines we own, and DVWA is intentionally vulnerable and never exposed outside the lab. Review the configurations before using them anywhere else. To report a security issue, see [`SECURITY.md`](SECURITY.md).

## License

[MIT](LICENSE)
