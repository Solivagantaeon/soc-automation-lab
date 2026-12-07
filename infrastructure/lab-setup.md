# Lab setup

The core SOC lab for v1.0 runs on a single **Proxmox VE 9.2** host. **OPNsense** routes and filters traffic on the VLAN-aware bridge. The addresses below are private lab ranges.

## Networks

| Segment | VLAN | Subnet | Role |
|---|---|---|---|
| Management | — | `10.10.99.0/24` | Proxmox and OPNsense administration |
| VICTIM | 10 | `10.10.10.0/24` | AD domain and monitored endpoints |
| SOC | 20 | `10.10.20.0/24` | SOC tooling, internal DNS (`.lab`) |
| ATTACK | 30 | `10.10.30.0/24` | Kali lab tests |
| VPN | — | `10.10.250.0/24` | WireGuard access for administrators |

## Hosts

| Host | Address | Software |
|---|---|---|
| SOC-DC01 | `10.10.10.200` | Windows Server (AD DS, DNS), Sysmon + sysmon-modular, Wazuh agent |
| SOC-WIN10-01 | `10.10.10.150` | Windows 10, Sysmon, Wazuh agent |
| SOC-WIN11-AI | `10.10.10.171` | Windows 11, Sysmon, Wazuh agent |
| SOC-LIN-01 | `10.10.10.100` | Ubuntu 24.04, Wazuh agent. See the [Linux agent runbook](../docs/runbooks/linux-agent.md). |
| Kali | VLAN 30 | Kali Linux |
| Wazuh | `10.10.20.243` | Wazuh 4.14.9 (manager, indexer, dashboard) |
| n8n | `n8n.lab`, `10.10.20.249` in the base deployment | Docker Compose with HTTPS and a queue worker |
| MISP | `10.10.20.50` | MISP (misp-docker) on Ubuntu 24.04 |
| TheHive + Cortex | `10.10.20.247` | TheHive 5.8.0, Cortex 4.1.0 (StrangeBee Docker, `testing` profile) |
| Shuffle | `10.10.20.245` (v0.1 deployment) | Archived SOAR integration |
| Splunk | `10.10.20.252` | Splunk (comparison) |

Suricata runs on OPNsense. A Wazuh agent on the firewall ships its alerts to Wazuh.

### Ollama integration

The n8n pilot uses a private HTTPS endpoint for the Ollama API. Configure TLS trust and the bearer credential before running a synthetic replay. [Ollama runbook](../docs/runbooks/ollama-deploy.md#3-connect-n8n-to-the-gateway)

## Build order

1. Proxmox host, bridges (`vmbr0` uplink, `vmbr1` VLAN-aware trunk).
2. OPNsense: interfaces per VLAN, DHCP/DNS (Unbound), firewall rules, WireGuard.
3. AD domain controller + Windows endpoints, Sysmon.
4. Wazuh all-in-one, agents on endpoints and OPNsense; Suricata on OPNsense.
5. TheHive + Cortex, MISP; connect Cortex and MISP to TheHive.
6. Shuffle; Wazuh `<integration>` webhook → Shuffle.

Step-by-step notes for each component live in [`runbooks/`](../docs/runbooks/).

## Infrastructure Overview
The infrastructure is divided into isolated network segments to simulate a realistic enterprise environment. Windows and Linux endpoints generate security events, while dedicated SOC services handle detection, enrichment, automation, and incident investigation.

![SOC Automation Lab Infrastructure](../docs/images/architecture/lab-overview.png)

### Security Monitoring and Alert Flow

1. **Event Collection:** Windows Sysmon, Linux system logs, and OPNsense Suricata generate security telemetry.
2. **Detection:** Wazuh collects, analyzes, and correlates security events.
3. **Automation:** n8n receives Wazuh alerts through a webhook and executes automated workflows.
4. **Enrichment:** Cortex analyzers and MISP provide threat intelligence and additional context for detected observables.
5. **Incident Management:** TheHive supports alert triage, investigation, and case management.

The ATTACK network hosts Kali Linux for controlled security testing, while the VICTIM network contains monitored endpoints. SOC services operate in a separate VLAN, with administrative access available through WireGuard VPN.
