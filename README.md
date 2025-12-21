# Wazuh SOC Automation & Threat Detection Lab

## Project Overview
This project demonstrates a functional hybrid Security Operations Center (SOC) environment designed to simulate, detect, and automate responses to cyber threats. The lab integrates **Wazuh (SIEM)** and **Sysmon** to monitor Windows endpoints, identifying techniques mapped to the **MITRE ATT&CK** framework.

### 🎯 Key Objectives
* **Pipeline Engineering:** Integrated Sysmon with Wazuh agent to capture advanced telemetry (Process Creation, Network Connections).
* **Threat Simulation:** Executed atomic Red Team attacks (Credential Dumping, Ransomware Simulation, Defense Evasion).
* **Custom Detection:** Authored XML rules to detect specific "Living off the Land" binaries (LOLBins).
* **Automation:** Developed Python scripts to parse JSON log streams for high-severity incident triage.

## 🛠️ Architecture
* **SIEM Core:** Wazuh Manager (Dockerized on Kali Linux).
* **Endpoint:** Windows 10 with Sysmon (SwiftOnSecurity Config).

## ⚡ Attack Scenarios & Detection
| Attack Type | Technique | Detection Method | Severity |
| :--- | :--- | :--- | :--- |
| **Credential Dumping** | MITRE T1003 (SAM Dump) | Sysmon Event ID 1 (reg.exe) | 🟠 Medium |
| **Persistence** | MITRE T1098 (User Add) | Windows Event ID 4720 | 🟠 Medium |
| **Reconnaissance** | MITRE T1033 (whoami) | **Custom XML Rule ID 100002** | 🔴 High (10) |
| **Ransomware Behavior** | MITRE T1490 (Shadow Copy Del) | **Custom XML Rule ID 100003** | 🚨 Critical (15) |

## 📝 Custom Rules Engineering
Wazuh does not alert on basic discovery commands or specific ransomware precursors by default. I engineered custom rules to catch these behaviors:

### 1. Ransomware Detection (Backup Deletion)
Detects `vssadmin.exe` attempting to delete shadow copies, a common precursor to file encryption.
```xml
<rule id="100003" level="15">
    <if_sid>61603</if_sid>
    <field name="win.eventdata.image">vssadmin.exe</field>
    <field name="win.eventdata.commandLine">delete shadows</field>
    <description>CRITICAL: Ransomware behavior detected! vssadmin is used to delete backups.</description>
    <mitre>
      <id>T1490</id>
    </mitre>
</rule>
```
### 2. Reconnaissance Detection
Detects the execution of `whoami.exe` for user discovery.
```xml
<rule id="100002" level="10">
  <if_sid>61603</if_sid>
  <field name="win.eventdata.image">whoami.exe</field>
  <description>SUSPICIOUS: 'whoami' command executed. Potential Reconnaissance.</description>
  <mitre>
    <id>T1033</id>
  </mitre>
</rule>
```

## Automation Script (`log_parser.py`)
To reduce alert fatigue, I wrote a Python script that ingests the raw alerts.json stream from the Wazuh Manager, filters for Critical (Level 10+) alerts, and generates a triage summary.
Output Proof: (See python-output.png in repository)

## 📸 Evidence

* Dashboard Overview: `dashboard-overview.png`
* Critical Alerts: `all-alerts.png.`
