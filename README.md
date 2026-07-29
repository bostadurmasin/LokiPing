![Downloads](https://img.shields.io/github/downloads/bostadurmasin/LokiPing/total?style=for-the-badge&color=007ACC)
![License](https://img.shields.io/github/license/bostadurmasin/LokiPing?style=for-the-badge&color=2ECC71)

# 🦅 LokiPing - Ultimate IT Admin Network Scanner

🚀 **LokiPing** is proudly developed and open-sourced by the team behind [Boşta Durmasın](https://www.bostadurmasin.com) - an innovative AI web application platform. We built this tool to solve our own infrastructure visibility challenges, and now we are sharing it with the open-source community!

LokiPing is a high-performance, completely agentless network discovery and infrastructure mapping engine. While the executable runs on a Windows host, its reach spans across your entire network ecosystem. 

By aggressively combining **Layer-2 ARP resolution**, asynchronous **Layer-4 port scanning**, deep **Layer-7 WMI hardware extraction**, and raw **LLDP/CDP packet sniffing**, LokiPing eliminates network blind spots. It doesn't just ping IPs; it interrogates and categorizes every connected asset. Whether it is a Fortinet/Palo Alto Firewall, a Cisco/Aruba Switch, a Windows PC/Server, a Linux server, an APC PDU, or a standard VoIP phone, LokiPing instantly identifies the vendor, active ports, connected switch interfaces, VLANs, and operational status—delivering absolute, cross-layer network visibility in seconds.

---

## 🔥 Killer Features

Unlike standard ping utilities that only show if an IP is alive, LokiPing digs deeper:

*   **Switch & Port Mapping (LLDP/CDP):** Includes a built-in packet capture engine that listens for LLDP/CDP broadcasts. It instantly reveals exactly which Switch Name, Port (e.g., GigabitEthernet1/0/24), and VLAN a Windows machine is connected to.
*   **Deep Hardware & OS Inspection:** Connects directly via CIM/WMI to pull CPU, RAM, GPU, Disk usage, OS Build, Install Date, Uptime, and currently logged-in User—all without needing heavy remote execution configurations.
*   **Layer-2 MAC Resolution:** Uses the native `SendARP` API to resolve physical MAC addresses even if ICMP (Ping) or WinRM is blocked by the local firewall.
*   **Smart Device Categorization:** Built-in OUI definitions automatically identify and categorize network devices. It instantly tags Firewalls (Fortinet, PaloAlto), PDUs (APC, Vertiv), Printers, and VoIP phones, displaying them dynamically on the Executive Dashboard.
*   **CIDR & Multi-Format Support:** Easily scan complex scopes by typing standard IP ranges (`192.168.1.100-150`), full CIDR notations (`10.0.0.0/24`), or FQDNs.
*   **Admin Context Menu:** Right-click any device to instantly connect via RDP, open the hidden `C$` admin share, wake the device via Magic Packet (WoL), or start a continuous ping.

---

## 📸 Dashboard & Interface

![LokiPing Screenshot - 1](lokiping_screenshot_1.png)
![LokiPing Screenshot - 2](lokiping_screenshot_2.png)
![LokiPing Screenshot - 3](lokiping_screenshot_3.png)
![LokiPing Screenshot - 4](lokiping_screenshot_4.png)
![LokiPing Screenshot - 5](lokiping_screenshot_5.png)
![LokiPing Screenshot - 6](lokiping_screenshot_6.png)

---

## ⚠️ Important Note on Antivirus (False Positives)

As a system administrator, you know that effective network tools behave similarly to reconnaissance software. LokiPing performs asynchronous port scanning, raw ARP requests, and remote WMI queries to build its inventory. 

Because of this aggressive network discovery behavior—and especially if you compile the `.ps1` script into an `.exe` file—**Enterprise EDRs and Antivirus solutions (like Windows Defender, CrowdStrike, etc.) will likely flag it as a False Positive.**

**How to run it safely:**
1. We provide the complete, uncompiled `LokiPing.ps1` source code. You are highly encouraged to read the code, verify its safety, and run the PowerShell script directly in your environment.
2. If you prefer using the provided `.exe` release, you may need to add an exception (whitelist) in your Antivirus/EDR policies for the application.

---

## 🛠️ How to Use

### Option 1: Run via PowerShell (Recommended)
*(Note: Requires Administrator privileges for LLDP packet capture and deep WMI queries)*
1. Download the `LokiPing.ps1` file.
2. Right-click the file and select **Run with PowerShell**, OR open an elevated PowerShell prompt and run:
   ```powershell
   .\LokiPing.ps1

### Option 2: Standalone Executable
*(Note: Requires Administrator privileges for LLDP packet capture and deep WMI queries)*
1. Go to the Releases page, [Releases](https://github.com/bostadurmasin/LokiPing/releases/) 
2. Download LokiPing.exe
3. Right-click the executable and select Run as Administrator.

## 🙌 Acknowledgments & Credits

LokiPing is built on the power of community-driven development. A special thanks goes out to the following project:

* **[PSDiscoveryProtocol](https://github.com/lahell/PSDiscoveryProtocol)** by *lahell*: The raw LLDP/CDP packet sniffing engine within LokiPing was heavily inspired by and utilizes the brilliant foundational work provided in this repository. Thank you for making deep network discovery accessible via PowerShell!
