# Module 01: Introduction & Security Principles

> **Source material:** [intro.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/intro.txt)

---

## 1. Core Security Terminology

Understanding how security flaws are classified and tracked is essential for both offensive and defensive work:

| Term | Definition | Registry / Standard | Example |
| :--- | :--- | :--- | :--- |
| **Weakness** | A general, vendor/product-independent category or type of coding/design mistake. | **MITRE CWE** (Common Weakness Enumeration) | `CWE-89`: SQL Injection; `CWE-120`: Buffer Copy without Checking Size of Input |
| **Vulnerability** | A specific instance of a weakness in a distinct software/hardware product that can be exploited to compromise CIA. | **MITRE CVE** / **NIST NVD** | `CVE-2014-0160` (Heartbleed in OpenSSL); `CVE-2025-11188` (Blind SQLi in Kiwire Captive Portal `nas-id` parameter) |
| **Exploit** | Ready-to-run code, a program, or a technique that actively takes advantage of a vulnerability. | **MITRE CAPEC** / **CISA KEV** | Sending a crafted malformed TLS heartbeat packet to read server memory (Heartbleed PoC) |
| **Impact** | The effect on users or systems, usually measured in terms of Confidentiality, Integrity, and Availability. | — | Credential disclosure, database compromise, service outage |
| **Zero-Day** | A flaw for which the vendor has had **0 days** to fix—often unknown to the vendor and the public while actively exploited. | Google Project Zero | An undisclosed browser RCE used in the wild before any patch exists |

---

## 2. What Is Security?

### 2.1 Static View: The CIA Triad

1. **Confidentiality**: Information is not disclosed to unauthorized parties.
   - *Example*: Blackboard Transact database credentials disclosure; Heartbleed leaking private keys and memory.
2. **Integrity**: Information remains unchanged in transit or in storage until altered by an authorized party.
   - *Example*: `CVE-2025-11188` — Kiwire Captive Portal blind SQL injection in the `nas-id` parameter allows attackers to issue arbitrary SQL commands and tamper with the database.
3. **Availability**: Authorized parties have timely, uninterrupted access to resources and information.
   - *Example*: Distributed Denial of Service (DDoS) attacks, SYN flooding, or resource-exhaustion loops.

#### Example: Availability Attack (CPU Exhaustion)
A trivial local CPU exhaustion program (e.g., run across many processes on a shared machine):

```c
int main(void) {
    int x = 0;
    while (1) {
        x = x + 1;
    }
    return 0;
}
```

At the network level, a **SYN flood** exhausts a server's half-open TCP connection table by sending many TCP `SYN` packets without completing the 3-way handshake (`nmap` / `hping3` probing):

```bash
# Example probe (conceptual/lab only): flood port 80 with SYN packets using spoofed sources
sudo hping3 -S -p 80 --flood --rand-source <target_ip>
```

---

### 2.2 Process View: Security as a Continuous Cycle

Security is not a one-time product; it is a continuous 4-phase process:

```mermaid
flowchart LR
    A["1. Assessment<br/>(Analyze env, write security policy)"] --> B["2. Protection<br/>(Harden config, patch, isolate)"]
    B --> C["3. Detection<br/>(Logs, Tripwire, IDS monitoring)"]
    C --> D["4. Response<br/>(Contain, eradicate, recover)"]
    D --> A
```

1. **Assessment**: Analyze the environment and system security requirements; document a security policy and implementation plan.
2. **Protection (Prevention)**: Implement the plan (secure configuration, permissions, ASLR/stack randomization, firewalls).
3. **Detection**: Identify attacks and policy violations via monitoring, log analysis, and Intrusion Detection Systems (e.g., Tripwire).
4. **Response (Recovery)**: Handle detected intrusions according to the plan and restore CIA.

---

### 2.3 Access Control Foundations (The "Three A's")

| Concept | Definition | Example |
| :--- | :--- | :--- |
| **Authentication** | Assurance that a principal, data, or software is genuine. | Logging in with a username/password or SSH key. |
| **Authorization** | Determining what access or capabilities an authenticated principal is allowed. | Checking Unix file permissions (`rwx`) for a logged-in user. |
| **Accountability** | Holding users accountable by maintaining their identity and recording their actions. | Logging `sudo` commands in `/var/log/auth.log` or syscalls in `auditd`. |

---

## 3. Threat Modeling & STRIDE

**Threat modeling** is a formal approach to identifying and mitigating threats before deployment (e.g., Microsoft's Security Threat Modeling Tool). The **STRIDE** mnemonic categorizes threats:

| Letter | Threat | Violated Property | Example |
| :--- | :--- | :--- | :--- |
| **S** | **Spoofing** | Authentication | Forging an IP address or stealing a session cookie to impersonate a user. |
| **T** | **Tampering** | Integrity | Modifying a packet in transit or altering a database via SQL injection. |
| **R** | **Repudiation** | Accountability / Non-Repudiation | A user denies placing an order or deleting a file because no signed audit log exists. |
| **I** | **Information Disclosure** | Confidentiality | Reading `/etc/shadow`, leaking stack memory via `%x` format strings. |
| **D** | **Denial of Service** | Availability | SYN flood, fork bomb `:(){ :|:& };:`, or filling up `/var/log`. |
| **E** | **Elevation of Privilege** | Authorization | Exploiting a `setuid` root binary via a buffer overflow to obtain a root shell. |

---

## 4. Malware Classification & Security Tools

### 4.1 Types of Malware
- **Ransomware**: Encrypts or locks access to a system and demands payment for the decryption key.
- **Trojan Horse**: Legitimate-looking software containing a hidden backdoor.
- **Worm**: Exploits network vulnerabilities to self-replicate and spread across machines without user interaction.
- **Virus**: Attaches to host applications/files and replicates when the infected file executes.
- **Spyware**: Monitors user activity and steals sensitive information.
- **Adware**: Forces advertisements and tracks browsing behavior.
- **Rootkit**: Hidden software granting persistent root privileges while hiding its presence (e.g., replacing `/bin/ps` on Unix so rogue processes do not appear).
- **Botnet / Bot**: Compromised "zombie" systems controlled remotely to perform automated tasks (e.g., DDoS, spam).

### 4.2 Recon & Defense Terminology
- **Scanning**: Probing systems on a network for open ports and services (e.g., `nmap`).
- **Vulnerability Scanner**: Automated tool inspecting assets for known flaws, missing patches, and misconfigurations.
- **Sniffer**: Captures network traffic in transit (e.g., Wireshark, `tcpdump`).
- **Honeypot**: A decoy server deployed to attract and study attackers.
- **Social Engineering**: Exploiting human trust/weakness (phishing, shoulder surfing, USB drops, using pets' names as passwords).
- **Side-Channel Attack**: Extracting secrets from physical implementation artifacts (e.g., acoustic keyboard eavesdropping, timing, power).
- **Red Team vs. Blue Team**: Offensive penetration testing vs. defensive incident response.

---

## 5. Attackers vs. Defenders

### 5.1 Hacker Taxonomy
- **Outside vs. Inside**: External adversaries vs. malicious/compromised insiders.
- **Brilliant / Good Programmer**: Discovers or adapts novel exploits (e.g., writing the first buffer overrun).
- **Script Kiddie**: Uses pre-built exploit frameworks (e.g., Metasploit) without understanding the underlying mechanics.
- **Hacktivist**: Hacks for political/social causes (e.g., a macro virus appending *"Stop all French nuclear testing in the Pacific"* to Word documents).
- **White-Hat / Gray-Hat**: Authorized security consultants vs. unauthorized actors operating with mixed/vigilante motives.

### 5.2 The Attacker's Advantage / Defender's Dilemma
1. **Principle #1**: The defender must defend *all* points; the attacker can choose the *weakest* point.
2. **Principle #2**: The defender can defend only against *known* attacks; the attacker can probe for *unknown* vulnerabilities.
3. **Principle #3**: The defender must be *constantly* vigilant; the attacker can strike *at will*.
4. **Principle #4**: The defender must play *by the rules*; the attacker can *play dirty*.

---

## 6. Security Principles & Laws

### 6.1 Seven Core Security Principles
1. **Compartmentalize**: Isolate subsystems (like submarine bulkheads) so a breach in one component does not sink the entire system.
2. **Principle of Least Privilege**: Every program or user should have only the minimum privileges needed for its normal duties.
3. **Defense in Depth**: Layer independent security controls (e.g., firewall + IDS + host AppArmor) so one bypass does not compromise the system.
4. **Do Not Volunteer Information**: Minimize reconnaissance surface (hide version banners, generic login errors). *Note: Security through obscurity alone is insufficient.*
5. **Fail Safely**: On internal errors, transition to a secure state (e.g., if the auth DB is unreachable, deny all logins).
6. **Secure the Weakest Link**: A chain is only as strong as its weakest link; focus effort on exposed/weak components.
7. **Practice Simplicity**: Complexity breeds misconfiguration (e.g., Avishai Wool's *A Quantitative Study of Firewall Configuration Errors*).

### 6.2 The Ten Immutable Laws of Security
1. If a bad guy can persuade you to run his program on your computer, it's not your computer anymore.
2. If a bad guy can alter the operating system on your computer, it's not your computer anymore.
3. If a bad guy has unrestricted physical access to your computer, it's not your computer anymore.
4. If you allow a bad guy to upload programs to your website, it's not your website anymore.
5. Weak passwords trump strong security.
6. A computer is only as secure as the administrator is trustworthy.
7. Encrypted data is only as secure as the decryption key.
8. An out-of-date virus scanner is only marginally better than no virus scanner at all.
9. Absolute anonymity isn't practical, in real life or on the Web.
10. Technology is not a panacea.

### 6.3 Design Principles for Computer Security (P1–P18, HP1–HP2)
- **P1 Simplicity and Necessity** · **P2 Safe Defaults** · **P3 Open Design** (no security by obscurity) · **P4 Complete Mediation** (check every access) · **P5 Isolated Compartments** · **P6 Least Privilege** · **P7 Modular Design** · **P8 Small Trusted Bases** · **P9 Time-Tested Tools** · **P10 Least Surprise** · **P11 User Buy-In** · **P12 Sufficient Work Factor** · **P13 Defense-in-Depth** · **P14 Evidence Production** (logging/auditing) · **P15 Data Type Verification** · **P16 Remnant Removal** (zeroing sensitive memory/temp files) · **P17 Trust-Anchor Justification** · **P18 Independent Confirmation**
- **HP1 Security-by-Design** · **HP2 Design-for-Evolution**
- Guiding motto: ***Trust, but Verify.***
