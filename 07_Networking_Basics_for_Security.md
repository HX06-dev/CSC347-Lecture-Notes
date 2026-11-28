# Module 07: Networking Basics for Security

> **Source material:** [mcs.utm.utoronto.ca.html](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Networking/mcs.utm.utoronto.ca.html)

---

## 1. Layered Encapsulation & Standards

Internet protocols are specified in **RFCs (Requests for Comment)** and use **octets** (8-bit bytes). Data is encapsulated from the application layer down to the physical link:

```text
[ Ethernet Header | IP Header | TCP Header | Application Data (HTTP/SMTP) | Ethernet Checksum ]
```

| Layer | Protocol | Addressing | Scope / Role |
| :--- | :--- | :--- | :--- |
| **Link** | Ethernet (RFC 894) | 48-bit **MAC Address** (`00:10:A4:0E:5D:94`) | Local broadcast LAN delivery |
| **Network** | IP (RFC 791) | 32-bit **IPv4 Address** (`142.150.10.197`) | End-to-end routing across networks |
| **Transport** | TCP (RFC 793) | 16-bit **Port** (`1–65535`) | Reliable, ordered process-to-process streams |
| **Application** | HTTP, SMTP, DNS, FTP | Hostnames / URLs | User-facing services |

---

## 2. Ethernet & ARP

- **Operation**: Broadcast medium on a local LAN. Every NIC hears every frame, but only the NIC matching the destination MAC processes it.
- **ARP (Address Resolution Protocol, RFC 826)**: Maps a known local IPv4 address to its 48-bit MAC address via a local broadcast query.
  - *Security note*: Unauthenticated ARP broadcasts enable **ARP spoofing / cache poisoning** on a LAN to mount Man-in-the-Middle attacks.

---

## 3. IP (Internet Protocol) & Subnetting

### 3.1 Key IPv4 Header Fields
- **Source / Destination IP**: 32-bit addresses used by routers/gateways.
- **Time to Live (TTL)**: Decremented at each router hop; packet is discarded at `0` to prevent routing loops.
- **Protocol**: Identifies the encapsulated payload (e.g., TCP = `6`, UDP = `17`, ICMP = `1`).
- **Header Checksum**: Integrity check on the IP header only.

### 3.2 Special Addresses & Subnetting
- `127.0.0.1`: Loopback ("me").
- `0.0.0.0`: Unspecified / listen on all interfaces.
- `255.255.255.255`: Broadcast.

**Determining if two hosts share a subnet** using bitwise `AND` with the **Subnet Mask**:
```text
IP:          142.150. 10.197    10001110.10010110.00001010.11000101
& Netmask:   255.255.252.  0  & 11111111.11111111.11111100.00000000
---------------------------------------------------------------------
= Network:   142.150.  8.  0    10001110.10010110.00001000.00000000
```
Any IP from `142.150.8.0` to `142.150.11.255` is on the same subnet; `142.150.12.3` is not, so packets to it go to the **Default Gateway** (a router with interfaces on multiple networks).

### 3.3 Address Changes in Transit
- **TCP Ports & IP Addresses**: Remain **unchanged** from source to destination (assuming no NAT).
- **Ethernet MAC Addresses**: **Change at every router hop** (source MAC = current sender/router, dest MAC = next-hop gateway or final host).
- Routers inspect the **IP header**, not the TCP body, at each hop.

---

## 4. TCP (Transmission Control Protocol)

- **Ports**: 16-bit integers (`1–65535`) identifying running applications (well-known mappings in `/etc/services`, e.g., SSH `22`, SMTP `25`, HTTP `80`, HTTPS `443`).
- **Sequence & Acknowledgment Numbers**: Track byte offsets so lost or out-of-order datagrams can be reassembled and retransmitted.
- **Control Flags**: `URG`, `ACK`, `PSH`, `RST`, `SYN`, `FIN`.

---

## 5. Application Protocols & Network Probing

### 5.1 Probing SMTP Manually via `telnet` / `nc`
Understanding raw text protocols lets analysts probe mail servers directly:

```text
$ telnet mail.example.com 25
R: 220 BBN-UNIX.ARPA Simple Mail Transfer Service Ready
S: HELO USC-ISIF.ARPA
R: 250 BBN-UNIX.ARPA
S: MAIL FROM:<Smith@USC-ISIF.ARPA>
R: 250 OK
S: RCPT TO:<Green@BBN-UNIX.ARPA>
R: 550 No such user here           <-- User enumeration oracle!
S: RCPT TO:<Jones@BBN-UNIX.ARPA>
R: 250 OK
S: DATA
R: 354 Start mail input; end with <CRLF>.<CRLF>
S: Hello Jones!
S: .
R: 250 OK
S: QUIT
R: 221 BBN-UNIX.ARPA Service closing transmission channel
```

### 5.2 Essential Network Diagnostic & Recon Commands
```bash
ifconfig / ip addr                 # View local interfaces, IPs, MACs, netmasks
netstat -tn / ss -tulpn            # Inspect active TCP connections & listening ports
traceroute <host>                  # Trace router hops to destination (via TTL expiry)
nslookup <domain>                  # Query DNS records (non-authoritative = cached)
nmap -sT <target_ip>               # TCP connect port scan from outside
```
