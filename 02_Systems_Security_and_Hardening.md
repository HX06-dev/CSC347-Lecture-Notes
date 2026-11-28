# Module 02: Systems Security & Hardening

> **Source materials:** [systems.tzt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/systems.tzt), [boot.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/boot.txt), [permissions.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/permissions.txt), [john.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/john.txt), [trip.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/trip.txt), [preventionAndDetection.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/preventionAndDetection.txt)

---

## 1. Two Perspectives on System Security

- **Developer Perspective**: Writing software that behaves as intended, cannot be abused to compromise its own data/users, and does not compromise the host OS.
- **Systems Administrator Perspective**: Running systems with multiple users and third-party software—protecting the system from users and software, users from each other, and software from users. Making a system resistant to attack is called **hardening**.

---

## 2. Physical Security & The Boot Process

An attacker with physical access can target a machine in many states: *powered off, booting, booted at login prompt, logged in, screen-locked, hibernated to RAM, sleeping, or shutting down*.

### 2.1 Boot Sequence (UEFI → GRUB → Kernel → `systemd`)

```mermaid
flowchart LR
    A["UEFI Firmware<br/>(/boot/efi/EFI/)"] --> B["GRUB Bootloader<br/>(/boot/grub/grub.cfg)"]
    B --> C["Linux Kernel + initramfs<br/>(Drivers & mount root FS)"]
    C --> D["init / systemd<br/>(/etc/systemd/system)"]
```

1. **BIOS (legacy)** / **UEFI (modern)**: Firmware runs POST hardware checks and locates a bootable device from the EFI System Partition (`/boot/efi/EFI/`).
   - *Firmware Vulnerability*: Settings (boot order, USB permissions, clock) are stored in NVRAM backed by a motherboard CMOS battery—removing the battery can reset firmware protections.
2. **GRUB (Grand Unified Bootloader)**: Presents OS choices (`/boot/grub/grub.cfg`) and loads the Linux kernel image plus `initramfs` (initial RAM filesystem with drivers to mount `/`).
3. **`init` / `systemd`**: Brings core services, sockets, devices, and mount points online in parallel (`/etc/systemd/system`).

#### Attack Example: Single-User Root Shell via GRUB
If GRUB is not password-protected and full-disk encryption is absent, an attacker with physical console access can press `Esc`, press `e` on the Ubuntu entry, and modify the kernel boot parameters:

```text
# Change read-only boot parameter:
ro  -->  rw init=/bin/bash
```

After booting directly into a root shell, the attacker can remount `/` and reset passwords or install backdoors:

```bash
mount -o remount,rw /
passwd root
reboot -f
```

### 2.2 Modern Boot Security: UEFI Secure Boot & TPM

- **UEFI Secure Boot**: Establishes a cryptographic chain of trust. UEFI firmware (root of trust) checks signatures/hashes against the Secure Boot DB in NVRAM:
  $$\text{UEFI} \xrightarrow{\text{verifies}} \text{shim} \xrightarrow{\text{verifies}} \text{GRUB} \xrightarrow{\text{verifies}} \text{Linux Kernel}$$
- **TPM (Trusted Platform Module)**: Hardware key locker using **Platform Configuration Registers (PCRs)**. At each boot stage, a PCR is extended (never overwritten directly):
  $$\text{PCR} = \text{SHA256}(\text{PCR} \parallel \text{hash of new component})$$
  Keys (e.g., for LUKS full-disk encryption) are **sealed** to expected PCR values and will only unseal if every boot component was unmodified.

---

## 3. Discretionary Access Control (DAC): Linux Permissions

### 3.1 Users, Groups, Processes, Files
- **Users** (`/etc/passwd`, `/etc/shadow`) and **Groups** (`/etc/group`, `groups` command) own files and processes.
- **Process** (`ps aux`): Runs with an effective user and group(s).
- **Permission bits** (`ls -al`): 10-character string, e.g., `-rwxr-xr-x` or `dr-x------`:
  - Position `0`: Type (`-` regular file, `d` directory, `l` symlink)
  - Positions `1–3`: **Owner** (`u`) · `4–6`: **Group** (`g`) · `7–9`: **Other** (`o`)

| Access | Meaning on a **File** | Meaning on a **Directory** |
| :--- | :--- | :--- |
| `r` (Read) | Read file contents | List directory entries (`ls`) |
| `w` (Write) | Modify file contents | Create, delete, or rename files inside |
| `x` (Execute) | Execute file as a program | `cd` into or traverse through the directory |

### 3.2 `umask` (Default Creation Mask)
`umask` (often configured in `/etc/bashrc`) subtracts permission bits from the base defaults (`666` for files, `777` for directories):

```bash
umask 000 && echo "" > zz.txt && ls -al zz.txt   # -rw-rw-rw-
umask 002 && echo "" > zz.txt && ls -al zz.txt   # -rw-rw-r--
umask 006 && echo "" > zz.txt && ls -al zz.txt   # -rw-rw----
```

### 3.3 `setuid` and `setgid`
- **`setuid` (`chmod u+s file`, displays as `s` in owner `x` slot, e.g., `-rwsr-xr-x`)**: When *any* user executes the binary, the process runs with the **file owner's** effective UID (e.g., allowing normal users to append to a restricted log file owned by `logger`).
- **`setgid` on a directory (`chmod g+s dir`, `drwxrwsrwx`)**: New files/folders created inside inherit the directory's group.
- **Note**: Linux disables `setuid` on interpreted shell scripts (`#!/bin/bash`), though compiled binaries and `suidperl` wrappers can still run `setuid`.

#### Vulnerability Example: `setuid` + Environment Manipulation
If a `setuid` program (`write2u2g1.pl`, owned by `u2` with `-rwsr-sr-x`) creates a file without explicitly setting permissions, it inherits the caller's `umask`!

```perl
#!/usr/bin/perl
# write2u2g1.pl (-rwsr-sr-x u2:u2)
open(F, ">>u2g1/hello.txt") || die "can't open file";
print F "Hello there!";
close F;
```

An attacker runs:
```bash
umask 000
./write2u2g1.pl   # Creates u2g1/hello.txt with world-writable permissions (-rw-rw-rw-)!
```

**Auditing for risky SUID/SGID and world-writable files:**
```bash
find / -perm -4000 -type f 2>/dev/null                       # Find all SUID binaries
find / -perm -2000 -type f 2>/dev/null                       # Find all SGID binaries
find / -xdev -type d \( -perm -0002 -a ! -perm -1000 \)      # World-writable dirs without sticky bit
find / -xdev \( -nouser -o -nogroup \) -print                # Orphaned files
```

---

## 4. Password Security & John the Ripper

Even one weak password gives an attacker a foothold.

### 4.1 Auditing `/etc/shadow` & Account Policies
```bash
awk -F: '($2 == "") {print}' /etc/shadow   # Check for accounts with empty passwords
awk -F: '($3 == "0") {print}' /etc/passwd  # Ensure only root has UID 0
chage -l arnold                            # Check password aging policy
passwd -l userName                         # Lock an account
```
To disable direct `root` login while keeping `sudo` working, change root's shell in `/etc/passwd` to `/sbin/nologin`.

### 4.2 Cracking Passwords with John the Ripper
`john` combines `/etc/passwd` and `/etc/shadow` via `unshadow`, then runs:
1. **Single crack mode**: Uses account info (username, GECOS) + mangling rules (`/etc/john.conf`).
2. **Wordlist mode**: Dictionary (`/usr/share/john/password.lst`) + mangling rules.
3. **Incremental mode**: Brute force.

```bash
unshadow /etc/passwd /etc/shadow > myPasswords.txt
john myPasswords.txt
```

**Wordlist Rule Syntax Highlights** (from [john.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/john.txt)):
- Character classes: `?l` (`a-z`), `?u` (`A-Z`), `?d` (`0-9`), `?s` (symbols), `?a` (letters). Uppercase negates (`?D` = non-digits).
- Transforms: `l` (lower), `u` (upper), `c` (capitalize), `r` (reverse: `Fred`→`derF`), `d` (duplicate: `Fred`→`FredFred`), `$X` (append `X`), `^X` (prefix `X`), `sXY` (replace `X` with `Y`).

---

## 5. Linux Hardening & Isolation

1. **Encrypt Communications**: Use OpenSSH (`openssh-server`), HTTPS/TLS, GnuPG (`gpg -v --symmetric file`), LUKS (full-disk encryption), OpenVPN/WireGuard. Avoid cleartext FTP, Telnet, `rlogin`/`rsh`.
2. **Minimize Software & Services**: Inspect listening ports (`ss -tulpn`, `netstat -tulpn | grep LISTEN`, `nmap -sT <target>`) and installed packages (`apt list --installed`, `dpkg --list`). Isolate one network service per VM/container.
3. **Patch Promptly**: Enable `unattended-upgrades`.
4. **Mount Options (`/etc/fstab`)**: Mount data/upload partitions with `nosuid,nodev,noexec`.

### 5.1 Mandatory Access Control (MAC): AppArmor
Unlike DAC (which users/programs can bypass if they own the file or are root), **AppArmor** enforces kernel-level policies per binary path.

Given `file_reader.c` that attempts to open `file1`, `file2`, and `file3`:
```c
// /etc/apparmor.d/home.arnold.Documents.file_reader
abi <abi/3.0>,
include <tunables/global>

/home/arnold/Documents/file_reader {
  include <abstractions/base>
  capability dac_override,
  /home/arnold/Documents/file_reader mr,
  /home/arnold/Documents/file1 r,
  /home/arnold/Documents/file2 r,
}
```
When enforced (`sudo aa-enforce /home/arnold/Documents/file_reader`), opening `file3` is denied by the kernel and logged in `journalctl -k | grep -i apparmor`.

### 5.2 Process Isolation Building Blocks
Modern Linux sandboxing combines:
- **Namespaces** (`unshare`): Isolate views of `pid`, `mnt`, `net`, `user`.
  ```bash
  sudo unshare -p -f --mount-proc /bin/bash   # New PID namespace; ps aux only sees itself
  ```
- **cgroups**: Limit CPU, memory, and I/O consumption.
- **`seccomp`**: Programmatically filter allowed system calls.
- **`pivot_root` / `chroot`**: Change a process's root filesystem `/` (note: `chroot` jails can leak; `pivot_root` + namespaces is preferred).
- **Linux Capabilities**: Divide `root` power into granular privileges.
- **`systemd` Sandboxing**: Configures namespaces, cgroups, `seccomp`, and capabilities in service unit files; audit with:
  ```bash
  sudo systemd-analyze security apache2.service
  ```
- **Containers vs. VMs**: **LXC/LXD** (persistent OS containers sharing host kernel), **Podman/Docker** (stateless application containers), **QEMU/KVM** (full hardware virtualization with separate kernel).

---

## 6. Logging, Auditing & Intrusion Detection

| Tool | Purpose | Key Command / File |
| :--- | :--- | :--- |
| **Tripwire / AIDE** | File integrity monitoring (detects rootkit tampering) | `tripwire --init` (stores DB in `/var/lib/tripwire/`); `tripwire --check` (store DB offline!) |
| **`auditd`** | Kernel syscall & file-access auditing | `/var/log/audit/audit.log`, `auditctl`, `ausearch` |
| **`journalctl`** | Query `systemd` logs | `journalctl -u ssh.service -f`, `journalctl -p err --since "1 hour ago"` |
| **`chkrootkit` / `rkhunter`** | Rootkit & malware signature scanning | `sudo chkrootkit`, `sudo rkhunter --check` |
| **`fail2ban`** | Bans IPs after repeated failed logins | Updates firewall rules automatically |
| **`lynis`** | Automated system security auditing & scoring (0–100) | `sudo lynis audit system` (`/var/log/lynis-report.dat`) |

### Compromise Detection Checklist
```bash
ps aux && top                         # Rogue processes
lsof -p <pid>                         # Open files/sockets by process
crontab -l; atq; systemctl list-timers --all   # Unauthorized scheduled tasks
find / -mtime -1                      # Files modified in the last 24h
find / -name authorized_keys          # Rogue SSH backdoors
grep ":0:" /etc/passwd                # Unauthorized UID 0 accounts
ss -tulpn                             # Unexpected listening ports
```
