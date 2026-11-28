# Module 06: Cryptography & Public Key Infrastructure

> **Source materials:** [Crypto/index.html](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Crypto/index.html), [Public Key/index.html](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Public%20Key/index.html)

---

## 1. Adversarial Model & Cryptographic Goals

```text
         (unsecured channel)
Alice --------+-----+---------- Bob
              |     |
              |    Mallory (active malicious attacker: modifies, replays, injects)
              |
             Eve (passive eavesdropper: listens only)
```

**Four Core Services:**
1. **Confidentiality**: Only authorized parties can read messages (vs. Eve/Mallory).
2. **Data Integrity**: Detect if a message was altered in transit or storage (vs. Mallory).
3. **Authentication**: Verify **data origin** or **entity identity** (Multi-Factor Auth: *something you know* [password], *something you have* [SecurID/U2F], *something you are* [biometrics]).
4. **Non-Repudiation**: Prevent an entity from denying previous commitments/actions.

### Kerckhoffs's Principles
A cryptosystem must remain secure even if **everything about the algorithm ($E, D$) is public knowledge**, except the secret **key ($K$)**.

---

## 2. Classical Ciphers & One-Time Pad

- **Caesar Cipher**: $E_k(x) = ((x - \text{'A'}) + k) \bmod 26 + \text{'A'}$, $|K| = 26$. Trivially broken by brute force.
- **Substitution Cipher**: Arbitrary permutation of the alphabet ($|K| = 26! \approx 2^{88}$). Still broken by **frequency analysis** on English letter distributions.

### 2.1 One-Time Pad (OTP) — Perfect Secrecy
Given plaintext $M \in \{0,1\}^n$ and a uniformly random, independent key $K \in \{0,1\}^n$ used **only once**:
$$C = M \oplus K, \qquad M = C \oplus K$$
**Proof of Perfect Secrecy**: For fixed $m$, $C = m \oplus K$ is a bijection on $\{0,1\}^n$, so $C$ is uniformly distributed regardless of $m$. Thus $M$ and $C$ are independent:
$$P(M=m \mid C=c) = \frac{P(M=m \land C=c)}{P(C=c)} = \frac{P(M=m)P(C=c)}{P(C=c)} = P(M=m)$$

#### Why Key Reuse Breaks OTP (Code Example)
If Alice encrypts two messages $m_1, m_2$ with the *same* key $k$, Eve computes $c_1 \oplus c_2 = m_1 \oplus m_2$:
```python
k = b"\x4a\x9f\x12\x77\x31"
m1 = b"HELLO"
m2 = b"WORLD"
c1 = bytes(a ^ b for a, b in zip(m1, k))
c2 = bytes(a ^ b for a, b in zip(m2, k))

# Eve knows c1 and c2; if she guesses m1="HELLO", she immediately recovers m2!
leaked_m2 = bytes(a ^ b ^ c for a, b, c in zip(c1, c2, b"HELLO"))
print(leaked_m2)  # b'WORLD'
```

---

## 3. Symmetric Block Ciphers (DES → AES)

- **DES (Deprecated)**: 64-bit blocks, 56-bit effective key (+8 parity bits); broken by brute force. Use **AES** today.
- **Modes of Operation**:
  - **ECB (Electronic Code Book)**: Encrypts each block independently ($c_i = E_k(m_i)$). **Insecure**: identical plaintext blocks produce identical ciphertext blocks, leaking patterns (the famous *ECB Penguin* / Tux image).
  - **CBC (Cipher Block Chaining)**: XORs each plaintext block with the previous ciphertext block before encryption ($c_i = E_k(m_i \oplus c_{i-1})$, with random $c_0 = \text{IV}$), hiding patterns.

---

## 4. Diffie-Hellman Key Exchange (DHKE)

Allows Alice and Bob to agree on a shared secret over an insecure channel, relying on the hardness of the **Discrete Logarithm Problem** (given $g, p, g^x \bmod p$, finding $x$ is hard for large prime $p$).

```text
Alice (secret a)                         Bob (secret b)
  |--------- g, p, A = g^a mod p ----------->|
  |<-------- B = g^b mod p ------------------|
  |                                          |
Shared = B^a mod p = g^(ab) mod p       Shared = A^b mod p = g^(ab) mod p
```

### Man-in-the-Middle (MitM) Vulnerability
Unauthenticated DHKE is vulnerable to Mallory intercepting the channel:
`Alice <---(g^{am} mod p)---> Mallory <---(g^{mb} mod p)---> Bob`.
Mallory establishes one key with Alice and another with Bob, decrypting and re-encrypting all traffic.

```python
# Python demonstration of DHKE + MitM
p, g = 23, 5  # Toy prime & generator (use 2048+ bit safe primes in practice)
a, b = 6, 15  # Alice & Bob secrets
m1, m2 = 7, 9 # Mallory secrets

A = pow(g, a, p)
# Mallory intercepts A, sends M_to_B = g^m2 mod p to Bob, and M_to_A = g^m1 mod p to Alice
B = pow(g, b, p)
alice_key = pow(pow(g, m1, p), a, p)   # Shared with Mallory!
bob_key   = pow(pow(g, m2, p), b, p)   # Shared with Mallory!
```

---

## 5. Hash Functions, Rainbow Tables & `/etc/shadow`

A cryptographic hash $h$ maps arbitrary inputs to fixed-length digests and must satisfy:
1. **Preimage resistance**: Given $y$, hard to find $x$ with $h(x)=y$.
2. **2nd-preimage resistance**: Given $x$, hard to find $x' \neq x$ with $h(x)=h(x')$ (needed for software mirror verification).
3. **Collision resistance**: Hard to find any $x_0 \neq x_1$ with $h(x_0)=h(x_1)$.

*(Note: A parity hash $f(b_1 \dots b_n) = b_1 \oplus \dots \oplus b_n$ violates all three.)*

- **HMAC**: Keyed integrity check, e.g., `HMAC-SHA256(k, m)` (protects against tampering, though not replay without nonces/timestamps).
- **Rainbow Tables**: Precomputed chains trading storage for time to invert unsalted hashes (like MD5).
- **Unix `/etc/shadow` & Salting**:
  Stores `$1$salt$hash` (`$1$` = `md5-crypt`, 1000 rounds of MD5). Adding a **unique random salt** per user defeats precomputed rainbow tables:
  ```php
  <?php
  // Verifying arnold's entry: arnold:$1$BrsaVm9R$pAmsCoQfoijNt6H/DuRjF0:...
  echo crypt('stfftatvotse', '$1$BrsaVm9R$');
  ?>
  ```

---

## 6. Public Key Cryptography, RSA, X.509 & TLS 1.3

### 6.1 Asymmetric Model & RSA
- Every user has a **public key** $e$ and **private key** $d$ such that $D_d(E_e(m)) = E_e(D_d(m)) = m$.
- **Confidentiality**: Encrypt with recipient's public key $E_e(m)$.
- **Digital Signature**: Sign hash with sender's private key $D_d(h(m))$; anyone verifies with $E_e(\text{sig}) \stackrel{?}{=} h(m)$.
- **RSA Keygen**: Choose large primes $p, q$, compute $n = pq$, choose $e$ coprime to $(p-1)(q-1)$, find $d \equiv e^{-1} \pmod{(p-1)(q-1)}$.
  - Encrypt: $C = M^e \bmod n$ · Decrypt: $M = C^d \bmod n$.
  - Because RSA is slow, it is used to exchange a symmetric session key (hybrid encryption).

### 6.2 X.509 Digital Certificates & Chain of Trust
A **Certificate Authority (CA)** signs a binding between a domain's identity and its public key:
`Root CA (self-signed, CA:TRUE)` → `Intermediate CA (CA:TRUE, pathlen:0)` → `Leaf (*.utm.utoronto.ca, CA:FALSE)`.
```bash
# Inspect an X.509 certificate
openssl x509 -in COMODORSAOrganizationValidationSecureServerCA.crt -inform PEM -text -noout
```

### 6.3 TLS 1.3 Handshake & Perfect Forward Secrecy (PFS)
```text
Client                                      Server
  |---- ClientHello (SNI, key_share) -------->|
  |<--- ServerHello (ephemeral DH key) -------|  (Both derive symmetric keys!)
  |<--- EncryptedExtensions / Certificate ----|  (Server sends X.509 chain)
  |<--- CertificateVerify --------------------|  (Server signs handshake hash)
  |<--- Finished -----------------------------|  (HMAC over transcript)
  |---- Finished ---------------------------->|
  |<========== Encrypted Application Data ===>|
```
- **Perfect Forward Secrecy (PFS)**: Because symmetric session keys come from an **ephemeral** DH exchange, even if the server's long-term private key is later stolen, past recorded traffic cannot be decrypted.
- **Probe a live TLS server**:
  ```bash
  openssl s_client -connect example.com:443 -servername example.com -showcerts
  ```

---

## 7. Commitment Schemes & Zero-Knowledge Proofs (ZKP)

- **Commitment Scheme**: Prover commits to $m$ by sending $c = \text{commit}(m, r)$:
  1. **Hiding**: $c$ reveals nothing about $m$.
  2. **Binding**: Prover cannot open $c$ to a different $m'$.
  *(Note: Hashing a coin flip alone `hash("heads")` is NOT hiding because the verifier can test both `"heads"` and `"tails"`—a random nonce/salt `hash(flip || nonce)` is required.)*
- **Zero-Knowledge Proof (ZKP)**: Prover convinces Verifier they know secret $X$ without revealing $X$ (e.g., **Graph 3-Colorability** using commitments on permuted node colors). If a cheating prover lacks a valid 3-coloring, at least one edge has matching colors, so:
  $$\Pr[\text{Fool verifier for } k \text{ rounds}] \le \left(\frac{E-1}{E}\right)^k \xrightarrow{k \to \infty} 0$$
