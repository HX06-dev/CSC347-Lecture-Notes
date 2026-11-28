# Module 05: Web Security & SQL Injection

> **Source materials:** [web.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/web.txt), [injection.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/SQL%20Injection/injection.txt), [schema.sql](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/SQL%20Injection/example/schema.sql), [siIndex.html](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/SQL%20Injection/example/siIndex.html), [siMailLogin.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/SQL%20Injection/example/siMailLogin.txt), [siMailLoginSecure.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/SQL%20Injection/example/siMailLoginSecure.txt)

---

## 1. Object Language vs. Meta Language

All **injection attacks** share a single root cause: confusing the **Object Language** (data being communicated) with the **Meta Language** (commands/syntax that control interpretation).

```python
# Conceptual example (injection.txt)
username = input("Enter username: ")   # Object language: expected to be a name
print("Username is: " + username)
# If evaluated instead of printed, input like "s=[2,3,'sid']" crosses into the Meta language (Python).
```

---

## 2. OWASP Top 10 (2025) & CWE Mapping

| OWASP Category | Key CWEs Covered |
| :--- | :--- |
| **A01:2025 — Broken Access Control** | `CWE-352` (CSRF), `CWE-639` (IDOR) |
| **A02:2025 — Security Misconfiguration** | Default creds, verbose error messages |
| **A03:2025 — Software Supply Chain Failures** | Vulnerable third-party dependencies |
| **A04:2025 — Cryptographic Failures** | `CWE-319` (Cleartext transmission), `CWE-311` (Missing encryption) |
| **A05:2025 — Injection** | `CWE-89` (SQL Injection), `CWE-79` (Cross-Site Scripting / XSS) |
| **A06:2025 — Insecure Design** | `CWE-256` (Plaintext password storage) |
| **A07:2025 — Authentication Failures** | `CWE-384` (Session Fixation) |
| **A08:2025 — Software or Data Integrity Failures** | Untrusted updates / deserialization |
| **A09:2025 — Security Logging and Alerting Failures** | Missing audit trails |
| **A10:2025 — Mishandling of Exceptional Conditions** | Failing open / leaking stack traces |

---

## 3. SQL Injection (`CWE-89`)

### 3.1 Vulnerable Code (`siMailLogin.txt`)
```php
// VULNERABLE: User input concatenated directly into SQL query!
$query = "SELECT email, passwd, login_id, full_name FROM members WHERE email='$_REQUEST[email]';";
$result = pg_query($dbconn, $query);
```

### 3.2 Probing & Exploiting SQLi (`siIndex.html`)
Given the `members` and `address` tables in [schema.sql](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/SQL%20Injection/example/schema.sql):
1. **Test if vulnerable** (triggers syntax error or always-true condition):
   - `' and somestuff`
   - `something' or 'x'='x`
2. **Enumerate column names** (via error vs. non-error oracle):
   - `x' and email is null; --`
   - `x' and passwd is null; --`
3. **Enumerate table names**:
   - `x' and 1=(select count(*) from members); --`
4. **Extract or modify data**:
   - `x' or full_name LIKE '%Bob%`
   - `x'; update members set email='hacker@localhost' where email='bobuser@localhost` *(redirects Bob's password email to attacker!)*
   - `x'; DROP TABLE members CASCADE; --`
5. **Automated exploitation with `sqlmap`**:
   ```bash
   sqlmap -u 'http://192.168.10.100/fourFours/index.php?user=sid&password=smith&operation=login' --tables -T account --dump
   ```

### 3.3 Secure Fix: Parameterized Queries (`siMailLoginSecure.txt`)
Separate code (SQL structure) from data (parameters) using `pg_prepare` and `pg_execute`, and return generic error messages so attackers get no hints:

```php
// SECURE: Prepared statement + generic error handling
$query = "SELECT email, passwd, login_id, full_name FROM members WHERE email=$1;";
$result = pg_prepare($dbconn, "find_user", $query);
$result = pg_execute($dbconn, "find_user", array($_REQUEST['email']));

if (!$result) {
    echo "We don't recognize your email address."; // No DB error details leaked!
}
```

---

## 4. Cross-Site Scripting (XSS, `CWE-79`)

XSS occurs when untrusted user input is rendered in a victim's browser as executable HTML/JavaScript.

### 4.1 Probing & Exploiting
```text
# Probe in URL or form input:
http://192.168.10.100/fourFours/index.php?operation=login&user=sid%3Cscript%3Ealert(%22hello%20there%22)%3B%3C%2Fscript%3E

# Payload to hijack/set cookies:
<script>document.cookie="PHPSESSID=2df61dbeae62a06459e60a9abe588961; path=/";</script>
```

### 4.2 Fix
- **Validate inputs** on arrival (allowlist expected characters).
- **Encode outputs** on departure based on context (e.g., `htmlspecialchars($user, ENT_QUOTES, 'UTF-8')` or `htmlentities()` in PHP).

---

## 5. Cross-Site Request Forgery (CSRF, `CWE-352`)

A **Confused Deputy** attack: an authenticated user's browser automatically attaches their session cookie when tricked into visiting a malicious link or submitting a hidden form on an attacker's site, performing unintended state-changing actions.

### 5.1 Probing & Fix
- **Check**: Craft a URL/form on an external page that triggers an action (e.g., `?operation=deleteExpression&expressionId=5`) while the victim is logged in.
- **Fix**: Generate a cryptographically random **anti-CSRF token** stored in the user's server-side session, include it in every form/state-changing request, and verify it on the server before executing the action.

---

## 6. Insecure Direct Object References (IDOR, `CWE-639`)

Occurs when an application exposes guessable internal IDs (`expressionId=1`, `accountId=2`) without verifying that the logged-in user is authorized to access that specific object.

### 6.1 Probing Script (`web.txt`)
```bash
#!/bin/bash
for i in $(seq 1 100); do
    for j in $(seq 1 100); do
        curl -s -o /dev/null --cookie PHPSESSID=2e7954edd6d77efec9912b3e28a939ed \
          "http://192.168.10.100/fourFours/index.php?operation=deleteExpression&expressionId=$i&accountId=$j"
    done
done
```

### 6.2 Fix
1. **Enforce authorization** on every object access (verify the object belongs to the authenticated session user).
2. Avoid exposing sequential/guessable primary keys directly (use per-session indirect maps or random UUIDs).

---

## 7. Authentication, Session & Data Exposure Flaws

- **Plaintext Passwords (`CWE-256`) & Cleartext Transport (`CWE-319`)**:
  - *Fix*: Hash passwords with a strong, salted KDF (`password_hash()` / Argon2 / bcrypt) and enforce **HTTPS** everywhere.
- **Session Fixation (`CWE-384`)**:
  - *Check*: Inspect `PHPSESSID` in browser DevTools before and after logging in. If the session ID does **not** change upon authentication/privilege change, an attacker who forces a known cookie (e.g., via `<meta http-equiv="Set-Cookie" content="PHPSESSID=...">` or XSS) can hijack the authenticated session.
  - *Fix*: Call `session_regenerate_id(true)` immediately on login or privilege escalation.
