# Module 04: Format String & Integer Overflow Vulnerabilities

> **Source materials:** [formatStringVulnerability.c](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Format%20String/formatStringVulnerability.c), [formatStringVulnerability2.c](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Format%20String/formatStringVulnerability2.c), [overflow.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Integer%20Overflow/overflow.txt), [integerOverflow.c](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Integer%20Overflow/integerOverflow.c), [width1.c](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Integer%20Overflow/width1.c), [catvars.c](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Integer%20Overflow/catvars.c)

---

## 1. Format String Vulnerabilities

### 1.1 Root Cause
Like SQL Injection, a format string vulnerability occurs when **untrusted user input is interpreted as executable format directives** rather than plain data:

```c
// VULNERABLE: printf interprets user_input as a format string!
printf(user_input);

// SECURE: user_input is strictly treated as data
printf("%s", user_input);
```

Because `printf` takes a variable number of arguments, it has no way of knowing how many arguments were actually pushed onto the stack—it blindly trusts the format specifiers in its first argument and reads (or writes!) stack memory accordingly.

### 1.2 Dangerous Format Specifiers

| Specifier | Meaning | Passed As | Attacker Abuse |
| :--- | :--- | :--- | :--- |
| `%d`, `%u`, `%x` | Decimal / unsigned / hex `int` | Value | Leak stack words (e.g., saved `eip`, canary, pointers) |
| `%p` | Pointer address | Value | Leak stack/heap/library addresses (defeats ASLR) |
| `%s` | Null-terminated string | Reference (`char *`) | Read memory at an arbitrary address on the stack (or crash) |
| `%n` | **Writes** number of bytes printed so far | Reference (`int *`) | **Arbitrary memory write** (4 bytes; `%hn` = 2 bytes, `%hhn` = 1 byte) |

### 1.3 Vulnerable Code & Exploitation Probes (`formatStringVulnerability.c`)

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char t[100];
    char *s = (char *)malloc(100 * sizeof(char));
    strcpy(s, "This is a string on the heap");
    printf("s holds address 0x%08x\n", s);

    while (1) {
        printf("Give me some input: ");
        gets(t);       // Also vulnerable to buffer overflow!
        printf(t);     // VULNERABILITY: format string
        printf("\n");
        printf("s=%s\n", s);
    }
}
```

**Probing & Exploiting:**
1. **Leak the stack**:
   ```text
   Input:  %08x %08x %08x %08x
   Output: bffff9a0 08049698 400168e4 080484be   (dumps 4 stack words!)
   ```
2. **Read arbitrary memory / crash**:
   Place a target address on the stack (inside buffer `t`) and dereference it with `%s`:
   ```bash
   python3 -c 'import sys; sys.stdout.buffer.write(b"\x10\x01\x48\x08 %x %x %x %s\n")' | ./vuln
   ```
3. **Write arbitrary memory with `%n`** (`formatStringVulnerability2.c`):
   ```c
   int i;
   char *s = "this is something";
   printf("123456%sabcd7%n89\n", s, &i);
   // 6 ("123456") + 17 ("this is something") + 5 ("abcd7") = 28 written to i!
   printf("i=%d\n", i); // prints i=28
   ```
   By controlling the number of printed characters (e.g., via width specifiers like `%65x`) and placing a target address (such as `s`'s heap pointer or a GOT entry) on the stack, an attacker can overwrite `"This..."` to `"Ahis..."` or redirect execution.

---

## 2. Integer Overflows & Signedness Bugs

Unlike buffer overflows, integer overflows do not overwrite memory directly; instead, they cause variables to hold unexpected values, **bypassing bounds checks** and leading to heap/stack overflows.

### 2.1 Fixed-Width Arithmetic & Wrap-Around
In C, integers have fixed bit widths (e.g., 8-bit `char`, 16-bit `short`, 32-bit `int`).
- **Signed integers** use the Most Significant Bit (MSB) as the sign bit (two's complement).
- **Unsigned arithmetic** reduces results modulo $2^n$ (wrap-around):
  - 32-bit unsigned: `0xffffffff + 1 = 0x0`
  - 32-bit signed: `0x7fffffff + 1 = 0x80000000` ($2147483647 + 1 = -2147483648$)
- **8-bit signed `char` example (`integerOverflow.c`)**:
  ```c
  char s = 100;
  s = s + 50; // 150 wraps around in signed 8-bit char to -106!
  if (s < 80) {
      printf("s<80\n"); // TRUE! (-106 < 80)
  }
  ```

### 2.2 Class 1: Widthness Overflows (`width1.c`)
Assigning a wider integer (`int`, 32 bits) to a narrower integer (`unsigned short`, 16 bits) truncates the upper bits:

```c
// VULNERABLE: width1.c
int main(int argc, char *argv[]) {
    unsigned short s;
    int i;
    char buf[80];

    i = atoi(argv[1]);
    s = i;                  // Truncated to low 16 bits!

    if (s >= 80) {          // Bounds check uses truncated 's'
        printf("Oh no you don't!\n");
        return -1;
    }
    memcpy(buf, argv[2], i); // Copy uses full 'i'!
    buf[i] = '\0';
    return 0;
}
```
**Exploit Probe:**
```bash
./width1 5 hello       # s = 5  -> prints "hello"
./width1 80 hello      # s = 80 -> "Oh no you don't!"
./width1 65536 hello   # i = 0x00010000, s = 0x0000 (passes check!) -> memcpy copies 65536 bytes -> Segfault!
```

### 2.3 Class 2: Arithmetic Overflows (`catvars.c` & `malloc` Bugs)
Arithmetic results can wrap around to a small value, bypassing size checks or under-allocating heap buffers:

```c
// VULNERABLE: catvars.c
int catvars(char *buf1, char *buf2, unsigned int len1, unsigned int len2) {
    char mybuf[256];

    if ((len1 + len2) > 256) {   // Check can be bypassed via wrap-around!
        return -1;
    }
    memcpy(mybuf, buf1, len1);
    memcpy(mybuf + len1, buf2, len2);
    return 0;
}
```
**Exploit Probe:**
Set `len1 = 0x104` (260) and `len2 = 0xfffffffc`.
In 32-bit unsigned arithmetic:
$$\text{len1} + \text{len2} = \text{0x104} + \text{0xfffffffc} = \text{0x100000100} \equiv \text{0x100} = 256 \pmod{2^{32}}$$
Since `256 > 256` is **false**, the check passes, and `memcpy` overflows `mybuf[256]`.

**Heap Under-Allocation Pattern** (also seen in the real-world **XDR RPC `xdr_array`** vulnerability):
```c
myarray = malloc(len * sizeof(int)); // If len = 0x40000001, len * 4 wraps to 4 bytes!
for (i = 0; i < len; i++) {
    myarray[i] = array[i];           // Massive heap overflow!
}
```

### 2.4 Class 3: Signedness Bugs
Occur when a signed integer is checked as signed, then passed to a function expecting an unsigned `size_t` (where negative numbers become huge positive numbers, e.g., `-1` → `0xffffffff` ≈ 4 GB):

```c
// VULNERABLE: Signedness mismatch
int copy_something(char *buf, int len) {
    char kbuf[800];
    if (len > sizeof(kbuf)) { // If len = -1, -1 > 800 is FALSE (or wait: sizeof is size_t!)
        return -1;            // In signed comparison (e.g. int max = 800), -1 <= 800 passes!
    }
    return memcpy(kbuf, buf, len); // memcpy treats len = -1 as 4,294,967,295!
}
```
*(Real-world example from [overflow.txt](file:///c:/Users/hugoy/OneDrive/Desktop/CSC347%20Materials/Integer%20Overflow/overflow.txt): FreeBSD `getpeername1()` syscall allowed reading kernel memory via `MIN(len, sa->sa_len)` when `len` was negative.)*

### 2.5 Mitigations
- Use `size_t` consistently for sizes and lengths; never mix signed and unsigned types in bounds checks.
- Validate **before** arithmetic to prevent wrap-around:
  ```c
  // Safe addition check
  if (len1 > 256 || len2 > 256 - len1) return -1;
  // Safe multiplication check
  if (len > SIZE_MAX / sizeof(int)) return -1;
  ```
- Enable compiler sanitizers during testing (`-fsanitize=undefined,address`).
