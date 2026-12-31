# Part 2: Authentication Logic Analysis and Patch (Ghidra)

Previous: [Part 1: UDP Exfiltration Malware Lab](https://github.com/ezradoherty/ghidra-udp-exfil-analysis)

Static reverse engineering of a small x64 "vault login" program: locating the
credential check, recovering the valid username and password from the
decompiled logic, and demonstrating that a client-side authentication check can
be defeated by patching a single conditional branch.

> **About the sample.** `lab2_login.exe` is a harmless training binary ("crackme")
> written for a reverse-engineering lab. It is a console login prompt that protects
> nothing real — no network, no files, no persistence. I analyzed it the way I
> would a real sample, but it is not malware.

---

## Scenario

A small "vault" tool checks a username and password locally. The goals:

1. Find the credential check in the binary.
2. Recover the valid credentials.
3. Show that a local (client-side) check can be bypassed by patching one branch.

## Tools & method

- **Ghidra 11.x** for disassembly and decompilation (run on macOS — Ghidra's
  analysis is OS-independent, so no Windows VM was needed for the analysis).
- **Python 3** to reverse the password-obfuscation routine.
- The analysis was static, done in Ghidra. The runtime check in section F was run
  by Claude on my behalf.

---

## Walkthrough

### A. Triage — strings

Auto-analysis did not initially define the program's strings, so they were
absent from *Defined Strings*. A plain **Search → For Strings** surfaced them,
and re-running analysis (with the ASCII Strings analyzer) defined them properly.
The useful strings for this task:

- `=== Vault Login v1.2 ===`, `Username: `, `Password: ` — the prompts
- `ACCESS GRANTED - welcome to the vault.` / `ACCESS DENIED` — the two outcomes
- `analyst` — a plaintext string that turns out to be the username

![String search results showing the login prompts, ACCESS GRANTED/DENIED, and the plaintext "analyst"](images/00-string-search.png)

### B. Locating the decision point

Cross-referencing `ACCESS GRANTED` led to `main`, where a single conditional
branch chooses between the two messages. The branch tests the return value of a
function call — the real credential check — which I renamed `authenticate`.

![main: the authenticate() call, the TEST/JZ branch, and the GRANTED vs DENIED paths](images/01-main-branch.png)

In the decompiler this is:

```c
uVar3 = authenticate(local_48, local_88);   // local_48 = username, local_88 = password
if ((int)uVar3 == 0) {
    puts("ACCESS DENIED");
} else {
    puts("ACCESS GRANTED - welcome to the vault.");
}
```

### C. The two credential checks

`authenticate` calls two helpers, and the second runs only if the first
succeeds:

- **`check_user`** — a `strcmp` of the input against the literal `"analyst"`.
  The username is stored in plaintext.
- **`check_pass`** — a length check plus a per-byte transform compared against a
  byte table.

![check_pass: length-10 check, the per-position XOR loop, and the comparison table](images/02-check-pass.png)

The decompiled `check_pass`:

```c
sVar1 = strlen(param_1);
if (sVar1 == 10) {                                    // password must be 10 chars
    for (local_c = 0; local_c < 10; local_c += 1) {
        if ((byte)(param_1[local_c] ^ (char)local_c + 0x5aU)  // XOR, key changes per index
             != (&pass_table)[local_c]) {
            return 0;                                 // any mismatch = fail
        }
    }
    return 1;                                         // all 10 matched = pass
}
```

The comparison table (`pass_table`, at `DAT_140009000`) is 10 bytes:
`0e 2e 3f 2e 6e 31 41 32 07 00`. The username string `analyst` sits just after it.

![pass_table bytes in .rdata and the "analyst" username string](images/03-pass-table.png)

![check_user: strcmp(input, "analyst")](images/04-check-user.png)

### D. Recovering the password

The check is `input[i] ^ (0x5A + i) == table[i]`, so it reverses to
`input[i] = table[i] ^ (0x5A + i)`. The key increments with position (`0x5A`,
`0x5B`, `0x5C`, …), which is the only non-obvious part. A few lines of Python
([`decode_password.py`](decode_password.py)) recover it:

```python
table = bytes([0x0e, 0x2e, 0x3f, 0x2e, 0x6e, 0x31, 0x41, 0x32, 0x07, 0x00])
password = "".join(chr(b ^ (0x5A + i)) for i, b in enumerate(table))
print(password)   # Tucs0n!Sec
```

![Decode script output: Tucs0n!Sec](images/06-decode-output.png)

**Recovered credentials**

| Field | Value |
|---|---|
| Username | `analyst` (plaintext `strcmp`) |
| Password | `Tucs0n!Sec` (XOR-obfuscated, per-position key `0x5A + i`) |

### E. Patching the branch

Back in `main`, the branch that gates access is at `0x1400016dc`:

```
1400016da  85 c0      TEST EAX,EAX
1400016dc  74 11      JZ   LAB_1400016ef     ; jump to ACCESS DENIED when authenticate() == 0
1400016de  48 8d 05.. LEA  RAX,[ACCESS GRANTED ...]
```

Overwriting the two-byte `JZ` with a two-byte `NOP` removes the jump, so
execution always falls through to the GRANTED path.

| | Address | Bytes | Instruction |
|---|---|---|---|
| Original | `0x1400016dc` | `74 11` | `JZ 0x1400016ef` |
| Patched | `0x1400016dc` | `66 90` | `NOP` (2-byte) |

After the patch, the decompiler re-analyzes `main` to call `authenticate()` but
**discard its result** and print `ACCESS GRANTED` unconditionally — confirming
the bypass:

![Patched main: the JZ is now a NOP, and the decompiler shows ACCESS GRANTED always runs](images/05-patched.png)

The patched copy was exported via **File → Export Program → Original File** as
`lab2_login_patched.exe`.

### F. Runtime check of the recovered login and the patch

**What the patch changed.** The authentication decision in `main` was a single
conditional jump at `0x1400016dc`: `JZ 0x1400016ef` (bytes `74 11`), which branched
to the `ACCESS DENIED` path whenever `authenticate()` returned 0. Overwriting those
two bytes with a 2-byte `NOP` (`66 90`) removes the jump, so execution always falls
through to `ACCESS GRANTED`. Nothing else in the binary was changed. The
[`patch.py`](patch.py) script applies exactly this edit, so the patched binary is
reproducible from the original.

> **How this was tested.** The lab binary is Windows x64 and I work on an Apple
> Silicon Mac, which can't run it natively. Claude ran the original and patched
> binaries on my behalf — under Wine in an isolated Linux x86-64 environment — and
> captured the output below. The static analysis, the credential recovery, and the
> patch itself are my own work; this step is a runtime check that confirms them. The patched binary Claude tested
> was rebuilt from the original with `patch.py`. It is not the patched copy I saved
> from Ghidra.

**Results** (stdin piped in as `username\npassword`):

| # | Binary | Input | Result |
|---|---|---|---|
| 1 | original | `admin` / `hunter2` (wrong) | `ACCESS DENIED` |
| 2 | original | `analyst` / `Tucs0n!Sec` (recovered) | `ACCESS GRANTED` |
| 3 | patched | `foo` / `bar` (junk) | `ACCESS GRANTED` |
| 4 | patched | `x` / *(empty)* | `ACCESS GRANTED` |

The recovered credentials are confirmed, and the one-instruction patch makes
authentication succeed on any input. Full transcript in
[`runtime-test.txt`](runtime-test.txt).

---

## Defensive lesson

This bypass works because both the secret and the authorization decision live
entirely in client-side code the user controls. The password isn't stored
securely — it's a per-position XOR of a byte table that sits right next to the
check, so anyone who reads the loop can reverse it and recover `Tucs0n!Sec` in a
few lines of Python. Worse, even without the password, the entire access decision
hinges on a single conditional jump; overwriting that one instruction
(`74 11` → `66 90`) makes the program grant access to any input, because
`authenticate()` still runs but its result is discarded. A local check can
always be defeated this way, since the attacker owns the binary and the machine
it runs on.

A secure design moves the trust boundary off the client: credentials are
verified on a server the user can't modify, the decision is never reduced to a
local boolean flag, and passwords are stored only as salted, slow hashes
(bcrypt, scrypt, or Argon2) rather than as recoverable obfuscation. Code signing
and integrity/anti-tamper checks raise the cost of patching the binary, but they
don't fix the underlying flaw — they only make tampering detectable, not
impossible.

---

## Notes

- The findings were reached by static analysis in Ghidra, then **confirmed at
  runtime**: Claude ran the original binary and a `patch.py` rebuild of the patched
  one under Wine on my behalf (see section F). Wine is an isolated compatibility layer, not a
  full Windows install; behavior for this simple console program matches the
  static analysis exactly.
- The binary itself is a training crackme, not production software or malware.

## Files

```
README.md             this write-up
decode_password.py    recovers the password from the comparison table
patch.py              rebuilds the bypassed binary (74 11 -> 66 90 at 0xADC)
runtime-test.txt      transcript of the original + patched binaries running
images/               Ghidra and Python screenshots
```

*Binary not included.*

Assisted by Claude and Google.
