#!/usr/bin/env python3
"""
decode_password.py  -  Ghidra Lab 2 (Authentication Logic Analysis)

Recovers the valid password for lab2_login.exe from the comparison table
found in check_pass().

check_pass() logic (from the Ghidra decompiler):
    strlen(pass) must equal 10
    for i in 0..9:
        (pass[i] ^ (0x5A + i)) must equal pass_table[i]

The key is per-position (0x5A + i), so reversing it recovers the password:
    pass[i] = pass_table[i] ^ (0x5A + i)

pass_table lives at DAT_140009000:  0e 2e 3f 2e 6e 31 41 32 07 00
"""

# 10-byte comparison table read from DAT_140009000 in Ghidra
table = bytes([0x0e, 0x2e, 0x3f, 0x2e, 0x6e, 0x31, 0x41, 0x32, 0x07, 0x00])

password = "".join(chr(b ^ (0x5A + i)) for i, b in enumerate(table))
print(password)   # -> Tucs0n!Sec
