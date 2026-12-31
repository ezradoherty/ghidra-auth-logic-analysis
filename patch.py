#!/usr/bin/env python3
"""
patch.py - rebuild the bypassed binary for Ghidra Lab 2.

Applies the documented one-instruction patch that neutralizes the
authentication branch in main():

    file offset 0xADC:  74 11  (JZ 0x1400016ef)  ->  66 90  (NOP, 2-byte)

With the JZ removed, execution always falls through to the ACCESS GRANTED
path regardless of the credentials entered.

Usage:  python3 patch.py            # reads lab2_login.exe, writes lab2_login_patched.exe
"""
OFF = 0x0ADC
data = bytearray(open("lab2_login.exe", "rb").read())
print(f"lab2_login.exe          0x{OFF:X} = {data[OFF:OFF+2].hex()}")
assert data[OFF:OFF+2] == bytes([0x74, 0x11]), "unexpected bytes at patch offset"
data[OFF:OFF+2] = bytes([0x66, 0x90])
open("lab2_login_patched.exe", "wb").write(data)
print(f"lab2_login_patched.exe  0x{OFF:X} = {data[OFF:OFF+2].hex()}")
