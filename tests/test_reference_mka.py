import struct
from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import algorithms

def mka_kdf(cak: bytes, label: bytes, ckn: bytes) -> bytes:
    ctx = ckn[:16].ljust(16, b"\x00")
    out_bits = len(cak) * 8
    out = bytearray()
    for i in range(1, (len(cak) // 16) + 1):
        kdf_in = (
            struct.pack("!B", i)
            + label
            + b"\x00"
            + ctx
            + struct.pack("!H", out_bits)
        )
        c = cmac.CMAC(algorithms.AES(cak))
        c.update(kdf_in)
        out.extend(c.finalize())
    return bytes(out)

def build_mkpdu_frame(ckn: bytes, include_icv_indicator: bool) -> bytes:
    # Ethernet Header (14 bytes)
    da = bytes.fromhex("0180C2000003")       # PAE group address
    sa = bytes.fromhex("020000000001")       # Actor MAC
    ethertype = b"\x88\x8E"                  # EAPOL

    # Basic Parameter Set: 4-byte hdr + 28-byte fixed fields + 4-byte-padded CKN
    body_len = 28 + len(ckn)                 # Unpadded length per 802.1X-2020
    padded_ckn = ckn + b"\x00" * ((4 - (len(ckn) % 4)) % 4)

    bps_hdr = struct.pack(
        "!BBBB",
        0x03,                                # MKA Version 3
        0x10,                                # Key Server Priority
        0xE0 | ((body_len >> 8) & 0x0F),     # KS=1, Desired=1, Cap=2, Len[11:8]
        body_len & 0xFF,                     # Len[7:0]
    )
    sci = sa + struct.pack("!H", 1)          # Actor SCI
    mi  = bytes.fromhex("112233445566778899AABBCC")
    mn  = struct.pack("!I", 1)               # Message Number
    agility = bytes.fromhex("0080C201")      # IEEE 802.1 default agility

    mkpdu_params = bps_hdr + sci + mi + mn + agility + padded_ckn
    if include_icv_indicator:
        mkpdu_params += bytes.fromhex("FF000010")  # Type=255, Len=16

    # EAPOL Header (4 bytes): body length includes the 16-byte ICV
    eapol_hdr = struct.pack("!BBH", 0x03, 0x05, len(mkpdu_params) + 16)
    return da + sa + ethertype + eapol_hdr + mkpdu_params

def compute_icv(ick: bytes, frame_no_icv: bytes) -> bytes:
    c = cmac.CMAC(algorithms.AES(ick))
    c.update(frame_no_icv)
    return c.finalize()

def fmt_c(name: str, data: bytes) -> str:
    hex_str = ", ".join(f"0x{b:02X}" for b in data)
    return f"static const uint8_t {name}[{len(data)}] = {{ {hex_str} }};"

cases = [
    ("tc1_short_ckn_128", bytes.fromhex("00112233445566778899AABBCCDDEEFF"), bytes.fromhex("AABBCCDD"), False),
    ("tc2_exact_ckn_128", bytes.fromhex("00112233445566778899AABBCCDDEEFF"), bytes.fromhex("0102030405060708090A0B0C0D0E0F10"), False),
    ("tc3_long_ckn_128",  bytes.fromhex("00112233445566778899AABBCCDDEEFF"), bytes.fromhex("0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20"), False),
    ("tc4_aes256",        bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"), bytes.fromhex("F0E1D2C3B4A5968778695A4B3C2D1E0F"), True),
]

print("#pragma once\n#include <stdint.h>\n")
for name, cak, ckn, ind in cases:
    kek = mka_kdf(cak, b"IEEE8021 KEK", ckn)
    ick = mka_kdf(cak, b"IEEE8021 ICK", ckn)
    frame = build_mkpdu_frame(ckn, ind)
    icv = compute_icv(ick, frame)

    print(f"/* === {name} (CKN={len(ckn)}B, Frame={len(frame)}B, Indicator={ind}) === */")
    print(fmt_c(f"{name}_cak", cak))
    print(fmt_c(f"{name}_ckn", ckn))
    print(fmt_c(f"{name}_kek", kek))
    print(fmt_c(f"{name}_ick", ick))
    print(fmt_c(f"{name}_frame", frame))
    print(fmt_c(f"{name}_icv", icv))
    print()

