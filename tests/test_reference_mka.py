import struct
from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import algorithms

def mka_kdf(cak: bytes, label: bytes, ckn: bytes) -> bytes:
    assert len(cak) in (16, 32)
    assert len(label) == 12
    assert 1 <= len(ckn) <= 32

    # First 16 octets of CKN, right-padded with 0x00 if shorter than 16
    context = ckn[:16].ljust(16, b"\x00")
    out_len_bits = len(cak) * 8
    iterations = len(cak) // 16

    derived = bytearray()
    for i in range(1, iterations + 1):
        kdf_in = (
            struct.pack("!B", i)
            + label
            + b"\x00"
            + context
            + struct.pack("!H", out_len_bits)
        )
        c = cmac.CMAC(algorithms.AES(cak))
        c.update(kdf_in)
        derived.extend(c.finalize())

    return bytes(derived)

def fmt_c(name: str, data: bytes) -> str:
    hex_bytes = ", ".join(f"0x{b:02X}" for b in data)
    return f"static const uint8_t {name}[{len(data)}] = {{ {hex_bytes} }};"

cases = [
    ("tc1_short_ckn_128", bytes.fromhex("00112233445566778899AABBCCDDEEFF"), bytes.fromhex("AABBCCDD")),
    ("tc2_exact_ckn_128", bytes.fromhex("00112233445566778899AABBCCDDEEFF"), bytes.fromhex("0102030405060708090A0B0C0D0E0F10")),
    ("tc3_long_ckn_128",  bytes.fromhex("00112233445566778899AABBCCDDEEFF"), bytes.fromhex("0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20")),
    ("tc4_aes256",        bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"), bytes.fromhex("F0E1D2C3B4A5968778695A4B3C2D1E0F")),
]

for name, cak, ckn in cases:
    kek = mka_kdf(cak, b"IEEE8021 KEK", ckn)
    ick = mka_kdf(cak, b"IEEE8021 ICK", ckn)
    print(f"/* === {name} === */")
    print(fmt_c(f"{name}_cak", cak))
    print(fmt_c(f"{name}_ckn", ckn))
    print(fmt_c(f"{name}_kek", kek))
    print(fmt_c(f"{name}_ick", ick))
    print()

