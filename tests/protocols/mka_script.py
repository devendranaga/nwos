#!/usr/bin/env python3
"""
IEEE 802.1X-2020 (MKA Version 3) Frame Generator.

Generates MKPDUs through the full lifecycle:
  1. Basic Parameter Set only
  2. Two Peers (Potential Peer List)
  3. Live Peer (Live Peer List)
  4. Distributed SAK Parameter Set (with Cipher Suite ID for non-default/XPN)
  5. MACsec SAK Use Parameter Set (+ XPN Parameter Set if XPN cipher suite)
  6. Retire Mode (repeating for a configurable count/interval)

Outputs a Wireshark-compatible PCAP file (and optionally transmits on a Linux raw socket).
"""

import os
import struct
import time
import socket
import argparse
from typing import List, Tuple, Optional

# Optional: real AES-CMAC (ICV) and RFC 3394 AES Key Wrap (Distributed SAK)
try:
    from cryptography.hazmat.primitives import cmac, keywrap
    from cryptography.hazmat.primitives.ciphers import algorithms
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

# IEEE 802.1X-2020 Constants
PAE_GROUP_MAC = bytes.fromhex("0180c2000003")
ETHERTYPE_EAPOL = 0x888E
EAPOL_VERSION = 3
EAPOL_TYPE_MKA = 5
MKA_VERSION_3 = 3
ALGO_AGILITY_DEFAULT = bytes.fromhex("0080c201")  # IEEE 802.1X-2020 default

# Parameter Set Types (IEEE 802.1X-2020 Clause 11.11)
PARAM_LIVE_PEER_LIST = 1
PARAM_POTENTIAL_PEER_LIST = 2
PARAM_SAK_USE = 3
PARAM_DISTRIBUTED_SAK = 4
PARAM_XPN = 8
PARAM_ICV_INDICATOR = 255

# MACsec Cipher Suites (8-octet EUI-64 IDs)
CIPHER_SUITES = {
    "gcm-aes-128": (bytes.fromhex("0080c20001000001"), 16, False),
    "gcm-aes-256": (bytes.fromhex("0080c20001000002"), 32, False),
    "gcm-aes-xpn-128": (bytes.fromhex("0080c20001000003"), 16, True),
    "gcm-aes-xpn-256": (bytes.fromhex("0080c20001000004"), 32, True),
}


def pad_to_4(data: bytes) -> bytes:
    """Pad byte string with 0x00 to a 4-octet boundary."""
    rem = len(data) % 4
    return data if rem == 0 else data + (b"\x00" * (4 - rem))


def compute_icv(ick: bytes, data_to_authenticate: bytes) -> bytes:
    """Compute 16-byte AES-CMAC ICV over EAPOL header + MKPDU body (+ ICV Indicator header)."""
    if HAS_CRYPTO:
        c = cmac.CMAC(algorithms.AES(ick))
        c.update(data_to_authenticate)
        return c.finalize()
    return bytes([0xAA] * 16)


def wrap_sak(kek: bytes, sak: bytes) -> bytes:
    """Wrap 16-byte or 32-byte SAK using RFC 3394 AES Key Wrap (produces len(sak) + 8 bytes)."""
    if HAS_CRYPTO:
        return keywrap.aes_key_wrap(kek, sak)
    return (b"\xA6" * 8) + sak


class MKAv3Builder:
    def __init__(
        self,
        src_mac: bytes,
        port_id: int,
        ckn: bytes,
        ick: bytes,
        kek: bytes,
        cipher_suite: str = "gcm-aes-xpn-128",
        include_icv_indicator: bool = True,
        key_server_priority: int = 16,
        is_key_server: bool = True,
        macsec_desired: bool = True,
        macsec_capability: int = 2,  # Integrity + confidentiality without offset
    ):
        self.src_mac = src_mac
        self.sci = src_mac + struct.pack("!H", port_id)
        self.ckn = ckn
        self.ick = ick
        self.kek = kek
        self.cipher_name = cipher_suite
        self.cipher_id, self.sak_len, self.is_xpn = CIPHER_SUITES[cipher_suite]
        self.include_icv_indicator = include_icv_indicator

        self.ks_priority = key_server_priority
        self.is_key_server = is_key_server
        self.macsec_desired = macsec_desired
        self.macsec_capability = macsec_capability

        self.actor_mi = os.urandom(12)
        self.actor_mn = 0

    def build_basic_param_set(self, macsec_desired_override: Optional[bool] = None) -> bytes:
        """
        Basic Parameter Set (IEEE 802.1X-2020 Clause 11.11.1):
          - Version = 3 (1B), Key Server Priority (1B)
          - KS (1b) | Desired (1b) | Cap (2b) | BodyLen (12b)
          - SCI (8B), Actor MI (12B), Actor MN (4B), Algo Agility (4B), CKN (padded to 4B)
        """
        self.actor_mn += 1
        desired = self.macsec_desired if macsec_desired_override is None else macsec_desired_override

        body = (
            self.sci
            + self.actor_mi
            + struct.pack("!I", self.actor_mn)
            + ALGO_AGILITY_DEFAULT
            + self.ckn
        )
        body_len = len(body)
        padded_body = pad_to_4(body)

        flags_and_len = (
            ((1 if self.is_key_server else 0) << 15)
            | ((1 if desired else 0) << 14)
            | ((self.macsec_capability & 0x03) << 12)
            | (body_len & 0x0FFF)
        )
        header = struct.pack("!BBH", MKA_VERSION_3, self.ks_priority, flags_and_len)
        return header + padded_body

    @staticmethod
    def build_peer_list(param_type: int, peers: List[Tuple[bytes, int]]) -> Tuple[int, bytes]:
        """
        Live (Type 1) or Potential (Type 2) Peer List.
        peers: list of (12-byte MI, 4-byte MN) tuples.
        """
        body = b"".join(mi + struct.pack("!I", mn) for mi, mn in peers)
        header = struct.pack("!BBH", param_type, 0x00, len(body) & 0x0FFF)
        return (param_type, header + body)

    def build_distributed_sak(
        self,
        sak: bytes,
        dan: int = 0,
        conf_offset: int = 0,
        key_number: int = 1,
    ) -> Tuple[int, bytes]:
        """
        Distributed SAK Parameter Set (Type 4) for MKA v3:
          - Default GCM-AES-128: KN (4B) + Wrapped 128-bit SAK (24B) = 28 bytes.
          - Non-default / XPN:   KN (4B) + Cipher Suite ID (8B) + Wrapped SAK (24B or 40B).
        """
        if len(sak) != self.sak_len:
            raise ValueError(f"Cipher {self.cipher_name} requires {self.sak_len}-byte SAK, got {len(sak)}")

        wrapped = wrap_sak(self.kek, sak)
        if self.cipher_name == "gcm-aes-128":
            body = struct.pack("!I", key_number) + wrapped
        else:
            body = struct.pack("!I", key_number) + self.cipher_id + wrapped

        flags = ((dan & 0x03) << 6) | ((conf_offset & 0x03) << 4)
        header = struct.pack("!BBH", PARAM_DISTRIBUTED_SAK, flags, len(body) & 0x0FFF)
        return (PARAM_DISTRIBUTED_SAK, header + body)

    @staticmethod
    def build_sak_use(
        lan: int = 0,
        ltx: int = 0,
        lrx: int = 0,
        oan: int = 0,
        otx: int = 0,
        orx: int = 0,
        ptx: int = 0,
        prx: int = 0,
        delay_protect: int = 0,
        latest_mi: bytes = b"\x00" * 12,
        latest_kn: int = 0,
        latest_lpn: int = 1,
        old_mi: bytes = b"\x00" * 12,
        old_kn: int = 0,
        old_lpn: int = 1,
        empty_body: bool = False,
    ) -> Tuple[int, bytes]:
        """MACsec SAK Use Parameter Set (Type 3)."""
        byte2 = (
            ((lan & 0x03) << 6)
            | ((ltx & 0x01) << 5)
            | ((lrx & 0x01) << 4)
            | ((oan & 0x03) << 2)
            | ((otx & 0x01) << 1)
            | (orx & 0x01)
        )
        body = (
            b""
            if empty_body
            else (
                latest_mi
                + struct.pack("!II", latest_kn, latest_lpn)
                + old_mi
                + struct.pack("!II", old_kn, old_lpn)
            )
        )
        byte3_and_4 = (
            ((ptx & 0x01) << 15)
            | ((prx & 0x01) << 14)
            | ((delay_protect & 0x01) << 12)
            | (len(body) & 0x0FFF)
        )
        header = struct.pack("!BBH", PARAM_SAK_USE, byte2, byte3_and_4)
        return (PARAM_SAK_USE, header + body)

    @staticmethod
    def build_xpn_param_set(
        suspension_time: int = 0,
        latest_lpn_hi: int = 0,
        old_lpn_hi: int = 0,
    ) -> Tuple[int, bytes]:
        """
        XPN Parameter Set (Type 8, IEEE 802.1X-2020 Clause 11.11.4):
          - Octet 1: Type (8)
          - Octet 2: Suspension Time (0-255)
          - Octets 3-4: Body Length (8)
          - Body: Latest Lowest Acceptable PN upper 32 bits (4B) + Old upper 32 bits (4B)
        """
        body = struct.pack("!II", latest_lpn_hi, old_lpn_hi)
        header = struct.pack("!BBH", PARAM_XPN, suspension_time & 0xFF, len(body) & 0x0FFF)
        return (PARAM_XPN, header + body)

    def build_ethernet_frame(
        self,
        basic_param_set: bytes,
        optional_param_sets: List[Tuple[int, bytes]],
    ) -> bytes:
        """
        Assemble Ethernet II + EAPOL-MKA v3 frame.
        Enforces IEEE 802.1X-2020 ascending Parameter Set Type ordering and
        appends ICV Indicator (Type 255) + 16-byte ICV.
        """
        # Enforce ascending Parameter Set Type order (Clause 11.11)
        ordered_params = sorted(optional_param_sets, key=lambda item: item[0])
        mkpdu_body = basic_param_set + b"".join(raw for _, raw in ordered_params)

        icv_len = 16
        icv_indicator_hdr = (
            struct.pack("!BBH", PARAM_ICV_INDICATOR, 0x00, icv_len & 0x0FFF)
            if self.include_icv_indicator
            else b""
        )

        # EAPOL Body Length covers all parameter sets + ICV Indicator header + ICV
        eapol_body_len = len(mkpdu_body) + len(icv_indicator_hdr) + icv_len
        eapol_hdr = struct.pack("!BBH", EAPOL_VERSION, EAPOL_TYPE_MKA, eapol_body_len)

        eapol_no_icv = eapol_hdr + mkpdu_body + icv_indicator_hdr
        icv = compute_icv(self.ick, eapol_no_icv)

        eth_hdr = PAE_GROUP_MAC + self.src_mac + struct.pack("!H", ETHERTYPE_EAPOL)
        return eth_hdr + eapol_no_icv + icv


class PcapWriter:
    """Minimal pure-Python PCAP writer (Link-Layer Type 1 = Ethernet)."""

    def __init__(self, filename: str):
        self.f = open(filename, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

    def write_packet(self, frame: bytes, timestamp: Optional[float] = None):
        ts = time.time() if timestamp is None else timestamp
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)
        self.f.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
        self.f.write(frame)

    def close(self):
        self.f.close()


def main():
    parser = argparse.ArgumentParser(description="Generate MKA v3 (IEEE 802.1X-2020) lifecycle frames.")
    parser.add_argument("--pcap", default="mka_v3_lifecycle.pcap", help="Output PCAP file path")
    parser.add_argument("--iface", default=None, help="Optional Linux interface to transmit frames on")
    parser.add_argument(
        "--cipher",
        choices=list(CIPHER_SUITES.keys()),
        default="gcm-aes-xpn-128",
        help="MACsec cipher suite (default: gcm-aes-xpn-128)",
    )
    parser.add_argument(
        "--no-icv-indicator",
        action="store_true",
        help="Omit Type 255 ICV Indicator header (for 16-byte ICV legacy compatibility)",
    )
    parser.add_argument("--retire-count", type=int, default=5, help="Number of Retire Mode frames to send")
    parser.add_argument("--interval", type=float, default=2.0, help="Seconds between Retire Mode frames")
    args = parser.parse_args()

    # Static test keys (128-bit ICK/KEK; 128-bit or 256-bit SAK depending on cipher)
    src_mac = bytes.fromhex("001122334455")
    ckn = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    ick = bytes.fromhex("11111111111111111111111111111111")
    kek = bytes.fromhex("22222222222222222222222222222222")
    sak_len = CIPHER_SUITES[args.cipher][1]
    sak = bytes([0x33] * sak_len)

    peer1_mi, peer1_mn = bytes.fromhex("a1" * 12), 1
    peer2_mi, peer2_mn = bytes.fromhex("b2" * 12), 1

    mka = MKAv3Builder(
        src_mac=src_mac,
        port_id=1,
        ckn=ckn,
        ick=ick,
        kek=kek,
        cipher_suite=args.cipher,
        include_icv_indicator=not args.no_icv_indicator,
    )
    pcap = PcapWriter(args.pcap)

    raw_sock = None
    if args.iface:
        raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        raw_sock.bind((args.iface, 0))

    def emit(stage_name: str, basic: bytes, params: List[Tuple[int, bytes]]):
        frame = mka.build_ethernet_frame(basic, params)
        pcap.write_packet(frame)
        if raw_sock:
            raw_sock.send(frame)
        print(f"[MN={mka.actor_mn:02d}] {stage_name} ({len(frame)} bytes)")

    print(
        f"MKA v3 | Cipher: {args.cipher} | ICV Indicator: {mka.include_icv_indicator} | "
        f"Crypto: {'cryptography' if HAS_CRYPTO else 'fallback'}"
    )

    # 1. Basic Parameter Set only
    emit(
        "Stage 1: Basic Parameter Set only",
        mka.build_basic_param_set(),
        [],
    )

    # 2. Two Peers (Potential Peer List)
    emit(
        "Stage 2: Basic + Two Potential Peers",
        mka.build_basic_param_set(),
        [mka.build_peer_list(PARAM_POTENTIAL_PEER_LIST, [(peer1_mi, peer1_mn), (peer2_mi, peer2_mn)])],
    )

    # 3. Live Peer
    peer1_mn += 1
    emit(
        "Stage 3: Basic + Live Peer",
        mka.build_basic_param_set(),
        [mka.build_peer_list(PARAM_LIVE_PEER_LIST, [(peer1_mi, peer1_mn)])],
    )

    # 4. Distributed SAK Parameter Set
    peer1_mn += 1
    emit(
        f"Stage 4: Basic + Live Peer + Distributed SAK ({args.cipher}, AN=0, KN=1)",
        mka.build_basic_param_set(),
        [
            mka.build_peer_list(PARAM_LIVE_PEER_LIST, [(peer1_mi, peer1_mn)]),
            mka.build_distributed_sak(sak=sak, dan=0, conf_offset=0, key_number=1),
        ],
    )

    # 5. SAK Use Parameter Set (+ XPN Parameter Set if XPN cipher suite is active)
    peer1_mn += 1
    stage5_params = [
        mka.build_peer_list(PARAM_LIVE_PEER_LIST, [(peer1_mi, peer1_mn)]),
        mka.build_sak_use(
            lan=0, ltx=1, lrx=1,
            latest_mi=mka.actor_mi, latest_kn=1, latest_lpn=1,
        ),
    ]
    if mka.is_xpn:
        stage5_params.append(mka.build_xpn_param_set(suspension_time=0, latest_lpn_hi=0, old_lpn_hi=0))

    emit(
        "Stage 5: Basic + Live Peer + SAK Use" + (" + XPN" if mka.is_xpn else ""),
        mka.build_basic_param_set(),
        stage5_params,
    )

    # 6. Retire Mode (repeats for retire_count at interval seconds)
    for i in range(1, args.retire_count + 1):
        peer1_mn += 1
        emit(
            f"Stage 6: Retire Mode ({i}/{args.retire_count}) - SAK Retired, Plain TX/RX",
            mka.build_basic_param_set(macsec_desired_override=False),
            [
                mka.build_peer_list(PARAM_LIVE_PEER_LIST, [(peer1_mi, peer1_mn)]),
                mka.build_sak_use(
                    lan=0, ltx=0, lrx=0,
                    oan=0, otx=0, orx=0,
                    ptx=1, prx=1,
                    empty_body=True,
                ),
            ],
        )
        if i < args.retire_count:
            time.sleep(args.interval)

    pcap.close()
    if raw_sock:
        raw_sock.close()
    print(f"Done. Wrote {mka.actor_mn} MKA v3 frames to {args.pcap}")


if __name__ == "__main__":
    main()

