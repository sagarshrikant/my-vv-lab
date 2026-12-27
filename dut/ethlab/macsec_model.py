"""A compact MACsec (IEEE 802.1AE) model: SecTAG, AES-GCM protection, ICV and replay checks.

MODEL ONLY: it follows the 802.1AE frame layout (GCM-AES-128, SCI present) so that the
verification ideas can be practised, but it has not been tested against a real MACsec
implementation. Key agreement (MKA, 802.1X) is represented only by installing a new
secure association (SA) with a new association number (AN), which is what a key rollover
looks like on the wire.

Frame layout:  DA | SA | 0x88E5 | TCI/AN | SL | PN(4) | SCI(8) | secure data | ICV(16)
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ETH_MACSEC = 0x88E5
SECTAG_LEN = 16
ICV_LEN = 16


class MacsecError(Exception):
    """Base class: the frame must be dropped."""


class NotMacsecError(MacsecError):
    pass


class UnknownSaError(MacsecError):
    pass


class IcvError(MacsecError):
    pass


class ReplayError(MacsecError):
    pass


@dataclass
class TxSa:
    key: bytes
    sci: bytes
    an: int = 0
    next_pn: int = 1


def protect(sa: TxSa, frame: bytes, confidential: bool = True) -> bytes:
    """Protect an Ethernet frame (integrity always, confidentiality optionally)."""
    dst, src, secure = frame[:6], frame[6:12], frame[12:]
    pn, sa.next_pn = sa.next_pn, sa.next_pn + 1
    tci = 0x20 | (0x0C if confidential else 0x00) | (sa.an & 3)   # SC=1, E and C bits, AN
    sl = len(secure) if len(secure) < 48 else 0
    sectag = struct.pack("!HBBI", ETH_MACSEC, tci, sl, pn) + sa.sci
    aad = dst + src + sectag
    nonce = sa.sci + struct.pack("!I", pn)
    aes = AESGCM(sa.key)
    if confidential:
        body = aes.encrypt(nonce, secure, aad)                      # ciphertext || ICV
    else:
        body = secure + aes.encrypt(nonce, b"", aad + secure)       # plaintext || ICV
    return dst + src + sectag + body


class RxChannel:
    """Receive side: one SA per association number, strict replay protection (window 0)."""

    def __init__(self) -> None:
        self._sas: dict[int, list] = {}      # an -> [key, last_pn]

    def install(self, an: int, key: bytes) -> None:
        self._sas[an & 3] = [key, 0]

    def unprotect(self, data: bytes) -> bytes:
        if len(data) < 12 + SECTAG_LEN + ICV_LEN or data[12:14] != struct.pack("!H", ETH_MACSEC):
            raise NotMacsecError("not a MACsec frame")
        dst, src = data[:6], data[6:12]
        _etype, tci, _sl, pn = struct.unpack("!HBBI", data[12:20])
        sci, body = data[20:28], data[28:]
        sa = self._sas.get(tci & 3)
        if sa is None:
            raise UnknownSaError(f"no SA installed for AN {tci & 3}")
        aad = dst + src + data[12:28]
        nonce = sci + struct.pack("!I", pn)
        aes = AESGCM(sa[0])
        try:
            if (tci & 0x0C) == 0x0C:
                secure = aes.decrypt(nonce, body, aad)
            else:
                secure, icv = body[:-ICV_LEN], body[-ICV_LEN:]
                aes.decrypt(nonce, icv, aad + secure)
        except InvalidTag as exc:
            raise IcvError("integrity check failed") from exc
        if pn <= sa[1]:
            raise ReplayError(f"packet number {pn} not newer than {sa[1]}")
        sa[1] = pn
        return dst + src + secure
