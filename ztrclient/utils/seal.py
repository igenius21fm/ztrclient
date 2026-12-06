"""Authenticated encryption between a client and the exit hop of its route (format "s1").

One session secret reaches the exit hop inside the destination field, which only the exit hop can
read. Every connection derives its own keys from that secret and fresh random salts, one key per
direction, and protects the data with ChaCha20-Poly1305. Entry and middle hops carry the records
without reading or changing them.

TCP, client to exit: each frame carries one record. The first frame of a connection starts with the
client's salt.

TCP, exit to client: a byte stream. It starts with the exit's salt, followed by records of the form
[2-byte length][ciphertext][16-byte tag]. A record with no data marks the end of the stream, so a
stream cut short is reported instead of being taken as complete.

UDP, both directions: every datagram stands alone, as [sender's salt][8-byte number][ciphertext]
[16-byte tag], so loss and reordering do no harm. The receiver accepts each number once.

The same module is used by the client and by the hop.
"""
import itertools
import os
import time

from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

try:  # OpenSSL's ChaCha20-Poly1305 is several times faster; pycryptodome produces the same bytes without it
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
except ImportError:
    ChaCha20Poly1305 = None

FORMAT = "s1"              # the "seal" value of a destination that asks for this encryption
FLAG = b"s"                # frame flag for client-to-exit records
MIN_SECRET_CHARS = 43      # 256 random bits in URL-safe base64
SALT_SIZE = 16
TAG_SIZE = 16
LENGTH_SIZE = 2
MAX_RECORD = 16 * 1024     # data bytes per record; the receiver holds one whole record before using it
SALT_MEMORY_MARGIN = 900   # how long past a session's lifetime its used salts are still remembered
LONGEST_SESSION = 7 * 86400
NUMBER_SIZE = 8            # UDP: the datagram's number, sent with it
DATAGRAM_OVERHEAD = SALT_SIZE + NUMBER_SIZE + TAG_SIZE
WINDOW = 2048              # UDP: how far behind the newest datagram a late one is still accepted


class SealError(Exception):
    """A record that is malformed, altered, out of order or made with another key."""


class _Key:
    """The key of one direction. The number is the nonce: a sender must never use one twice."""

    def __init__(self, secret: str, salt: bytes, label: bytes):
        self._key = HKDF(secret.encode("ascii"), 32, salt, SHA256, context=label)
        self._fast = ChaCha20Poly1305(self._key) if ChaCha20Poly1305 else None

    def seal_at(self, number: int, data: bytes, associated: bytes = b"") -> bytes:
        nonce = number.to_bytes(12, "big")
        if self._fast:
            return self._fast.encrypt(nonce, data, associated)
        cipher = ChaCha20_Poly1305.new(key=self._key, nonce=nonce)
        cipher.update(associated)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return ciphertext + tag

    def open_at(self, number: int, record: bytes, associated: bytes = b"") -> bytes:
        if len(record) < TAG_SIZE:
            raise SealError("record is too short")
        nonce = number.to_bytes(12, "big")
        try:
            if self._fast:
                return self._fast.decrypt(nonce, record, associated)
            cipher = ChaCha20_Poly1305.new(key=self._key, nonce=nonce)
            cipher.update(associated)
            return cipher.decrypt_and_verify(record[:-TAG_SIZE], record[-TAG_SIZE:])
        except ValueError:
            raise SealError("record failed authentication") from None
        except Exception as e:
            if ChaCha20Poly1305 and isinstance(e, InvalidTag):
                raise SealError("record failed authentication") from None
            raise


class _Direction(_Key):
    """The key of one direction of a TCP stream: records are numbered in the order they go, which fixes
    that order."""

    def __init__(self, secret: str, salt: bytes, label: bytes):
        super().__init__(secret, salt, label)
        self._count = 0

    def _next(self) -> int:
        number = self._count
        self._count += 1
        return number

    def seal(self, data: bytes, associated: bytes = b"") -> bytes:
        return self.seal_at(self._next(), data, associated)

    def open(self, record: bytes, associated: bytes = b"") -> bytes:
        return self.open_at(self._next(), record, associated)


def _pieces(data: bytes):
    return [data[i:i + MAX_RECORD] for i in range(0, len(data), MAX_RECORD)]


class ClientSeal:
    """The client's side of one connection."""

    def __init__(self, secret: str):
        self._secret = secret
        self._salt = os.urandom(SALT_SIZE)
        self._up = _Direction(secret, self._salt, b"ztr-seal-s1 client-to-exit")
        self._down = None
        self._buffer = bytearray()
        self._salt_sent = False
        self.ended = False

    def upload_payloads(self, data: bytes) -> list:
        """The frame payloads that carry data. Empty data still gives one payload, which lets a
        connection start before the client has anything to say."""
        payloads = [self._up.seal(piece) for piece in (_pieces(data) or [b""])]
        if not self._salt_sent:
            payloads[0] = self._salt + payloads[0]
            self._salt_sent = True
        return payloads

    def feed(self, received: bytes) -> bytes:
        """Takes bytes as they arrive and returns the data of every record now complete."""
        buffer = self._buffer
        buffer.extend(received)
        if self._down is None:
            if len(buffer) < SALT_SIZE:
                return b""
            self._down = _Direction(self._secret, self._salt + bytes(buffer[:SALT_SIZE]),
                                    b"ztr-seal-s1 exit-to-client")
            del buffer[:SALT_SIZE]
        out = []
        while not self.ended and len(buffer) >= LENGTH_SIZE:
            length = int.from_bytes(buffer[:LENGTH_SIZE], "big")
            if not TAG_SIZE <= length <= MAX_RECORD + TAG_SIZE:
                raise SealError("record length is out of range")
            end = LENGTH_SIZE + length
            if len(buffer) < end:
                break
            data = self._down.open(bytes(buffer[LENGTH_SIZE:end]), bytes(buffer[:LENGTH_SIZE]))
            del buffer[:end]
            if data:
                out.append(data)
            else:
                self.ended = True
        return b"".join(out)


class ExitSeal:
    """The exit hop's side of one connection, set up from the first frame's payload."""

    def __init__(self, secret: str, first_payload: bytes):
        if len(first_payload) < SALT_SIZE + TAG_SIZE:
            raise SealError("first frame is too short")
        client_salt = first_payload[:SALT_SIZE]
        self.client_salt = client_salt
        self.first_record = first_payload[SALT_SIZE:]
        self._up = _Direction(secret, client_salt, b"ztr-seal-s1 client-to-exit")
        exit_salt = os.urandom(SALT_SIZE)
        self._down = _Direction(secret, client_salt + exit_salt, b"ztr-seal-s1 exit-to-client")
        self._prefix = exit_salt

    def open_upload(self, record: bytes) -> bytes:
        return self._up.open(record)

    def _record(self, data: bytes) -> bytes:
        length = (len(data) + TAG_SIZE).to_bytes(LENGTH_SIZE, "big")
        return length + self._down.seal(data, length)

    def _with_prefix(self, records: bytes) -> bytes:
        prefix, self._prefix = self._prefix, b""
        return prefix + records

    def reply(self, data: bytes) -> bytes:
        return self._with_prefix(b"".join(self._record(piece) for piece in _pieces(data)))

    def reply_end(self) -> bytes:
        return self._with_prefix(self._record(b""))


class SeenSalts:
    """The client salts already used, by session. The exit hop records one for each connection and
    refuses a repeat, so a recorded connection cannot be sent to the destination a second time. Held in
    memory only, and dropped after the session has ended."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._sessions = {}    # secret -> (forget after, salts)
        self._next_sweep = 0.0

    def first_time(self, secret: str, salt: bytes, lifetime: int) -> bool:
        now = self._clock()
        if now >= self._next_sweep:
            self._sessions = {key: value for key, value in self._sessions.items() if value[0] > now}
            self._next_sweep = now + 60
        until, salts = self._sessions.get(secret, (0.0, set()))
        if salt in salts:
            return False
        salts.add(salt)
        lifetime = min(lifetime if lifetime and lifetime > 0 else 86400, LONGEST_SESSION)
        self._sessions[secret] = (max(until, now + lifetime + SALT_MEMORY_MARGIN), salts)
        return True


# ---- UDP ----

_UP = b"ztr-seal-s1 udp client-to-exit"
_DOWN = b"ztr-seal-s1 udp exit-to-client"


def _split(datagram: bytes):
    """(sender's salt, number, record) of a datagram."""
    if len(datagram) < DATAGRAM_OVERHEAD:
        raise SealError("datagram is too short")
    head = SALT_SIZE + NUMBER_SIZE
    return bytes(datagram[:SALT_SIZE]), int.from_bytes(datagram[SALT_SIZE:head], "big"), bytes(datagram[head:])


def _datagram(salt: bytes, number: int, key: _Key, data: bytes) -> bytes:
    return salt + number.to_bytes(NUMBER_SIZE, "big") + key.seal_at(number, data)


class ReplayWindow:
    """Which datagram numbers have been accepted: the highest, and which of the WINDOW before it."""

    def __init__(self):
        self._highest = -1
        self._mask = 0

    def accept(self, number: int) -> bool:
        """True the first time a number is offered, unless it is too far behind to tell."""
        if number > self._highest:
            ahead = number - self._highest
            self._mask = ((self._mask << ahead) | 1) & ((1 << WINDOW) - 1) if ahead < WINDOW else 1
            self._highest = number
            return True
        behind = self._highest - number
        if behind >= WINDOW or (self._mask >> behind) & 1:
            return False
        self._mask |= 1 << behind
        return True


class ClientDatagrams:
    """The client's side of one UDP socket."""

    def __init__(self, secret: str):
        self._secret = secret
        self._salt = os.urandom(SALT_SIZE)
        self._up = _Key(secret, self._salt, _UP)
        self._numbers = itertools.count()    # next() is atomic: two senders never get the same number
        self._replies = {}                   # exit salt -> (key, ReplayWindow)

    def seal(self, data: bytes) -> bytes:
        return _datagram(self._salt, next(self._numbers), self._up, data)

    def open(self, datagram: bytes) -> bytes:
        exit_salt, number, record = _split(datagram)
        known = self._replies.get(exit_salt)
        key, window = known or (_Key(self._secret, self._salt + exit_salt, _DOWN), ReplayWindow())
        data = key.open_at(number, record)
        if not window.accept(number):    # after authentication, so a forgery cannot move the window
            raise SealError("repeated datagram")
        self._replies[exit_salt] = (key, window)
        return data


class SeenDatagrams:
    """The datagram numbers already accepted from each client salt, by session, so that a recorded
    datagram cannot be sent to the destination a second time, from any address. Held in memory only, and
    dropped after the session has ended."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._windows = {}    # (secret, client salt) -> (forget after, ReplayWindow)
        self._next_sweep = 0.0

    def first_time(self, secret: str, salt: bytes, number: int, lifetime: int) -> bool:
        now = self._clock()
        if now >= self._next_sweep:
            self._windows = {key: value for key, value in self._windows.items() if value[0] > now}
            self._next_sweep = now + 60
        until, window = self._windows.get((secret, salt)) or (0.0, ReplayWindow())
        if not window.accept(number):
            return False
        lifetime = min(lifetime if lifetime and lifetime > 0 else 86400, LONGEST_SESSION)
        self._windows[(secret, salt)] = (max(until, now + lifetime + SALT_MEMORY_MARGIN), window)
        return True


class ExitDatagrams:
    """The exit hop's side of the datagrams from one source address."""

    def __init__(self, secret: str, seen: SeenDatagrams, lifetime: int):
        self._secret, self._seen, self._lifetime = secret, seen, lifetime
        self._salt = os.urandom(SALT_SIZE)
        self._numbers = itertools.count()    # one count for every reply key, so a number is never reused
        self._client_salt = self._up = self._down = None

    def open(self, datagram: bytes) -> bytes:
        client_salt, number, record = _split(datagram)
        up = self._up if client_salt == self._client_salt else _Key(self._secret, client_salt, _UP)
        data = up.open_at(number, record)
        if not self._seen.first_time(self._secret, client_salt, number, self._lifetime):
            raise SealError("repeated datagram")
        if client_salt != self._client_salt:    # a new socket at the same address: answer that one
            self._client_salt, self._up = client_salt, up
            self._down = _Key(self._secret, client_salt + self._salt, _DOWN)
        return data

    def reply(self, data: bytes) -> bytes:
        return _datagram(self._salt, next(self._numbers), self._down, data)
