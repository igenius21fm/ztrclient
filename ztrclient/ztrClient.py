from utils import seal
from utils.crypt_bot import CryptBot
import socket
import sys
import hashlib
import secrets
import time
import json
import random
import string
import os
import re
import struct
import base64
from pathlib import Path
import sqlite3
import logging
import threading
import weakref

def sha256(msg: str):
    return hashlib.sha256(msg.encode()).hexdigest()


# An account's secret key is 64 hex characters (what registration and "Regenerate
# secret key" show once). Anything else in a .ztr file — the shipped
# "<your secret_key>" placeholder above all — is not a key.
_SECRET_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def is_secret_key(value) -> bool:
    return isinstance(value, str) and _SECRET_KEY_RE.match(value.strip()) is not None


def write_file_atomically(path: str, content: str) -> None:
    """Writes `content` to `path` via a temp file + os.replace, so a
    concurrent reader sees the old file or the new one, never an empty or
    half-written one; skips the write if the file already has this content.
    get_chain() rewrites every hop's key file on each RelayClient, while
    another request may be reading one of them."""
    try:
        with open(path, "r") as f:
            if f.read() == content:
                return
    except OSError:
        pass  # missing or unreadable — write it below

    tmp_path = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"  # unique per writer
    try:
        with open(tmp_path, "w") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def create_file_once(path: str, content: str) -> None:
    """Creates `path` with `content` only if it doesn't exist yet. The file
    appears complete or not at all, and when several processes race the
    first one wins and the rest leave it alone, so everyone reads the same
    content."""
    tmp_path = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with open(tmp_path, "w") as f:
            f.write(content)
        try:
            os.link(tmp_path, path)  # atomic, and fails if path already exists
        except FileExistsError:
            pass
        except OSError:  # a filesystem without hard links
            if not os.path.exists(path):
                os.replace(tmp_path, path)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


class ZTRClientError(Exception):
    """Base class for every exception ztrClient.py raises on purpose."""


class ConfigError(ZTRClientError):
    """The .ztr config file is missing, unreadable, or malformed."""


class ConfigNotFoundError(ConfigError):
    """No .ztr file at the expected routes/ path."""


class ConfigParseError(ConfigError):
    """The .ztr file exists but isn't valid JSON."""


class ConfigFieldError(ConfigError):
    """The .ztr file is valid JSON but is missing a field this client needs."""


class CryptoError(ZTRClientError):
    """Key generation, encryption, decryption, or signature verification failed."""


class TunnelError(ZTRClientError):
    """Base class for anything that goes wrong authorizing or using a tunnel."""


class NetworkError(TunnelError):
    """Couldn't reach a hop, or lost the connection to one, over the network."""


class StaleTunnelError(NetworkError):
    """The entry hop dropped the very first reply without a single byte, on a tunnel that came from the local
    cache. That is what a saved authorization looks like once the hops no longer recognise it — most often because
    this computer's public address changed (the hop files each route under a hash of the client's address). The
    cached authorization has already been forgotten, so the next set_tunnel() makes a fresh one; call_with_recovery()
    does that and tries again for you."""


class ProtocolError(TunnelError):
    """A hop responded, but the response wasn't decryptable, verifiable, or valid JSON."""


class StreamCutError(TunnelError, ConnectionError):
    """An encrypted connection closed before the exit hop marked the stream complete."""


class StreamRejectedError(CryptoError, ConnectionError):
    """Data on an encrypted connection failed authentication."""


EXIT_ENCRYPTION_UNSUPPORTED = "the exit hop of this route does not support encryption yet"
# How an exit hop without the support answers an authorization that asks for it.
_BAD_DESTINATION = "ERROR:EXIT_HOP BAD FINAL DESTINATION SETUP"


class CacheError(ZTRClientError):
    """The local SQLite tunnel cache failed to read or write."""


class RelayConfig:
    def __init__(self, config_file = None):
        self.SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
        self.config_path = f"{self.SCRIPT_DIR}/routes/{config_file}"
        self._secret_key = None  # resolved on first use, see secret_key below
        self.config = self._load_config()
        self.PUB_PATH = f"{self.SCRIPT_DIR}/{self.settings("pub_path_dir")}"
        self.LOG_PATH = f"{self.SCRIPT_DIR}/logs"
        self._prepare()
        
        # logging.getLogger(__name__) returns the SAME object across every
        # RelayConfig/RelayClient instance in this process — only attach a
        # handler once, or each new instance piles on another FileHandler
        # and every line gets logged once per instance alive.
        self.logger = logging.getLogger(__name__)
        self.logger.setLevel(logging.INFO)
        if not self.logger.handlers:
            formatter = logging.Formatter(
                "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
            )
            try:
                file_handler = logging.FileHandler(f"{self.LOG_PATH}/ztrclient.log")
                file_handler.setFormatter(formatter)
                self.logger.addHandler(file_handler)
            except OSError:
                # Logging should never be the reason the tunnel itself fails —
                # fall back to stderr if the log file can't be opened.
                stream_handler = logging.StreamHandler()
                stream_handler.setFormatter(formatter)
                self.logger.addHandler(stream_handler)
                self.logger.warning(
                    f"couldn't open {self.LOG_PATH}/ztrclient.log for writing — logging to stderr instead"
                )

        # propagate=False keeps this out of ztrclient.log's handler too —
        # it's meant to be its own separate file.
        self.ra_error_logger = logging.getLogger(f"{__name__}.ra_error")
        self.ra_error_logger.setLevel(logging.ERROR)
        self.ra_error_logger.propagate = False
        if not self.ra_error_logger.handlers:
            ra_error_formatter = logging.Formatter(
                "%(asctime)s - %(levelname)s - %(message)s"
            )
            try:
                ra_error_handler = logging.FileHandler(f"{self.LOG_PATH}/ztrclient_ra-error.log")
                ra_error_handler.setFormatter(ra_error_formatter)
                self.ra_error_logger.addHandler(ra_error_handler)
            except OSError:
                stream_handler = logging.StreamHandler()
                stream_handler.setFormatter(ra_error_formatter)
                self.ra_error_logger.addHandler(stream_handler)
                self.logger.warning(
                    f"couldn't open {self.LOG_PATH}/ztrclient_ra-error.log for writing — logging to stderr instead"
                )

    def _load_config(self):
        try:
            with open(self.config_path, "r") as f:
                content = f.read()
        except FileNotFoundError as e:
            raise ConfigNotFoundError(
                f"no .ztr config at {self.config_path} — place it in routes/ next to ztrClient.py"
            ) from e
        except OSError as e:
            raise ConfigError(f"couldn't read {self.config_path}: {e}") from e

        try:
            return json.loads(content)
        except json.JSONDecodeError as e:
            raise ConfigParseError(f"{self.config_path} isn't valid JSON: {e}") from e

    def _prepare(self):
        try:
            os.makedirs(self.PUB_PATH, exist_ok=True)
            os.makedirs(self.LOG_PATH, exist_ok=True)
        except OSError as e:
            raise ConfigError(f"couldn't create required directories under {self.SCRIPT_DIR}: {e}") from e

    def service(self, name):
        try:
            return self.config["services"][name]
        except KeyError as e:
            raise ConfigFieldError(f"no service '{name}' defined in this .ztr config") from e

    def settings(self, tof):
        try:
            return self.config["hop_settings"][tof]
        except KeyError as e:
            raise ConfigFieldError(f"missing hop_settings.{tof} in this .ztr config") from e

    def pub_path_by_address(self, address: str):
        return f"{self.PUB_PATH}/{sha256(address)[:8]}.pem"
    
    @property
    def route_id(self):
        try:
            return self.config["route_id"]
        except KeyError as e:
            raise ConfigFieldError("missing 'route_id' in this .ztr config") from e

    def _secret_key_from_env_file(self):
        """The secret_key set in the .env file next to ztrClient.py (a line like
        `secret_key=...`, quotes optional, `#` comments allowed); None if there is no
        such file or line. The last assignment wins."""
        try:
            with open(os.path.join(self.SCRIPT_DIR, ".env"), "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            return None
        found = None
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export "):].lstrip()
            name, sep, value = line.partition("=")
            if not sep or name.strip().lower() != "secret_key":
                continue
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            else:
                value = value.split(" #", 1)[0].strip()
            found = value.strip()
        return found

    @property
    def secret_key(self):
        """The account's secret key: the .ztr file's own secret_key when it is a real one, otherwise
        the secret_key in the .env file next to ztrClient.py — so the placeholder a downloaded
        .ztr ships with never has to be edited, and one key serves every route."""
        if self._secret_key is not None:
            return self._secret_key
        configured = self.config.get("secret_key")
        if is_secret_key(configured):
            self._secret_key = configured.strip()
            return self._secret_key
        from_env = self._secret_key_from_env_file()
        if is_secret_key(from_env):
            self._secret_key = from_env.strip()
            return self._secret_key
        env_path = os.path.join(self.SCRIPT_DIR, ".env")
        if from_env:
            raise ConfigFieldError(
                f"the secret_key in {env_path} isn't a real one — it must be the 64 hex characters shown at "
                "registration, or after Account → Regenerate secret key"
            )
        is_placeholder = (
            not isinstance(configured, str) or not configured.strip()
            or (configured.strip().startswith("<") and configured.strip().endswith(">"))
        )
        if is_placeholder:
            raise ConfigFieldError(
                f"no secret_key: this .ztr config still has the placeholder. Put your real one in {env_path} "
                "as a line `secret_key=...` (64 hex characters, shown at registration or after "
                "Account → Regenerate secret key) — or paste it into the .ztr file's secret_key"
            )
        # Not the usual shape and not a placeholder: leave it to the hop to judge, as before.
        self._secret_key = configured
        return self._secret_key

    @property
    def client_id(self):
        try:
            return self.config["identifier"]
        except KeyError as e:
            raise ConfigFieldError("missing 'identifier' in this .ztr config") from e

    @property
    def ra_port(self):
        """ This is the port to controll a hop"""
        return self.settings("ra_port")
    
    def get_chain(self):
        try:
            chain = self.config["chain"]
        except KeyError as e:
            raise ConfigFieldError("missing 'chain' in this .ztr config") from e
        if not isinstance(chain, list) or len(chain) < 2:
            raise ConfigFieldError("'chain' must list at least 2 hops (entry + exit)")

        l = []
        for hop in chain:
            try:
                pubkey = hop["pubkey"]
                address = hop["address"]
            except (KeyError, TypeError) as e:
                raise ConfigFieldError(f"a hop in 'chain' is missing 'pubkey' or 'address': {hop}") from e
            try:
                write_file_atomically(self.pub_path_by_address(address), pubkey)
            except OSError as e:
                raise ConfigError(f"couldn't write cached pubkey for hop {address}: {e}") from e
            l.append(address)
        authority_pubkey = self.get_authority()
        try:
            write_file_atomically(self.pub_path_by_address("authority"), authority_pubkey)
        except OSError as e:
            raise ConfigError(f"couldn't write cached pubkey for authority: {e}") from e
        return l
    
    def get_ra_keys(self):
        return self.settings("encryptions")["ra"]

    def get_e2e_keys(self):
        # with_encryption lives at the top level of the config, a sibling of
        # hop_settings (same as `services` above it) -- not under
        # hop_settings itself, so this reads self.config directly rather
        # than going through settings(), which is hardcoded to look inside
        # hop_settings.
        try:
            return self.config["with_encryption"]["encryptions"]
        except KeyError as e:
            raise ConfigFieldError("missing with_encryption.encryptions in this .ztr config") from e
    
    def get_authority(self):
        return self.get_ra_keys()["apk"]


class _EarlyClose(ConnectionError):
    """The peer closed (or reset) the connection; `got` is how many bytes of what we were reading had arrived."""

    def __init__(self, got: int):
        super().__init__("Socket connection closed before receiving full message.")
        self.got = got


def recv_exact(sock: socket.socket, length: int) -> bytes:
    """Helper function to reliably read an exact number of bytes from a socket."""
    data = bytearray()
    while len(data) < length:
        packet = sock.recv(length - len(data))
        if not packet:
            raise ConnectionError("Socket connection closed before receiving full message.")
        data.extend(packet)
    return bytes(data)


# Same name as RelayConfig.logger, so this shares its handler — no setup
# needed here as long as a RelayClient exists first (it always does).
_cache_logger = logging.getLogger(__name__)


class TunnelCache:
    def __init__(self, db_path="tunnel_cache.db"):
        self.SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
        self.db_path = f"{self.SCRIPT_DIR}/{db_path}"
        self._init_db()

    def _get_connection(self):
        return sqlite3.connect(self.db_path)

    def _init_db(self):
        try:
            with self._get_connection() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS tunnel_cache (
                        session_id TEXT PRIMARY KEY,
                        tunnel_id TEXT NOT NULL,
                        response_json TEXT NOT NULL,
                        expires_at REAL NOT NULL,
                        port INTEGER
                    )
                """)
                # A tunnel_cache.db from before port tracking existed won't
                # have this column — the CREATE above is a no-op against an
                # existing table, so add it explicitly. Fails harmlessly
                # (already exists) on a fresh db, where CREATE just made it.
                try:
                    conn.execute("ALTER TABLE tunnel_cache ADD COLUMN port INTEGER")
                except sqlite3.OperationalError:
                    pass
                conn.commit()
        except sqlite3.Error as e:
            raise CacheError(f"couldn't initialize tunnel cache at {self.db_path}: {e}") from e

    def get(self, tunnel_id: str):
        """Retrieve non-expired tunnel response, or (None, None) on a miss
        or a cache failure — a broken cache should mean re-authorizing the
        tunnel, not crashing the whole client."""
        now = time.time()
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                # Clean expired records while querying
                cursor.execute("DELETE FROM tunnel_cache WHERE expires_at <= ?", (now,))
                conn.commit()

                cursor.execute(
                    "SELECT response_json, session_id FROM tunnel_cache WHERE tunnel_id = ? AND expires_at > ?",
                    (tunnel_id, now)
                )
                row = cursor.fetchone()
                if row:
                    return json.loads(row[0]), row[1]
        except (sqlite3.Error, json.JSONDecodeError) as e:
            _cache_logger.warning(f"tunnel cache read failed, treating as a miss: {e}")
            return None, None
        return None, None

    def delete(self, tunnel_id: str):
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM tunnel_cache WHERE tunnel_id = ? ", (tunnel_id,))
                conn.commit()
        except sqlite3.Error as e:
            _cache_logger.warning(f"tunnel cache delete failed for {tunnel_id[:8]}...: {e}")

    def set(self, tunnel_id: str,session_id:str, response_dict: dict, ttl_seconds: int, port: int = None):
        """Store response in cache with expiration. Best-effort — a failed
        write just means the next call re-authorizes instead of hitting the
        cache, not a reason to fail the whole tunnel request. `port` is
        recorded purely so port_usage_counts() below can see it — it plays
        no role in cache lookup/expiry."""
        expires_at = time.time() + ttl_seconds
        response_json = json.dumps(response_dict)
        try:
            with self._get_connection() as conn:
                conn.execute("""
                    INSERT INTO tunnel_cache (tunnel_id,session_id, response_json, expires_at, port)
                    VALUES (?,?,?,?,?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        tunnel_id = excluded.tunnel_id,
                        response_json=excluded.response_json,
                        expires_at=excluded.expires_at,
                        port=excluded.port
                """, (tunnel_id,session_id,response_json, expires_at, port))
                conn.commit()
        except sqlite3.Error as e:
            _cache_logger.warning(f"tunnel cache write failed for {tunnel_id[:8]}...: {e}")

    def port_usage_counts(self, candidate_ports: list) -> dict:
        """Count of active cached tunnels per port in candidate_ports (0 for
        none). Falls back to all-0 on a read failure — same as get()/set(),
        an unreadable cache shouldn't block port selection."""
        now = time.time()
        counts = {p: 0 for p in candidate_ports}
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM tunnel_cache WHERE expires_at <= ?", (now,))
                conn.commit()
                cursor.execute(
                    "SELECT port, COUNT(*) FROM tunnel_cache WHERE expires_at > ? GROUP BY port",
                    (now,)
                )
                for port, count in cursor.fetchall():
                    if port in counts:
                        counts[port] = count
        except sqlite3.Error as e:
            _cache_logger.warning(f"tunnel cache port-usage query failed, treating all candidate ports as equally free: {e}")
        return counts

class RelayClient(RelayConfig):
    """
    Sets up hop routing authorization across a chain of proxies, then
    sends an encrypted 'void' request to the final HOST/PORT with an
    end-state payload for the target.
    """

    def __init__(self, target_host: str, port: int = None, db_name: str = "pr.db", debug=False, config_file = None, transport_type: str = "tcp"):
        super().__init__(config_file=config_file)
        self.tunnel_cache = TunnelCache()
        self.TARGET_HOST = target_host
        self.transport_type = transport_type
        # Needs self.tunnel_cache and settings() (from super().__init__()
        # above) already in place, so this can't move any earlier.
        if port is None:
            port = self._auto_select_port()
        # PORT is this tunnel's own listening_port, not where traffic ends
        # up — that's TARGET_HOST:TARGET_PORT, changeable independently via
        # set_target_port().
        self.PORT = port
        self.TARGET_PORT = port # by default — override with set_target_port()
        self.DB_PATH = f"{self.SCRIPT_DIR}/{db_name}"
        self.failed_hops = set()

        self.chain = self.get_chain()

        self.entry_hop = self.chain[0] # ENTRY HOP
        self.last_middle_hop = self.chain[-2] # PRE EXIT HOP (SENTRY)
        self.exit_hop = self.chain[-1] # EXIT HOP (RELAY)

        self.hops = self.chain.copy()
        self.hops.pop()

        try:
            ra_keys = self.get_ra_keys()
            self.crypt = CryptBot(
                pathPrivateKey=f"{self.SCRIPT_DIR}/{ra_keys['private_key']}",
                pathPublicKey=f"{self.SCRIPT_DIR}/{ra_keys['public_key']}",
                pathRecipientPublicKey=self.proxy_pub_path(self.hops[0])
            )
            self.crypt.create_keys(rsa_size=ra_keys['rsa_size'], reuse=True)
        except Exception as e:
            self.logger.error(f"local keypair setup failed: {e}")
            raise CryptoError(f"couldn't set up local keypair: {e}") from e

        # hops_instructions() encrypts per-hop now, so self.crypt has to
        # exist first — this used to run before the crypt setup above,
        # back when it just built a plain dict.
        self.HI = self.hops_instructions(self.hops)
        self.debug=debug
        self.session_id = None
        self.tunnel_id = None
        self.tunnel_from_cache = False      # True when the current tunnel is a saved authorization, not a fresh one
        self._tunnel_args = (86400, True)   # (ttl, native) the current tunnel was made with
        self._sock_state = weakref.WeakKeyDictionary()  # per connection: when its first frame went out, and whether anything came back
        self.worker_id = ""
        self.timing_defense = False
        self.secure_transport = False
        self.exit_encryption = False
        self._seal_secret = None
        self.we_recipient_pubkey_path = None
        # Deliberately separate from self.crypt (hop-authorization identity)
        # — a target reached via with_encryption() should only need to trust
        # the keypair it was actually given, not this client's hop identity.
        self._e2e_crypt = None

    def _auto_select_port(self) -> int:
        """Picks the least-used port from hop_settings.services_ports (random
        tiebreak), based on local tunnel_cache.db — not the entry hop's real
        traffic, which this can't see."""
        candidates = self.settings("services_ports")[self.transport_type]
        if not isinstance(candidates, list) or not candidates:
            raise ConfigFieldError(f"hop_settings.services_ports.{self.transport_type} must be a non-empty list to auto-select a port")
        usage = self.tunnel_cache.port_usage_counts(candidates)
        least = min(usage.values())
        least_used_ports = [p for p, count in usage.items() if count == least and p is not None]
        return random.choice(least_used_ports)

    def set_target_port(self,port: int):
        """ This is actually where the exit hop will connect to {TARGET_HOST}:{self.TARGET_PORT}"""
        self.TARGET_PORT = port
    @property
    def __ENTRY__(self):
        return self.chain[0]

    @property
    def __SENTRY__(self):
        return self.hops[-1]

    def __repr__(self):
        return f"<ZTRC hops_len<{len(self.chain)}>, session<{self.session_id}>, tunnel<{self.tunnel_id}>>"
    # ---------- static/helper utilities ----------

    @staticmethod
    def sha256(msg: str) -> str:
        return hashlib.sha256(msg.encode()).hexdigest()

    def proxy_pub_path(self, ip: str) -> str:
        return self.pub_path_by_address(address=ip)

    @staticmethod
    def next_after(lst, item):
        try:
            i = lst.index(item)
            return lst[i + 1] if i + 1 < len(lst) else item
        except ValueError:
            return item

    def get_hi_salt(self):
        pathSalt = f"{self.SCRIPT_DIR}/.hi_salt"
        if not os.path.exists(pathSalt):
            create_file_once(pathSalt, secrets.token_urlsafe(64))
        with open(pathSalt, "r") as f:
            return f.read()
    
    def get_hop_id(self, hop: str):
        salt = self.get_hi_salt()
        return self.sha256(f"{salt}_{hop}")
    
    def get_hop_from_hop_id(self, hop_id: str):
        for hop in self.hops:
            if self.get_hop_id(hop) == hop_id:
                return hop
        return None

    def hops_instructions(self, hops: list) -> list:
        """
            One encrypted blob per hop, in chain order — not a dict every
            hop could read in full. A hop only ever decrypts position 0 of
            whatever list it receives (always its own, since the list is
            built in this order and each hop pops itself off before
            forwarding the rest), learns its own next-hop address, and
            forwards the remainder onward — still fully opaque to it.
            hops excludes the exit (see __init__), so the last hop here is
            last_middle_hop; its "next hop" is the real exit address, same
            as every other hop's — no None/sentinel case needed.
        """
        instructions = []
        for i, hop in enumerate(hops):
            next_hop = hops[i + 1] if i < len(hops) - 1 else self.exit_hop
            data = {
                "hop_id": self.get_hop_id(hop),
                "next_hop": next_hop,
                "next_hop_id": self.get_hop_id(next_hop)
            }
            blob = self._encrypt_for(hop, json.dumps(data))
            instructions.append(base64.b64encode(blob).decode("ascii"))
        return instructions

    @property
    def random_marker(self):
        return ''.join(random.choices(string.ascii_letters, k=8))

    def struct_payload(self, data: dict) -> str:
        SN = self.sha256(secrets.token_urlsafe(64) + self.config['identifier'])
        # marker(8) + "_"(1) + hex tail must total exactly 63 (the wire
        # header's session field — see send_HTH's HEADER_FORMAT) or
        # struct.pack silently truncates whatever doesn't fit, corrupting
        # the session_id on the wire without raising. SN[-54:]: the last
        # 54 of SN's 64 hex characters, so 8+1+54 = 63 exactly.
        self.session_id = f"{self.random_marker}_" + SN[-54:]

        data["nonce"] = secrets.token_urlsafe(64)
        data["session_id"] = self.session_id
        data["timestamp"] = int(time.time())
        data["route_id"] = self.route_id
        data["client_id"] = self.client_id

        SK_FORMAT = {
            "key": self.secret_key,
            "nonce": secrets.token_urlsafe(64),
            "timestamp": int(time.time()),
            "route_id": self.route_id
        }
        ESK = base64.b64encode(self._encrypt_for("authority", json.dumps(SK_FORMAT))).decode("ascii")
        data["key"] = ESK
        data["pubkey_id"] = self.settings("encryptions")["pubkey_id"]
        if self.timing_defense:
            data["with_delay"] = True
            data["with_decoys"] = True
        if self.secure_transport:
            data["secure_transport"] = True
        return json.dumps(data)
            
    def _encrypt_sign(self, data: str) -> bytes:
        try:
            return self.crypt.encrypt_sign_BytesPayload(data.encode("utf-8"))
        except Exception as e:
            raise CryptoError(f"failed to encrypt/sign outgoing payload: {e}") from e

    def _decrypt_verify(self, data: bytes):
        try:
            return self.crypt.decrypt_msg_verifyBytesPayload(data, as_="bytes").decode("utf-8")
        except Exception as e:
            raise CryptoError(f"failed to decrypt/verify incoming payload: {e}") from e
    
    def _encrypt_for(self, hop_address: str, plaintext: str) -> bytes:
        """
            Encrypt+sign plaintext specifically for one hop's cached pubkey —
            leaves self.crypt's recipient pointed at that hop afterward, so
            call this last if you still need it pointed at a different one
            (e.g. the entry) right after.
        """
        try:
            self.crypt.set_recipient_pubkey(self.proxy_pub_path(hop_address))
        except Exception as e:
            raise CryptoError(f"couldn't load cached pubkey for hop {hop_address}: {e}") from e
        return self._encrypt_sign(plaintext)

    def _send_framed(self, sock: socket.socket, payload: bytes):
        header = struct.pack(">I", len(payload))
        sock.sendall(header + payload)
    # ---------- main workflow ----------
    
    def _shuffle_hops(self):
        E = self.hops[0]
        rst = self.hops[1:]
        random.shuffle(rst)
        self.hops = [E] + rst
        self.HI = self.hops_instructions(self.hops)

    def hopsKeyRepresentation(self):
        return self.sha256("-".join(sorted(self.hops)))

    def with_worker_id(self, worker_id:str):
        self.worker_id = worker_id
        return self

    def with_timing_defense(self, enabled: bool = True):
        self.timing_defense = enabled
        return self
    
    def with_encryption(self, recipient_pubkey_path: str, own_private_key: str = None, own_public_key: str = None):
        """
        Makes send_HTH/recv_HTH sign+encrypt/decrypt+verify the payload
        end-to-end against recipient_pubkey_path, using a dedicated keypair
        — own_private_key/own_public_key if given, otherwise one generated
        on first use (reused after that) at e2ePrivateKey.pem/
        e2ePublicKey.pem next to this script. Deliberately never self.crypt's
        own keypair (used for hop authorization) — keep this identity
        separate, so a target only ever needs to trust the keypair you
        actually hand it here, not this client's relay identity.

        Also sets secure_transport, telling the hop chain the final leg to
        target_host:target_port is already encrypted (see struct_payload())
        — that signal only makes sense alongside real encryption, so there's
        no way to set it without actually providing recipient_pubkey_path.
        """
        self.we_recipient_pubkey_path = recipient_pubkey_path
        try:
            e2e_keys = self.get_e2e_keys()
            self._e2e_crypt = CryptBot(
                pathPrivateKey=own_private_key or f"{self.SCRIPT_DIR}/{e2e_keys['private_key']}",
                pathPublicKey=own_public_key or f"{self.SCRIPT_DIR}/{e2e_keys['public_key']}",
                pathRecipientPublicKey=recipient_pubkey_path,
            )
            self._e2e_crypt.create_keys(rsa_size=e2e_keys['rsa_size'], reuse=True)
        except Exception as e:
            raise CryptoError(f"couldn't set up end-to-end encryption keypair: {e}") from e
        self.secure_transport = True
        return self
    
    def with_exit_encryption(self):
        """Encrypt everything between this client and the exit hop, in both directions. Call before
        set_tunnel(ttl=..., native=False), then move data through open_encrypted(sock). The exit hop must
        support it; one that does not refuses the authorization, and nothing is sent."""
        if self.transport_type not in ("tcp", "udp"):
            raise ConfigError("encryption to the exit hop is available for TCP and UDP")
        self.exit_encryption = True
        return self

    def open_encrypted(self, sock: socket.socket):
        """Wrap a connection to the entry hop, made after set_tunnel() on an encrypted tunnel. A TCP
        client gets an EncryptedStream; a UDP client gets EncryptedDatagrams around its connected socket."""
        if not self.exit_encryption or not self._seal_secret:
            raise TunnelError("no encrypted tunnel is set up; call with_exit_encryption() and set_tunnel() first")
        return (EncryptedDatagrams if self.transport_type == "udp" else EncryptedStream)(self, sock)

    def set_log(self, msg:str):
        if self.debug:
            self.logger.info(msg)

    def create_tunnel_id(self, ttl:int=86400, native=True):
        components = [str(x) for x in [
            self.route_id,
            self.hopsKeyRepresentation(), 
            self.TARGET_PORT, 
            self.PORT, 
            self.TARGET_HOST, 
            ttl, 
            int(native), 
            self.worker_id,
            self.client_id,
            self.secret_key,
            self.secure_transport,
            self.timing_defense
        ] + (["s1"] if self.exit_encryption else [])]
        return self.sha256("_".join(components))

    def request_hop_authorization(self, ttl:int=86400, native=True):
        """
            Ask the first hop for routing permission (hrr) across the chain.
            data_sent_from((h[n] to h[n + 1])...len(h))
        """
        self.set_log("request_hop_authorization")
        if self.exit_encryption and native:
            raise ProtocolError("encryption to the exit hop needs native=False")
        self.tunnel_id = self.create_tunnel_id(ttl=ttl, native=native)
        #1. Check SQLite Cache
        self._tunnel_args = (ttl, native)
        cached_response, session_id = self.tunnel_cache.get(self.tunnel_id)
        if cached_response is not None:
            self.set_log(f"[CACHE HIT] Returning cached HRR authorization for tunnel {self.tunnel_id[:8]}...")
            self.session_id = session_id
            self.tunnel_from_cache = True
            self._seal_secret = cached_response.pop("@seal_secret", None)
            return cached_response
        self.tunnel_from_cache = False

        self._shuffle_hops()
        # The destination is a JSON object only the exit hop can read. It always carries a random value, new
        # on every request: the signature that travels beside this ciphertext holds a hash of this exact
        # string, so a bare host and port could be recovered by trying likely values.
        # With encryption to the exit hop, "s1" asks for it and the random value is the secret.
        secret = secrets.token_urlsafe(32)
        destination = {"host": self.TARGET_HOST, "port": int(self.TARGET_PORT), "random": secret}
        if self.exit_encryption:
            destination[seal.FORMAT] = True
        finalDst = json.dumps(destination, separators=(",", ":"))
        try:
            final_dst_for_exit = base64.b64encode(
                self._encrypt_for(self.exit_hop, finalDst)
            ).decode("ascii")
        except CryptoError as e:
            self.logger.warning(f"[request_hop_authorization] {e}")
            return None

        json_data = self.struct_payload({
            "cmd": "hrr",
            "instructions": self.HI,
            "listening_port": self.PORT,
            "final_dst": final_dst_for_exit,
            "ttl": ttl,
            "native": int(native),
            "hop_id": self.get_hop_id(self.hops[0])
        })
        try:
            conn = socket.create_connection((self.hops[0], self.ra_port), timeout=10)
        except OSError as e:
            self.logger.warning(f"[request_hop_authorization] couldn't reach hop {self.hops[0]}:{self.ra_port}: {e}")
            return None

        try:
            with conn as s:
                payload = self._encrypt_for(self.hops[0], json_data)
                try:
                    self._send_framed(s, payload)
                    rh = recv_exact(s, 4)
                    (length,) = struct.unpack(">I", rh)
                    response = recv_exact(s, length)
                except (OSError, ConnectionError) as e:
                    raise NetworkError(f"connection to hop {self.hops[0]} dropped: {e}") from e
                except struct.error as e:
                    raise ProtocolError(f"malformed length header from hop {self.hops[0]}: {e}") from e

            decrypted_msg = self._decrypt_verify(response)  # raises CryptoError
            try:
                decrypted_msg = json.loads(decrypted_msg)
            except json.JSONDecodeError as e:
                raise ProtocolError(f"hop {self.hops[0]} sent a response that wasn't valid JSON: {e}") from e
        except (NetworkError, ProtocolError, CryptoError) as e:
            self.logger.warning(f"[request_hop_authorization] {e}")
            return None

        self.set_log(f"HOP[{self.hops[0]}..] says {decrypted_msg.get('status')}")

        if not decrypted_msg.get("status"):
            self.ra_error_logger.error(
                f"error_code={decrypted_msg.get('error_code')} error={decrypted_msg.get('error')}"
            )

        if (self.exit_encryption and not decrypted_msg.get("status")
                and _BAD_DESTINATION in str(decrypted_msg.get("error"))):
            # Not a failed hop: the route works, but not with encryption.
            return {"status": False, "error_code": 7833, "error": EXIT_ENCRYPTION_UNSUPPORTED}

        if decrypted_msg.get("error_code") == 9: # HOP that failed
            hop = self.get_hop_from_hop_id(decrypted_msg.get('hop_id'))
            decrypted_msg['@sys_next_hop'] = self.next_after(self.hops, hop)
            self.failed_hops.add(decrypted_msg['@sys_next_hop'])

        if decrypted_msg.get("status"):
            saved = decrypted_msg
            if self.exit_encryption:
                self._seal_secret = secret
                saved = {**decrypted_msg, "@seal_secret": secret}
            self.tunnel_cache.set(self.tunnel_id,self.session_id,saved, ttl_seconds=ttl, port=self.PORT)

        return decrypted_msg

    def force_request_hop_authorization(self, ttl=86400,native=True, max_retries=5):
        for attempt in range(max_retries):
            # tunnel_id is only set once request_hop_authorization has run, so on a fresh client it was still None
            # here and nothing was deleted: the "forced" request quietly returned the cached one. Work the id out first.
            self.tunnel_cache.delete(self.create_tunnel_id(ttl=ttl, native=native))

            self.hops = [h for h in self.hops if h not in self.failed_hops]
            if len(self.hops) < 2:
                return None
            res = self.request_hop_authorization(ttl=ttl, native=native)

            if res and res.get("error") == EXIT_ENCRYPTION_UNSUPPORTED:
                return res
            if res and  res.get("status"):
                return res

        return None

    def set_tunnel(self, reset=False, ttl:int=86400, native=True):
        result = None
        if not reset:
            result = self.request_hop_authorization(ttl=ttl, native=native)
        else:
            result = self.force_request_hop_authorization(ttl=ttl, native=native)
        if result and result.get("status"):
            self.set_log(f"[set_tunnel] OK")
        elif not result:
            self.set_log(f"[set_tunnel] Failed Didnt reach Entry Hop")
        else:
            self.set_log(f"[set_tunnel] Failed with error({result.get('error_code')}, {result.get('error')})")
        return result

    # How soon after a frame goes out a silent close still counts as "the relay didn't recognise this session".
    # A hop that has no record of a session closes at once; a real downstream failure takes round trips to happen.
    STALE_WINDOW = 3.0

    def forget_tunnel(self) -> None:
        """Drop the saved authorization for the current tunnel, so the next set_tunnel() makes a fresh one."""
        if self.tunnel_id:
            try:
                self.tunnel_cache.delete(self.tunnel_id)
            except Exception as e:  # a cache that can't be written must not break the connection
                _cache_logger.warning(f"tunnel cache delete failed for {self.tunnel_id[:8]}...: {e}")
        self.tunnel_from_cache = False

    def reauthorize(self) -> bool:
        """Forget the saved authorization and ask the entry hop for a new one. The session id changes, so
        connections opened before this are no longer valid: open a new one."""
        ttl, native = self._tunnel_args
        self.forget_tunnel()
        result = self.set_tunnel(ttl=ttl, native=native)
        return bool(result and result.get("status"))

    def call_with_recovery(self, attempt):
        """Run attempt() (open a connection, send, read the reply). If the relay turns it away as a stale saved
        session, re-authorize and run it once more. attempt() must open its own connection each time: the session
        id differs after re-authorizing."""
        try:
            return attempt()
        except StaleTunnelError:
            self.set_log("[recovery] the relay did not recognise the saved session; re-authorizing and trying once more")
            if not self.reauthorize():
                raise
            return attempt()

    def _note_sent(self, sock) -> None:
        st = self._sock_state.get(sock)
        if st is None:
            self._sock_state[sock] = {"sent_at": time.monotonic(), "got": False}

    def _read_header(self, sock, size):
        data = bytearray()
        while len(data) < size:
            try:
                packet = sock.recv(size - len(data))
            except (ConnectionResetError, BrokenPipeError) as e:
                raise _EarlyClose(len(data)) from e
            if not packet:
                raise _EarlyClose(len(data))
            data.extend(packet)
        return bytes(data)

    def _looks_stale(self, sock, err) -> bool:
        st = self._sock_state.get(sock)
        return bool(
            isinstance(err, _EarlyClose) and err.got == 0 and self.tunnel_from_cache and st
            and not st["got"] and time.monotonic() - st["sent_at"] <= self.STALE_WINDOW
        )

    def send_HTH(self,sock: socket.socket, payload: bytes, session_id:str, encrypt_payload=False, for_exit=False):
        """ Use this send your data. for_exit=True encrypts payload
        specifically for the exit hop's own cached pubkey (from
        get_chain()) and flags the frame so the exit hop knows to decrypt
        it, with its own private key, before forwarding to the real
        destination — entry/middle hops relay the still-encrypted bytes
        untouched and can't read them."""
        # session_id len is always 63 — see struct_payload()'s comment on
        # why that total matters (struct.pack truncates silently, it
        # doesn't raise, if this is ever wrong).
        session_bytes = session_id.encode("utf-8")
        flag = b'e' if for_exit else b'c'

        if self._e2e_crypt is not None and encrypt_payload:
            # Only set if with_encryption() got a recipient_pubkey_path —
            # unrelated to self.secure_transport (see struct_payload()).
            try:
                payload = self._e2e_crypt.encrypt_sign_BytesPayload(payload)
            except Exception as e:
                raise CryptoError(f"failed to encrypt outgoing end-to-end payload: {e}") from e
        elif for_exit:
            try:
                self.crypt.set_recipient_pubkey(self.proxy_pub_path(self.exit_hop))
                payload = self.crypt.encrypt_sign_BytesPayload(payload)
            except Exception as e:
                raise CryptoError(f"failed to encrypt outgoing payload for the exit hop: {e}") from e

        self._note_sent(sock)
        header = struct.pack(">I63s1s", len(payload), session_bytes, flag)
        # Send header (68 bytes total) + payload
        try:
            sock.sendall(header + payload)
        except OSError as e:
            raise NetworkError(f"failed to send data over the tunnel: {e}") from e

    def recv_HTH(self, sock: socket.socket, decrypt_payload=False):
        """ Use this to recv your data is you had Native = True"""
        HEADER_FORMAT = ">I63s1s"
        HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

        try:
            header_bytes = self._read_header(sock, HEADER_SIZE)
            # Flag is a hop-directed signal (see send_HTH's for_exit) — a
            # client never needs to act on one in what it receives back,
            # so it's read (to keep the header shape correct) and dropped.
            payload_len, session_bytes, _flag = struct.unpack(HEADER_FORMAT, header_bytes)
        except (OSError, ConnectionError) as e:
            if self._looks_stale(sock, e):
                self.forget_tunnel()  # so the very next set_tunnel() is a fresh authorization, even if the caller doesn't retry
                raise StaleTunnelError(
                    "the relay didn't recognise this saved session (your network address has probably changed); "
                    "it has been refreshed, so try again"
                ) from e
            raise NetworkError(f"connection dropped while receiving data over the tunnel: {e}") from e
        except struct.error as e:
            raise ProtocolError(f"malformed header received over the tunnel: {e}") from e

        session_id = session_bytes.decode("utf-8")
        st = self._sock_state.get(sock)
        if st:
            st["got"] = True  # it answered, so this tunnel works

        try:
            payload = recv_exact(sock, payload_len)
        except (OSError, ConnectionError) as e:
            raise NetworkError(f"connection dropped while receiving data over the tunnel: {e}") from e

        if self._e2e_crypt is not None and decrypt_payload:
            try:
                decrypted = self._e2e_crypt.decrypt_msg_verifyBytesPayload(payload, as_="bytes")
            except Exception as e:
                raise CryptoError(f"failed to decrypt incoming end-to-end payload: {e}") from e
            if decrypted is None:
                raise CryptoError(
                    "signature verification failed on incoming end-to-end payload — "
                    "recipient_pubkey_path passed to with_encryption() may not match the actual sender"
                )
            payload = decrypted

        return payload, session_id


class EncryptedStream:
    """One connection whose data only this client and the exit hop can read. send() and recv() work like
    a socket's. recv() returns b"" only when the exit hop has marked the stream complete; a connection
    that closes before that raises StreamCutError."""

    def __init__(self, client: RelayClient, sock: socket.socket):
        self._client = client
        self._sock = sock
        self._session = client.session_id.encode("utf-8")
        self._seal = seal.ClientSeal(client._seal_secret)
        self._ready = bytearray()
        self._answered = False
        self._sending = threading.Lock()   # records are numbered and sent in one step

    def send(self, data: bytes) -> None:
        with self._sending:
            frames = b"".join(struct.pack(">I63s1s", len(p), self._session, seal.FLAG) + p
                              for p in self._seal.upload_payloads(data))
            try:
                self._sock.sendall(frames)
            except OSError as e:
                raise NetworkError(f"failed to send data over the tunnel: {e}") from e

    def _cut(self, why: str) -> StreamCutError:
        # A saved authorization that gets no answer at all is no longer honoured by the exit hop (it restarted,
        # or the session ran out), so forget it: the next set_tunnel() authorizes afresh.
        if not self._answered and self._client.tunnel_from_cache:
            self._client.forget_tunnel()
        return StreamCutError(why)

    def recv(self, nbytes: int) -> bytes:
        while not self._ready and not self._seal.ended:
            try:
                received = self._sock.recv(65536)
            except socket.timeout:
                raise NetworkError("read timed out") from None
            except OSError as e:
                raise self._cut(f"connection dropped while receiving data over the tunnel: {e}") from e
            if not received:
                raise self._cut("the connection closed before the exit hop marked the stream complete")
            self._answered = True
            try:
                self._ready.extend(self._seal.feed(received))
            except seal.SealError as e:
                raise StreamRejectedError(f"data from the tunnel was rejected: {e}") from e
        data = bytes(self._ready[:nbytes])
        del self._ready[:nbytes]
        return data

    def close(self) -> None:
        self._sock.close()


# The largest datagram an encrypted UDP tunnel carries: what one UDP packet holds, less the frame
# header and the encryption.
MAX_ENCRYPTED_DATAGRAM = 65507 - 68 - seal.DATAGRAM_OVERHEAD


class EncryptedDatagrams:
    """A UDP socket, connected to the entry hop, whose datagrams only this client and the exit hop can
    read. send() and recv() carry one datagram each. As with any UDP, datagrams can be lost or arrive out
    of order; altered and repeated ones are dropped.

    An exit hop that restarts goes silent without an error. If replies stop, call the client's
    reauthorize() and use a new socket."""

    def __init__(self, client: RelayClient, sock: socket.socket):
        self._client = client
        self._sock = sock
        self._session = client.session_id.encode("utf-8")
        self._seal = seal.ClientDatagrams(client._seal_secret)
        self._sent = self._answered = False

    def send(self, data: bytes) -> None:
        if len(data) > MAX_ENCRYPTED_DATAGRAM:
            raise ProtocolError(f"a datagram can hold at most {MAX_ENCRYPTED_DATAGRAM} bytes on an encrypted tunnel")
        payload = self._seal.seal(data)
        try:
            self._sock.send(struct.pack(">I63s1s", len(payload), self._session, seal.FLAG) + payload)
        except OSError as e:
            raise NetworkError(f"failed to send data over the tunnel: {e}") from e
        self._sent = True

    def recv(self, nbytes: int = 65535) -> bytes:
        """The next authentic datagram. Uses the socket's timeout."""
        while True:
            try:
                received = self._sock.recv(65535)
            except socket.timeout:
                # An exit hop that no longer honours a saved authorization (it restarted, or the session
                # ran out) says nothing at all, so forget the copy: the next set_tunnel() authorizes afresh.
                if self._sent and not self._answered and self._client.tunnel_from_cache:
                    self._client.forget_tunnel()
                raise NetworkError("read timed out") from None
            except OSError as e:
                raise NetworkError(f"failed to receive data over the tunnel: {e}") from e
            try:
                data = self._seal.open(received)
            except seal.SealError:
                continue    # not from the exit hop, or a repeat
            self._answered = True
            return data[:nbytes]

    def close(self) -> None:
        self._sock.close()
