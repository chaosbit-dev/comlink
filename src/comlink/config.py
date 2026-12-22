"""Configuration via environment variables (design doc §5).

All settings use the ``COMLINK_`` prefix. No secrets are ever logged.
"""

from __future__ import annotations

import os
import re
import ssl
import subprocess
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, PrivateAttr, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from comlink.errors import ConfigError, redact

LOCALHOST_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_PASSWORD_COMMAND_TIMEOUT_SECONDS = 30.0

# Environment variable through which the account address reaches a password command.
# The address is NEVER substituted into the shell string (design doc §5).
ACCOUNT_ENV_VAR = "COMLINK_ACCOUNT"

# A configured address: lowercase letters, digits, ``.``, ``_``, ``-``, one ``@``. This
# is deliberately narrower than RFC 5322 so an address is always safe as a filename
# and can never carry shell metacharacters, whitespace or path separators.
_ADDRESS_RE = re.compile(r"^[a-z0-9._-]+@[a-z0-9.-]+$")


def normalize_address(address: str) -> str:
    """Canonical form of an address (stripped, lowercased)."""
    return address.strip().lower()


def password_filename(address: str) -> str:
    """Filename holding *address*'s password inside ``COMLINK_PASSWORD_DIR``.

    Kubernetes Secret keys allow only ``[-._a-zA-Z0-9]``, so ``@`` maps to ``_at_``:
    ``kamino@chaosbit.dev`` → ``kamino_at_chaosbit.dev``. Domains cannot contain ``_``,
    so the mapping is collision-free.
    """
    return normalize_address(address).replace("@", "_at_")


class ComlinkSettings(BaseSettings):
    """All Comlink configuration, sourced from ``COMLINK_*`` env vars."""

    model_config = SettingsConfigDict(env_prefix="COMLINK_", extra="ignore")

    imap_host: str = "127.0.0.1"
    imap_port: int = 1143
    smtp_host: str = "127.0.0.1"
    smtp_port: int = 1025

    username: str = ""
    password: SecretStr | None = None
    password_command: str | None = None
    # Split-address mode: comma-separated, explicit list of Bridge addresses
    # (COMLINK_ACCOUNTS). Unset ⇒ COMLINK_USERNAME is a one-entry list.
    accounts: str = ""
    # Directory with one password file per address, named by password_filename().
    password_dir: Path | None = None

    # DESIGN-GAP: design doc §3.4/§5 enumerate only "verify" | "no-verify". Epic 5
    # (durable K3s deploy, design doc line 246 "revisit TLS pinning against the Gonk
    # Bridge cert") needs a third mode: the Bridge cert is self-signed for
    # localhost/127.0.0.1, not the in-cluster service DNS name, so plain "verify"
    # fails hostname matching even with the cert pinned, and "no-verify" is illegal
    # off-localhost. "verify-no-hostname" pins the cert (CERT_REQUIRED against
    # COMLINK_TLS_CERT_PATH) but skips the hostname check.
    tls_mode: Literal["verify", "no-verify", "verify-no-hostname"] = "verify"
    tls_cert_path: Path | None = None
    smtp_security: Literal["starttls", "ssl"] = Field(
        default="starttls",
        description=(
            '"starttls" = connect plaintext then STARTTLS (Bridge default); '
            '"ssl" = implicit TLS on connect (for Bridge configured with SSL).'
        ),
    )

    read_only: bool = False

    # Latest successfully resolved credential per address, kept for error redaction only,
    # so redacting an error never re-runs a password command on the event loop.
    _redaction_secrets: dict[str, str] = PrivateAttr(default_factory=dict)

    allow_send: bool = False
    send_allowlist: str = ""
    send_max_per_hour: int = 5
    # Addresses (subset of COMLINK_ACCOUNTS) that can never be sent from
    # (COMLINK_NO_SEND_ADDRESSES). The send gate above is global; this only makes
    # individual addresses read-only.
    no_send_addresses: str = ""
    audit_log: Path = Path("~/.comlink/audit.jsonl")
    # File holding the Home Assistant webhook URL for send / bulk-change notifications
    # (COMLINK_NOTIFY_URL_FILE). Unset = notifications off. A file, not an env var, because
    # the URL is a credential; it is read at call time so a Secret created later takes effect.
    notify_url_file: Path | None = None
    # A bulk change is a single call that changed at least this many messages.
    notify_bulk_threshold: int = Field(default=10, ge=1)

    transport: Literal["stdio", "streamable-http"] = "stdio"
    http_host: str = "127.0.0.1"
    http_port: int = 8000
    http_path: str = "/mcp"
    # Comma-separated Host allowlist for DNS-rebinding protection on the
    # streamable-http transport (design doc §2 Phase 2). Empty disables the
    # check — acceptable behind Cloudflare Access, never for bare-internet.
    http_allowed_hosts: str = ""

    # --- Cloudflare Access JWT validation (streamable-http only, Epic 5) ------
    # Defense-in-depth in front of the MCP app: re-validate the Access JWT that
    # Cloudflare injects, in-process, so a direct in-cluster hit on the ClusterIP
    # cannot bypass the edge auth. See comlink.access.
    require_access_jwt: bool = False
    access_aud: str = ""
    access_team_domain: str = ""
    # Allowlist of `email` claim values. Comma-separated in env
    # (COMLINK_ACCESS_ALLOWED_EMAILS). Empty list disables the email check.
    # NoDecode keeps pydantic-settings from JSON-decoding the env string so the
    # field_validator below can split it on commas (matches HA-MCP's approach for
    # this list field; comlink's other lists are str + a parse method).
    access_allowed_emails: Annotated[list[str], NoDecode] = Field(default_factory=list)

    @field_validator("access_allowed_emails", mode="before")
    @classmethod
    def _split_emails(cls, value: object) -> object:
        """Accept comma-separated env strings as well as native lists."""
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @model_validator(mode="after")
    def _validate_password_dir_username(self) -> ComlinkSettings:
        """The username names a file in ``COMLINK_PASSWORD_DIR``; keep it a plain address."""
        if (
            self.password_dir is not None
            and not self.accounts.strip()
            and not _ADDRESS_RE.match(normalize_address(self.username))
        ):
            raise ValueError(
                "COMLINK_PASSWORD_DIR requires COMLINK_USERNAME (or COMLINK_ACCOUNTS) to "
                "be a plain address such as brandon@chaosbit.dev."
            )
        return self

    @model_validator(mode="after")
    def _validate_accounts(self) -> ComlinkSettings:
        """Refuse a malformed, duplicated or inconsistent address list."""
        if not self.accounts.strip():
            return self
        listed = [item.strip() for item in self.accounts.split(",")]
        seen: set[str] = set()
        for raw in listed:
            address = normalize_address(raw)
            if not address or not _ADDRESS_RE.match(address):
                raise ValueError(
                    f"COMLINK_ACCOUNTS entry {raw!r} is not a valid address. Use a "
                    "comma-separated list of plain addresses such as "
                    "brandon@chaosbit.dev,kamino@chaosbit.dev."
                )
            if address in seen:
                raise ValueError(f"COMLINK_ACCOUNTS lists {address} more than once.")
            seen.add(address)
        addresses = self.account_addresses()
        if self.username:
            if normalize_address(self.username) not in addresses:
                raise ValueError(
                    "COMLINK_USERNAME is not in COMLINK_ACCOUNTS. When COMLINK_ACCOUNTS is "
                    "set, COMLINK_USERNAME (the default sender) must be one of its entries."
                )
        else:
            self.username = addresses[0]
        unknown = [a for a in self.parsed_no_send_addresses() if a not in addresses]
        if unknown:
            raise ValueError(
                f"COMLINK_NO_SEND_ADDRESSES lists {', '.join(unknown)}, which is not in "
                "COMLINK_ACCOUNTS."
            )
        if len(addresses) > 1 and self.password is not None:
            raise ValueError(
                "COMLINK_PASSWORD cannot serve several addresses. Supply one credential "
                "per address with COMLINK_PASSWORD_DIR or COMLINK_PASSWORD_COMMAND."
            )
        return self

    @model_validator(mode="after")
    def _refuse_no_verify_off_localhost(self) -> ComlinkSettings:
        """TLS ``no-verify`` is acceptable for localhost only (design doc §3.4, §7.6)."""
        if self.tls_mode == "no-verify":
            for label, host in (("IMAP", self.imap_host), ("SMTP", self.smtp_host)):
                if host not in LOCALHOST_HOSTS:
                    raise ValueError(
                        f"COMLINK_TLS_MODE=no-verify is refused because the {label} host "
                        f"'{host}' is not localhost. Use COMLINK_TLS_MODE=verify with "
                        "COMLINK_TLS_CERT_PATH pointing at the pinned Bridge certificate."
                    )
        return self

    @model_validator(mode="after")
    def _require_cert_for_verify_no_hostname(self) -> ComlinkSettings:
        """``verify-no-hostname`` MUST pin a cert (design doc line 246, Epic 5).

        Without ``COMLINK_TLS_CERT_PATH`` the context would chain against the system
        CAs, which do not know the self-signed Bridge cert — and with the hostname
        check disabled that degrades to near-``no-verify`` blanket trust. Refuse it.
        """
        if self.tls_mode == "verify-no-hostname" and self.tls_cert_path is None:
            raise ValueError(
                "COMLINK_TLS_MODE=verify-no-hostname requires COMLINK_TLS_CERT_PATH "
                "to pin the self-signed Bridge certificate. Without a pinned cert the "
                "connection would trust any system-CA-chained certificate while skipping "
                "the hostname check. Set COMLINK_TLS_CERT_PATH to the mounted Bridge cert."
            )
        return self

    @model_validator(mode="after")
    def _require_access_config_when_gated(self) -> ComlinkSettings:
        """Fail fast on a misconfigured Access gate (Epic 5).

        When ``COMLINK_REQUIRE_ACCESS_JWT`` is true, both the audience tag and the
        team domain MUST be set — otherwise the validator would have no ``aud`` to
        check and no JWKS/issuer to verify against, silently degrading the gate.
        Refuse to start rather than serve a hollow gate.
        """
        if self.require_access_jwt:
            missing = [
                name
                for name, value in (
                    ("COMLINK_ACCESS_AUD", self.access_aud),
                    ("COMLINK_ACCESS_TEAM_DOMAIN", self.access_team_domain),
                )
                if not value
            ]
            if missing:
                raise ValueError(
                    "COMLINK_REQUIRE_ACCESS_JWT=true requires "
                    f"{' and '.join(missing)} to be set. The Cloudflare Access gate "
                    "cannot validate the Cf-Access-Jwt-Assertion without the application "
                    "AUD tag and the team domain. Set them, or disable the gate."
                )
        return self

    @property
    def access_issuer(self) -> str:
        """Expected JWT ``iss`` claim for the configured team."""
        return f"https://{self.access_team_domain}"

    @property
    def access_jwks_url(self) -> str:
        """Cloudflare Access signing-key (JWKS) endpoint for the configured team."""
        return f"https://{self.access_team_domain}/cdn-cgi/access/certs"

    def account_addresses(self) -> list[str]:
        """The configured addresses, normalized, in order.

        ``COMLINK_ACCOUNTS`` when set; otherwise ``COMLINK_USERNAME`` as a one-entry
        list (empty when that is unset too).
        """
        if self.accounts.strip():
            return [normalize_address(item) for item in self.accounts.split(",")]
        return [self.username] if self.username else []

    def resolve_password(self, address: str | None = None) -> str:
        """Return the Bridge app password for *address* (default: ``COMLINK_USERNAME``).

        Precedence: ``COMLINK_PASSWORD_COMMAND`` (run through the shell, stdout
        stripped, with the address in ``COMLINK_ACCOUNT``), then a file in
        ``COMLINK_PASSWORD_DIR``, then ``COMLINK_PASSWORD`` (one address only).
        """
        address = address if address is not None else self.username
        password = self._lookup_password(address)
        # Collected for error redaction as each credential is resolved (a manager's
        # login, including its re-login after a rotation), so redaction never runs the
        # password command itself and always holds the latest value.
        self._redaction_secrets[normalize_address(address)] = password
        return password

    def _lookup_password(self, address: str) -> str:
        if self.password_command:
            try:
                # Shell execution is intentional: the command is operator-supplied
                # config (e.g. a Keychain lookup), not untrusted input.
                result = subprocess.run(
                    self.password_command,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=_PASSWORD_COMMAND_TIMEOUT_SECONDS,
                    check=False,
                    env={**os.environ, ACCOUNT_ENV_VAR: address},
                )
            except subprocess.TimeoutExpired as exc:
                raise ConfigError(
                    "COMLINK_PASSWORD_COMMAND timed out after "
                    f"{_PASSWORD_COMMAND_TIMEOUT_SECONDS:.0f}s. Verify the command runs "
                    "non-interactively (e.g. the Keychain item is accessible)."
                ) from exc
            if result.returncode != 0:
                # Epic 4 finding 2: when the COMMAND is the credential source,
                # self._raw_password() is None, so redacting stderr against it alone
                # would scrub nothing. The resolved secret is whatever the command
                # printed to stdout, so redact stderr against that too — a command that
                # echoes its secret to stderr before failing must not surface it here.
                stderr = redact(
                    result.stderr.strip(),
                    [self._raw_password(), result.stdout.strip()],
                )
                raise ConfigError(
                    f"COMLINK_PASSWORD_COMMAND exited with status {result.returncode}"
                    + (f": {stderr}" if stderr else "")
                    + ". Fix the command or unset it to fall back to COMLINK_PASSWORD."
                )
            password = result.stdout.strip()
            if not password:
                raise ConfigError(
                    "COMLINK_PASSWORD_COMMAND produced no output. The command must print "
                    "the Bridge app password to stdout."
                )
            return password
        if self.password_dir is not None:
            return self._read_password_file(address)
        if self.password is not None and self.password.get_secret_value():
            return self.password.get_secret_value()
        raise ConfigError(
            "No password configured. Set COMLINK_PASSWORD_COMMAND (preferred, e.g. a "
            "Keychain lookup) or COMLINK_PASSWORD to the Bridge app password — not the "
            "Proton account password."
        )

    def _read_password_file(self, address: str) -> str:
        assert self.password_dir is not None
        if not _ADDRESS_RE.match(normalize_address(address)):
            raise ConfigError("Refusing to build a password filename from a malformed address.")
        path = self.password_dir / password_filename(address)
        try:
            password = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(
                f"No readable password file for {address} in COMLINK_PASSWORD_DIR "
                f"(expected a file named {password_filename(address)})."
            ) from exc
        if not password:
            raise ConfigError(
                f"The password file for {address} in COMLINK_PASSWORD_DIR is empty "
                f"({password_filename(address)})."
            )
        return password

    def redaction_password(self, address: str) -> str | None:
        """*address*'s most recently resolved password, for redaction.

        Best-effort and side-effect free: ``None`` until a resolution has succeeded
        (a failed resolution is never recorded), and it follows later resolutions.
        """
        return self._redaction_secrets.get(normalize_address(address))

    def _raw_password(self) -> str | None:
        return self.password.get_secret_value() if self.password is not None else None

    def parsed_allowlist(self) -> list[str]:
        """Comma-separated allowlist → normalized list (lowercased, blanks dropped)."""
        return [item.strip().lower() for item in self.send_allowlist.split(",") if item.strip()]

    def parsed_no_send_addresses(self) -> list[str]:
        """Comma-separated read-only (``send: false``) addresses, normalized."""
        return [normalize_address(a) for a in self.no_send_addresses.split(",") if a.strip()]

    def send_allowed_from(self, address: str) -> bool:
        """Whether *address* may send (the global gate is checked separately)."""
        return normalize_address(address) not in self.parsed_no_send_addresses()

    def parsed_http_allowed_hosts(self) -> list[str]:
        """Comma-separated Host allowlist → list (stripped, blanks dropped).

        Host headers are case-insensitive but preserved as written here; the
        transport-security layer compares them. Empty list disables DNS-rebinding
        protection (design doc §2 Phase 2).
        """
        return [item.strip() for item in self.http_allowed_hosts.split(",") if item.strip()]

    def build_ssl_context(self) -> ssl.SSLContext:
        """SSL context for STARTTLS against the Bridge (design doc §3.4)."""
        if self.tls_mode == "no-verify":
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context
        cafile = str(self.tls_cert_path) if self.tls_cert_path is not None else None
        if self.tls_mode == "verify-no-hostname":
            # Pin the self-signed Bridge cert (CERT_REQUIRED, chained to cafile) but
            # skip hostname matching: Bridge issues for localhost/127.0.0.1, not the
            # in-cluster service DNS name. create_default_context leaves verify_mode at
            # CERT_REQUIRED; clearing check_hostname while CERT_REQUIRED is valid and
            # raises no error (only the inverse — CERT_NONE with check_hostname True —
            # would). cafile is guaranteed non-None by _require_cert_for_verify_no_hostname.
            context = ssl.create_default_context(cafile=cafile)
            context.check_hostname = False
            return context
        return ssl.create_default_context(cafile=cafile)


def load_settings() -> ComlinkSettings:
    """Load settings from the environment, normalizing validation errors."""
    try:
        return ComlinkSettings()
    except ValueError as exc:
        raise ConfigError(f"Invalid Comlink configuration: {exc}") from exc
