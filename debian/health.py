"""Unauthenticated HTTPS probes through the selected loopback proxy."""

import json
import ipaddress
import subprocess as sp
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

URLS = {
    "internet": "https://www.gstatic.com/generate_204",
    "openai": "https://api.openai.com/v1/models",
    "chatgpt": "https://chatgpt.com/backend-api/me",
    "openai_auth": "https://auth.openai.com/.well-known/openid-configuration",
    "youtube": "https://www.youtube.com/generate_204",
    "youtube_cdn": "https://redirector.googlevideo.com/",
    "telegram": "https://api.telegram.org/bot/getMe",
    "telegram_web": "https://web.telegram.org/k/",
}
INTERNET_FALLBACK = "https://cp.cloudflare.com/generate_204"
IP_URL = "https://api64.ipify.org/?format=json"
REDIRECT_HOSTS = {
    "chatgpt": {"chatgpt.com", "auth.openai.com"},
}
EXPECTED = {"internet": {204}, "openai": {200}, "chatgpt": {200, 204},
            "openai_auth": {200}, "youtube": {204}, "youtube_cdn": {200, 404},
            "telegram": {401, 404}, "telegram_web": {200}, "ip": {200}}
TRANSPORT_ERRORS = {
    5: "dns", 6: "dns", 7: "connect", 28: "timeout", 35: "tls",
    51: "tls", 52: "connection_lost", 55: "connection_lost",
    56: "connection_lost", 58: "tls", 59: "tls", 60: "tls",
    77: "tls", 80: "tls", 82: "tls", 83: "tls", 90: "tls",
    91: "tls", 97: "proxy_error",
}


@dataclass(frozen=True)
class Result:
    state: str
    ms: int | None = None
    http: int | None = None
    phase: str | None = None
    ip_family: int | None = None

    @property
    def reachable(self):
        return self.state in {"ok", "auth_required"}

    @property
    def status(self):
        if self.state == "ok":
            return "HEALTHY"
        if self.state in {"auth_required", "auth_error", "proxy_auth"}:
            return "AUTH_REQUIRED"
        if self.state == "rate_limited":
            return "RATE_LIMITED"
        if self.state in {"misconfigured", "invalid_response", "probe_error"}:
            return "MISCONFIGURED"
        if self.state in {"unsupported", "unknown"}:
            return "UNKNOWN"
        if self.state in {"challenge", "forbidden", "restricted", "ip_block"}:
            return "DEGRADED"
        return "UNAVAILABLE"


def available(report):
    return {name for name, result in report.items() if result.reachable}


def object_body(body):
    try:
        value = json.loads(body)
        return value if isinstance(value, dict) else {}
    except (ValueError, RecursionError):
        return {}


def public_ip(body):
    try:
        address = ipaddress.ip_address(object_body(body).get("ip"))
        return address if address.is_global else None
    except ValueError:
        return None


def classify(service, url, code, headers, body):
    if headers.get("cf-mitigated", "").lower() == "challenge" or (
        code in {403, 429, 503}
        and (b"/cdn-cgi/challenge-platform/" in body or b"cf-chl-" in body)
    ):
        return "challenge"
    if code in {400, 403, 451}:
        try:
            data = json.loads(body)
            error = data.get("error", data)
            error_code = error.get("code")
        except (ValueError, AttributeError):
            error_code = None
        if error_code in ("unsupported_country_region_territory", "ip_blocked", "unsupported_country"):
            return "ip_block"
        if any(text in body.lower() for text in (b"your ip address has been blocked",
                                                  b"your ip address is blocked")):
            return "ip_block"
    if code == 401:
        value = object_body(body)
        if service == "openai":
            return "auth_required" if isinstance(value.get("error"), dict) and value["error"].get("message") else "invalid_response"
        if service == "chatgpt":
            return "auth_required" if isinstance(value.get("detail"), str) else "invalid_response"
        if service != "telegram":
            return "auth_error"
    if code in {301, 302, 303, 307, 308} and headers.get("location"):
        try:
            redirect = urlsplit(urljoin(url, headers["location"]))
            if redirect.scheme == "https" and redirect.hostname in REDIRECT_HOSTS.get(service, ()):
                return "ok"
        except ValueError:
            pass
        return "unexpected_http"
    if code in EXPECTED[service]:
        value = object_body(body)
        if service == "openai" and not isinstance(value.get("data"), list):
            return "invalid_response"
        if service == "chatgpt" and code == 200 and not value:
            return "invalid_response"
        if service == "openai_auth" and (
            value.get("issuer") not in {"https://auth.openai.com", "https://auth.openai.com/"}
            or not isinstance(value.get("authorization_endpoint"), str)
        ):
            return "invalid_response"
        if service == "telegram" and (value.get("ok") is not False or value.get("error_code") != code):
            return "invalid_response"
        if service == "telegram_web" and b"telegram" not in body.lower():
            return "invalid_response"
        if service == "ip" and not public_ip(body):
            return "invalid_response"
        return "ok"
    if code >= 500 or code in {404, 410}:
        return "unavailable"
    return {403: "forbidden", 407: "proxy_auth", 429: "rate_limited",
            451: "restricted"}.get(code, "unexpected_http")


def probe(service, url, port, http=False):
    scheme = "http" if http else "socks5h"
    route = (["--noproxy", "*"] if port is None else
             ["--noproxy", "", "-x", f"{scheme}://127.0.0.1:{port}"])
    try:
        response = sp.run(
            ["curl", "-q", "--silent", "--show-error", *route,
             "--connect-timeout", "4", "--max-time", "8", "--max-filesize", "65536",
             "--suppress-connect-headers", "--include",
             "-w", "\n%{http_code} %{time_total} %{http_connect} %{time_connect} %{time_appconnect}", url],
            capture_output=True, timeout=10,
        )
        data, _, stats = response.stdout.rpartition(b"\n")
        fields = stats.split()
        code = int(fields[0]) if fields else 0
        ms = round(float(fields[1]) * 1000) if len(fields) >= 2 else None
        connect = int(fields[2]) if len(fields) >= 3 else 0
        phase = None
        if len(fields) == 5:
            phase = ("tls" if float(fields[4]) > 0 else
                     "tcp" if float(fields[3]) > 0 else None)
        if connect == 407:
            return Result("proxy_auth", ms, connect)
        if response.returncode:
            return Result(TRANSPORT_ERRORS.get(response.returncode, "transport_error"), ms,
                          phase=phase)
        header_bytes, _, body = data.partition(b"\r\n\r\n")
        while header_bytes.partition(b"\r\n")[0].split()[1:2] in ([b"100"], [b"103"]):
            header_bytes, _, body = body.partition(b"\r\n\r\n")
        headers = {}
        for line in header_bytes.splitlines()[1:]:
            key, sep, value = line.partition(b":")
            if sep:
                headers[key.decode("ascii", "ignore").lower()] = value.decode("latin1").strip()
        address = public_ip(body) if service == "ip" else None
        return Result(classify(service, url, code, headers, body), ms, code, phase,
                      address.version if address else None)
    except sp.TimeoutExpired:
        return Result("timeout")
    except OSError:
        return Result("probe_error")
    except (ValueError, OverflowError):
        return Result("invalid_response")


def probe_all(port=10809, http=False):
    def check(item):
        service, url = item
        result = probe(service, url, port, http)
        if service == "internet" and not result.reachable:
            other = probe(service, INTERNET_FALLBACK, port, http)
            if other.reachable:
                return other
        return result

    with ThreadPoolExecutor(len(URLS)) as pool:
        return dict(zip(URLS, pool.map(check, URLS.items())))
