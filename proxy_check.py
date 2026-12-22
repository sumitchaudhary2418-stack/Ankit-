#!/usr/bin/env python3
"""Read-only checks for the public HTTPS and reverse-proxy configuration of a site."""

import argparse
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request


TIMEOUT_SECONDS = 8
SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
)
PROXY_HEADERS = ("Via", "X-Cache", "X-Proxy-Cache", "X-Served-By", "CF-Ray")


class RedirectTracker(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        super().__init__()
        self.redirects = []

    def redirect_request(self, request, response, code, message, headers, new_url):
        self.redirects.append((request.full_url, new_url, code))
        return super().redirect_request(
            request, response, code, message, headers, new_url
        )


def parse_target(value):
    if "://" not in value:
        value = "https://" + value
    parsed = urllib.parse.urlsplit(value)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("enter a hostname or an http(s) URL containing only a hostname")
    if parsed.port not in (None, 80, 443):
        raise ValueError("only the standard HTTP and HTTPS ports are supported")
    return parsed.hostname.encode("idna").decode("ascii")


def resolve_addresses(hostname):
    results = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return sorted({result[4][0] for result in results})


def fetch(url):
    tracker = RedirectTracker()
    opener = urllib.request.build_opener(tracker)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "ReverseProxyConfigCheck/1.0", "Range": "bytes=0-0"},
    )
    try:
        response = opener.open(request, timeout=TIMEOUT_SECONDS)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.geturl(), response.headers, tracker.redirects


def check(hostname):
    print(f"Checking {hostname} (read-only; standard HTTP/HTTPS ports)")
    try:
        addresses = resolve_addresses(hostname)
        print("DNS addresses: " + ", ".join(addresses))
    except OSError as error:
        print(f"DNS lookup failed: {error}")
        return 1

    try:
        http_status, http_final, _, redirects = fetch(f"http://{hostname}/")
        print(f"HTTP: status {http_status}, final URL {http_final}")
        if http_final.startswith("https://"):
            print("PASS: HTTP redirects to HTTPS")
        else:
            print("WARN: HTTP does not end at HTTPS")
        for source, destination, status in redirects:
            print(f"  redirect {status}: {source} -> {destination}")
    except (OSError, urllib.error.URLError, TimeoutError) as error:
        print(f"HTTP check failed: {error}")

    try:
        https_status, https_final, headers, _ = fetch(f"https://{hostname}/")
        print(f"HTTPS: status {https_status}, final URL {https_final}")
        print("TLS certificate: accepted by the system trust store")
        for name in SECURITY_HEADERS:
            value = headers.get(name)
            result = f"{'PASS' if value else 'WARN'}: {name}"
            print(result + (f": {value}" if value else " is missing"))

        proxy_hints = [f"{name}: {headers[name]}" for name in PROXY_HEADERS if headers.get(name)]
        if proxy_hints:
            print("Reverse-proxy/CDN response-header hints (not definitive):")
            for hint in proxy_hints:
                print(f"  {hint}")
        else:
            print("No common reverse-proxy/CDN response-header hints found.")
        if headers.get("Server"):
            print(f"Server header: {headers['Server']}")
    except (OSError, urllib.error.URLError, TimeoutError) as error:
        print(f"HTTPS check failed: {error}")
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Read-only DNS, HTTPS, security-header, and reverse-proxy checks."
    )
    parser.add_argument(
        "site", help="hostname or URL for a site you own or are authorized to check"
    )
    args = parser.parse_args()
    try:
        hostname = parse_target(args.site)
    except (UnicodeError, ValueError) as error:
        parser.error(str(error))
    return check(hostname)


if __name__ == "__main__":
    sys.exit(main())
