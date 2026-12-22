# Reverse-proxy configuration checker

A small, read-only Python CLI for checking the public DNS and HTTP(S) configuration
of a site you own or are authorized to assess. It checks HTTP-to-HTTPS redirects,
whether the HTTPS certificate is trusted by the local system, common security
headers, and response-header hints that may indicate a reverse proxy or CDN.

```sh
python3 proxy_check.py example.com
```

The checker makes ordinary requests to the site's root over HTTP and HTTPS. It
does not bypass authentication, proxy protections, or access controls; it does
not probe origin-server addresses or retrieve page contents. Proxy/CDN headers
are only clues and do not reliably identify the infrastructure.