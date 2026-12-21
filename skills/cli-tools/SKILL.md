---
name: cli-tools
description: Command-line penetration testing tools installed in this container: nuclei (vulnerability scanner), sqlmap (SQL injection), impacket (Windows protocol toolkit), ligolo-ng (tunneling/proxy), schemathesis (OpenAPI/GraphQL API fuzzing). Use when a task needs active scanning, SQL injection testing, Windows credential/protocol work, pivoting through a compromised host, or property-based API testing against an OpenAPI/GraphQL schema.
allowed-tools: Bash(/app/data/tools/nuclei:*) Bash(python3:*) Bash(/app/data/tools/ligolo/*) Bash(/usr/local/bin/*) Bash(/app/data/tools/schemathesis-venv/bin/schemathesis:*)
---

# CLI Penetration Testing Tools

All tools live under `/app/data/tools/` (persistent volume, survives container recreation). Do NOT reinstall them; use the paths below.

## nuclei — vulnerability scanner (v3.11.1)

Binary: `/app/data/tools/nuclei`
Templates: `/app/data/tools/nuclei-templates` (14,225 templates, 88MB)

```bash
# scan a target with all templates (slow, use -tags or -t to narrow)
/app/data/tools/nuclei -u https://target.example.com -ud /app/data/tools/nuclei-templates -silent

# only misconfiguration checks
/app/data/tools/nuclei -u https://target.example.com -t /app/data/tools/nuclei-templates/http/misconfiguration/ -ud /app/data/tools/nuclei-templates -silent

# specific CVE
/app/data/tools/nuclei -u https://target.example.com -t /app/data/tools/nuclei-templates/http/cves/ -ud /app/data/tools/nuclei-templates -silent
```

Always pass `-ud /app/data/tools/nuclei-templates` so it uses the persistent template dir (the default location inside the container is lost on recreation). Add `-duc` to skip the update check on slow networks.

## sqlmap — SQL injection (1.10.x dev)

```bash
# test a URL parameter
python3 /app/data/tools/sqlmap/sqlmap.py -u "https://target.example.com/item?id=1" --batch --level 2

# test a POST body (capture the request first)
python3 /app/data/tools/sqlmap/sqlmap.py -u "https://target.example.com/login" --data "user=a&pass=b" --batch
```

Use `--batch` (non-interactive) so it never waits for input. Only run against targets the operator explicitly authorized.

## impacket — Windows protocols / credentials

Installed via pip; entry points are in `/usr/local/bin/` (e.g. `secretsdump.py`, `psexec.py`, `wmiexec.py`, `smbexec.py`, `GetNPUsers.py`, `GetUserSPNs.py`).

```bash
# dump hashes from a target (needs credentials)
/usr/local/bin/secretsdump.py 'DOMAIN/user:password@10.0.0.5'

# check for AS-REP roastable users (no credentials needed)
/usr/local/bin/GetNPUsers.py DOMAIN/ -dc-ip 10.0.0.5 -request

# Kerberoast SPNs
/usr/local/bin/GetUserSPNs.py DOMAIN/user:password -dc-ip 10.0.0.5 -request
```

## ligolo-ng — tunneling / pivoting (v0.9.2)

- Proxy (run on this machine): `/app/data/tools/ligolo/proxy`
- Agent (drop on the compromised host): `/app/data/tools/ligolo/agent`

```bash
# start the proxy (listens for agents, creates a tun interface)
/app/data/tools/ligolo/proxy -selfcert

# on the target host, connect back to the proxy
./agent -connect <this-host-ip>:11601 -ignore-cert
```

The proxy needs a `tun` interface; if it fails inside the container, run it on the host instead.

## surface-mcp — ASM platform bridge (installed, NOT active)

Installed at `/app/data/tools/surface-mcp-pkgs` (v0.3.0). It fronts ASM platforms (ARL / ScopeSentry / XingRin) but **no platform is deployed yet**, so it cannot start (it exits with "no platforms configured"). Do NOT register it as an MCP server until the operator provides a platform URL and credentials. When a platform exists, run it with `PYTHONPATH=/app/data/tools/surface-mcp-pkgs python3 -m surface_mcp serve` and the platform env vars (`SURFACE_ARL_BASE_URL`, etc.).

## schemathesis — property-based API testing / fuzzing (v4.33.4)

Binary: `/app/data/tools/schemathesis-venv/bin/schemathesis` (venv at `/app/data/tools/schemathesis-venv/`, persistent volume).

Reads an OpenAPI (2.0/3.x) or GraphQL schema, generates test cases for every operation, and checks responses against the spec (status codes, content types, response schemas) plus 5xx detection. The target API must be reachable from this container.

```bash
# test an API from its schema file (base URL required for file-based schemas)
/app/data/tools/schemathesis-venv/bin/schemathesis run /app/data/api.yaml --url http://127.0.0.1:8000 --max-examples 20

# test from a live schema URL
/app/data/tools/schemathesis-venv/bin/schemathesis run https://target.example.com/openapi.json --checks all

# explain a finding code (e.g. ST101)
/app/data/tools/schemathesis-venv/bin/schemathesis explain ST101
```

Use `--checks all` to enable every built-in check. Only run against APIs the operator explicitly authorized. If there is no schema, schemathesis cannot help — get or generate the OpenAPI/GraphQL schema first.
