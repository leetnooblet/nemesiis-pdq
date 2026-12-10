# Security policy

This repository is a **patch, verify, and hunt** playbook for CVE-2026-142748. The hunt script only looks for known leftover files, tasks, log *markers*, compiler leads, and patch-override switches. It does not send exploit requests, does not run a “confirm execution” scanner, and it does not print request URIs.

[offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) also contains no exploit requests. Verify hashes before running any third-party checker. Do not submit TrustedSec-style “confirm execution” scanners here.

Please do **not** open issues or pull requests that include:

- Exploit code, PoCs, crafted request paths, or payloads
- Organization names, hostnames, IP addresses, usernames, emails, or logs with those fields
- Microsoft `.msu` binaries

If you believe a script here can harm a system when used as documented, open an issue that describes the failure mode without a payload.
