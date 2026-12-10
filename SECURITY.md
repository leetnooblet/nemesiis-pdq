# Security policy

This repository is a **patch, verify, and hunt** playbook for CVE-2026-142748. The hunt script only looks for known leftover files, tasks, log *markers*, compiler leads, and patch-override switches. It does not send exploit requests, does not run a “confirm execution” scanner, and it does not print request URIs.

Please do **not** open issues or pull requests that include:

- Exploit code, PoCs, crafted request paths, or payloads
- Organization names, hostnames, IP addresses, usernames, emails, or logs with those fields
- Microsoft `.msu` binaries

If you believe a script here can harm a system when used as documented, open an issue that describes the failure mode without a payload.
