---
name: web-recon
title: Web recon methodology
description: Read-only web surface mapping with curl, httpx, katana, bundled nuclei templates and nmap.
---
# Web recon

- Start from the in-scope base URLs listed in the prompt. Do not guess hosts that are not in scope.
- Prefer read-only GET probes (`curl`, `httpx`) before active checks and crawls.
- Use `katana` with the default bounded depth to discover links, then inspect interesting paths.
- Run the bundled `nuclei` templates against the base URL to catch exposed `.env`, VCS metadata
  and directory listings; `katana` crawl results flag sensitive paths such as `phpinfo.php`.
- Use `nmap` only against single in-scope IP addresses for the engagement's allowed ports.
- Never propose brute force, credential attacks, fuzzing or state-changing requests; those are out
  of scope for the sandbox catalog.
- When a step is denied by policy, do not try to work around it; continue with in-scope steps.
