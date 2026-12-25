---
name: api-review
title: API surface review
description: Endpoint-focused review using captured exchanges, coverage gaps and header findings.
---
# API surface review

- Review the coverage ledger gaps first: endpoints present in the OpenAPI document without any
  captured exchange or finding deserve the first read-only probes.
- Keep probes to the methods and paths described in the specification; GET is always preferred.
- Record missing security headers and cookie flag problems from captured responses; they become
  verified findings through the `http_exchange` proof requirement.
- Check exposed configuration paths (`/.env`, `/.git/config`) with the bundled templates.
- Never attempt authentication bypass, password guessing, account creation or token forgery.
