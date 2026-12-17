# Foresight Link Sentinel

A passive inspection portal for public websites and app endpoints. The starter accepts and normalizes URL input only; no fetch, port scan, exploit attempt or private-network request is performed until a hardened resolver and consent gate are implemented.

## Scope
- URL normalization and public-host input checks
- Evidence-based findings and remediation notes
- SSRF-safe fetch architecture gate
- Optional agent and contract recommendations (draft only)
- Network-separated integration endpoints

## Network isolation
The portal has separate `PI_MAINNET_API_BASE_URL` and `PI_TESTNET_API_BASE_URL` settings. Selecting one network never falls back to the other. No cross-network copying of user, payment, entitlement, wallet or ledger rows is permitted.

## Local development
```bash
npm install
npm test
npm run lint
npm run build
```

Copy `.env.example` to `.env.local` and provide only approved server-side values. No private key or Pi Wallet seed belongs in this repository.

## Safety status
This is the isolated portal foundation. Features requiring user authorization, security review, Pi policy approval or a live provider contract remain disabled until their acceptance tests pass.


## Static package manifest review

The workspace can review a user-pasted `package.json` locally for install lifecycle hooks, download/dynamic-execution commands, floating dependency versions, direct Git/URL dependency sources and basic project metadata. It does not install packages, execute scripts, fetch a target, resolve dependencies or make a security verdict. It does not replace lockfile, source-code, dependency-advisory or runtime analysis.
