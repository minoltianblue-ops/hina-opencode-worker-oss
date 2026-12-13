# Security policy

## Experimental status

This project is not a security-certified general remote executor. It is an experimental, macOS-centric worker whose live path has been exercised on the operator's own setup. Treat any deployment as your own responsibility to review.

## Report a vulnerability

**Do not post exploit details or secrets in a public Issue.** Use GitHub's private vulnerability-reporting form if enabled for this repository, or contact the repository owner privately.

## Deployment rules

- Keep the gateway bound to loopback or a Tailscale address. The gateway refuses other bind hosts; do not work around that check to publish it.
- Bearer tokens belong in operator-owned `0600` files outside the repository. Only token file paths are configured, never token values in config or code.
- Approvals are local-only by design. Do not add a remote approve tool, and do not expose `tools/hina-approve` over the network.
- Keep keys, session stores, SSH files, databases, tunnel profiles, and raw logs outside the repository.
- Run a dedicated OpenCode instance for the worker; do not adopt or reconfigure an interactive OpenCode process.
- Do not turn a transport retry or client timeout into a new model dispatch. Reconcile by `request_id` / job status first.
- Treat transport health, gate state, and an end-to-end job round trip as separate checks; none of them alone proves the others.
