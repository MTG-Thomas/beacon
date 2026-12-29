# Security

## Report a problem privately

Use [GitHub private vulnerability reporting](https://github.com/MTG-Thomas/beacon/security/advisories/new)
when available. If GitHub does not offer that option, open an issue asking
for a private contact channel without describing the problem. Do not post
device captures, credentials, customer data, tokens or live addresses.

## Deployment boundaries

- Put the console behind a trusted, authenticated gateway. The manager
  assumes a trusted operator, and UI pages can list all organizations.
  Use separate deployments when operators must be isolated. Do not publish
  administrative, enrollment, relay or database listeners on the internet.
- Enforce TLS, provide dedicated database credentials and keep JWT
  authentication required for the management API. Restrict the collector
  route to signed POST requests at `/beacon/v1/observations`.
- Publish the [agent route](docs/live-refresh.md) on its own hostname and
  nothing else with it. Every request is signed with an enrolled key.
- Generate independent keys for each site and purpose. Mount secrets from
  protected storage. Collectors have authority to report for their site.
  If a key is lost, pause the affected collector and rotate that key.
- Use read-only device accounts, verify certificate pins independently and
  restrict reachability to approved targets. A relay can originate traffic
  from the probe's network. Limit its egress accordingly.
- Keep backups, keys and manifests outside the checkout. Protect the
  database, which contains durable inventory, trust and enrollment records.
  Test restores in isolation before relying on a backup.
- Treat incomplete or stale readings as unknown. Reconcile a missing
  delivery receipt with the original run before restarting a collector.

Only use these tools on systems you are authorized to manage. No device
access is needed to run the demo or unit tests.
