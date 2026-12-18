# Status Sage Self-Hosted

A small, single-operator edition of Status Sage for checking the HTTPS endpoints you maintain. The hosted service has been retired. This is a fresh implementation with no hosted-service history, database, billing, or account integration. It records status and response time to SQLite, with a local read-only dashboard.

## Run

Requires Python 3.11 or later; no packages or hosted accounts are needed.

1. Copy `targets.example.json` to `targets.json` and list up to 12 public HTTPS URLs you own or are authorized to monitor.
2. Run `python statussage.py check` to record results. To repeat it, run the same command from your scheduler with the repository as its working directory. Schedule checks at a reasonable interval, such as every five minutes.
3. Run `python statussage.py serve` and open <http://127.0.0.1:8080/> from that computer. Do not expose this local-only dashboard on the public internet.
4. Run `python -m unittest -v` to test the project.

Checks send HEAD requests, verify TLS, and never follow redirects. They use IPv4 and refuse non-public address results and connect to the address that was checked. Only the local operator can add targets by editing the config file. Deploy with network-level outbound restrictions as additional protection. A redirect or endpoint that does not support HEAD is reported as non-success; configure the final URL. Check history older than 30 days is cleaned up on subsequent check runs. There are no alerts, accounts, or billing in this edition.

No license is granted by this README. Do not assume that public visibility grants redistribution rights.
