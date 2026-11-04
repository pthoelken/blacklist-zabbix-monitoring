# Blacklist Monitoring for Zabbix

Monitor multiple public mail-server IP addresses and sender domains against
DNS-based blocklists (DNSBL/RBL) and raise a Zabbix problem as soon as a valid
listing is detected.

The project supports **Zabbix 7.0 LTS and newer** and runs on the monitored mail
server through Zabbix Agent or Zabbix Agent 2. It requires Python 3 and `dig`, but
no third-party Python packages.

## Features

- Interactive installation from a single `wget` command
- Any number of IPv4 addresses, IPv6 addresses, and sender domains
- Automatic Zabbix low-level discovery of configured targets
- Separate items and triggers for every discovered target
- Parallel DNSBL queries with configurable timeout and resolver
- Automatic disabling of Spamhaus legacy zones when public DNS access is rejected
- Correct distinction between a clean result, a listing, and a failed check
- IDNA normalization for internationalized domain names
- No API keys or secrets stored in the repository
- Zabbix 7.0 YAML template with dependent items to avoid duplicate DNS queries

## Included blocklists

The default configuration contains 36 provider definitions. Eighteen are
enabled and safe to query without credentials:

| Target | Enabled lists |
|---|---|
| IPv4 | Spamhaus ZEN, SpamCop SCBL, 0spam Main, 0spam Realtime, NoSolicitado, Suomispam, GBUdb Truncate, ZapBL, Calivent, Mailspike BL, PSBL, Fabel Spamsources, DroneBL, SPFBL, Anonmails, and s5h.net |
| IPv6 | Spamhaus ZEN and SPFBL |
| Domain | Spamhaus DBL, SPFBL, and Suomispam DBL |

The remaining definitions cover providers that require registration or an API
key, aggregate neighboring networks, serve a specialized security purpose, or
could not be verified well enough for automatic alarms. They are installed but
disabled. This includes Barracuda, Abusix, SpamRATS, UCEPROTECT, Backscatterer,
blocklist.de, InterServer, HostKarma, LashBack, SINGULARis, Team Cymru,
Korea Services, Digibase, and Woody.

See [Provider coverage and status](docs/PROVIDERS.md) for the complete mapping
of the screenshot lists, replacements, access requirements, and retired zones.

There is no universal “world blacklist”. Receiving providers decide which
reputation sources they use. Bounce messages, DMARC reports, mail queues, and
mail-server logs remain essential when investigating delivery problems.

## Requirements

The target Linux host must already have:

- Zabbix Agent or Zabbix Agent 2 installed and configured
- root or `sudo` access
- outbound DNS access
- `wget` for the one-line installation command

The installer supports package installation through `apt`, `dnf`, `yum`,
`zypper`, and `apk`.

## One-line installation

Run this command on the mail server or other monitored Zabbix Agent host:

```bash
wget -qO- https://raw.githubusercontent.com/pthoelken/blacklist-zabbix-monitoring/main/install.sh | sudo bash
```

The installer reads its prompts directly from `/dev/tty`, so interactive input
continues to work even though the script itself is piped to Bash.

On a new installation, all targets are entered in one comma-separated field:

```text
IP addresses or domains: 203.0.113.10, 2001:db8::10, example.org
```

Spaces around commas are ignored. The installer validates, normalizes, and
deduplicates every entry before changing the Zabbix Agent configuration.

During an update, the installer displays all currently monitored targets and
asks whether more targets should be added:

```text
Existing monitored targets:
  - 203.0.113.10 (IP address)
  - example.org (domain)

Add more IP addresses or domains? [y/N]:
```

Press Enter or answer `no` to continue the update without changing the target
list. Answer `yes` to open one comma-separated input field for additional
targets.

### Review before execution

Piping a remote script directly to a privileged shell is convenient but should
only be done when you trust the repository and transport. To review the exact
script first:

```bash
wget https://raw.githubusercontent.com/pthoelken/blacklist-zabbix-monitoring/main/install.sh
less install.sh
sudo bash install.sh
```

### Non-interactive installation

Automation can provide a comma-separated target list through
`BLACKLIST_TARGETS`. On updates, these entries are added to the existing target
list:

```bash
wget -qO- https://raw.githubusercontent.com/pthoelken/blacklist-zabbix-monitoring/main/install.sh \
  | sudo env BLACKLIST_TARGETS='203.0.113.10,2001:db8::10,example.org' bash
```

## What the installer changes

The installer:

1. Detects Zabbix Agent or Zabbix Agent 2.
2. Installs Python 3 and `dig` when required.
3. Downloads the checker, default configuration, UserParameter, and template
   from `pthoelken/blacklist-zabbix-monitoring`.
4. Preserves and displays existing targets during updates, then optionally
   accepts additional comma-separated IP addresses and domains.
5. Tests Spamhaus access and disables ZEN and DBL with a warning if the configured
   resolver is rejected. It does not alter `/etc/resolv.conf` or install a DNS service.
6. Merges new provider definitions while preserving existing resolver, local
   provider overrides, credentials, and custom zones during reinstalls.
7. Creates timestamped backups before replacing existing project files.
8. Ensures the Zabbix Agent timeout is at least 10 seconds.
9. Restarts the agent and verifies target discovery as the `zabbix` user.

Installed paths:

| File | Path |
|---|---|
| Checker | `/usr/local/libexec/zabbix_blacklist_checker.py` |
| Configuration and targets | `/etc/zabbix/blacklist-checker.json` |
| UserParameter | `/etc/zabbix/zabbix_agent2.d/blacklist-checker.conf` or `zabbix_agentd.d` |
| Zabbix template copy | `/usr/local/share/blacklist-zabbix-monitoring/zabbix_template_mail_reputation_dnsbl.yaml` |

## Import the Zabbix template

The agent-side installer cannot import objects into the Zabbix frontend. After
installation:

1. Download
   [`templates/zabbix_template_mail_reputation_dnsbl.yaml`](templates/zabbix_template_mail_reputation_dnsbl.yaml).
2. Open **Data collection → Templates → Import** in Zabbix.
3. Import the YAML file.
4. Link **Template Mail Reputation by DNSBL** to the host on which the installer
   was executed.
5. Wait for the `blacklist.discovery` rule, or use **Execute now** on that rule.

Every configured target is discovered automatically. A separate Zabbix host per
IP address or domain is not required.

## Architecture

```text
Zabbix server or proxy
        |
        | blacklist.discovery
        v
Zabbix Agent host -> /etc/zabbix/blacklist-checker.json
        |
        +-> target 1 -> one JSON master item -> dependent items and triggers
        +-> target 2 -> one JSON master item -> dependent items and triggers
        +-> target N -> one JSON master item -> dependent items and triggers
                          |
                          v
                  local DNS resolver -> DNSBL providers
```

DNSBL zones for one target are queried in parallel. Each target produces one
JSON master item; status, listing count, affected zones, errors, duration, and
timestamps are extracted as dependent items without further DNS traffic.

## Included triggers

| Severity | Condition | Meaning |
|---|---|---|
| High | Listing count is greater than zero | At least one DNSBL lists the target |
| Warning | Error count is greater than zero | At least one DNSBL query is unreliable |
| Warning | No data for 45 minutes | The agent check no longer returns data |

A listing problem only closes after a complete, error-free check without a
listing. A resolver outage therefore cannot falsely close an existing reputation
incident.

## Managing monitored targets

The easiest way to add targets is to run the installer again. Existing targets,
resolver settings, and DNSBL-zone customization are preserved. The installer
shows the current targets and asks whether additional comma-separated entries
should be added.

To remove or replace targets, edit `/etc/zabbix/blacklist-checker.json`
manually and validate the discovery output as shown below.

Targets are stored in JSON:

```json
{
  "targets": [
    {"target": "203.0.113.10", "type": "ip"},
    {"target": "2001:db8::10", "type": "ip"},
    {"target": "example.org", "type": "domain"}
  ]
}
```

After a manual edit, validate the discovery output and then execute the Zabbix
discovery rule:

```bash
sudo -u zabbix /usr/local/libexec/zabbix_blacklist_checker.py \
  --discover --config /etc/zabbix/blacklist-checker.json --pretty
```

Removed targets remain in Zabbix for seven days by default. Change
`{$BLACKLIST.LLD.LIFETIME}` on the template or host to adjust this period.

## Testing on the agent host

Test discovery:

```bash
zabbix_agent2 -t blacklist.discovery
```

Test a specific IP address:

```bash
sudo -u zabbix /usr/local/libexec/zabbix_blacklist_checker.py \
  --target 203.0.113.10 --type ip \
  --config /etc/zabbix/blacklist-checker.json --pretty
```

Test a domain:

```bash
sudo -u zabbix /usr/local/libexec/zabbix_blacklist_checker.py \
  --target example.org --type domain \
  --config /etc/zabbix/blacklist-checker.json --pretty
```

Official Spamhaus test points:

```bash
# Listed IP test point
sudo -u zabbix /usr/local/libexec/zabbix_blacklist_checker.py \
  --target 127.0.0.2 --type ip \
  --config /etc/zabbix/blacklist-checker.json --pretty

# Listed DBL test domain
sudo -u zabbix /usr/local/libexec/zabbix_blacklist_checker.py \
  --target dbltest.com --type domain \
  --config /etc/zabbix/blacklist-checker.json --pretty

# Domain intentionally not listed by Spamhaus DBL
sudo -u zabbix /usr/local/libexec/zabbix_blacklist_checker.py \
  --target example.com --type domain \
  --config /etc/zabbix/blacklist-checker.json --pretty
```

A complete clean result contains:

```json
{"status":"ok","listed":0,"listed_count":0,"error_count":0}
```

`status=partial` or `status=error` is not proof that a target is clean. Inspect
the `errors` field first.

If `dig` reports a connection failure (exit code 9) or `SERVFAIL`, the checker
retries once over TCP using the same resolver selection. Both attempts share
the existing per-zone time budget (`timeout_seconds * tries + 2` seconds).
Access rejections, rate limits, and unexpected DNSBL response codes remain
errors. When `dig` switches between system resolvers, only its final DNS reply
is evaluated. Connection errors include the resolver selection and the `dig`
error text, including errors printed on standard output.

## DNS resolver and provider terms

An empty `resolver` value uses the resolver configured in `/etc/resolv.conf`.
Spamhaus should be queried through an attributable recursive resolver or an
approved DQS configuration. Large public resolvers may cause Spamhaus to return
`127.255.255.254`. The checker treats the complete `127.255.255.0/24` range as an
error and never as a listing.

Free use of the Spamhaus public mirrors is subject to its fair-use requirements.
Commercial or high-volume environments must determine whether DQS or a datafeed
license is required. Store any access key only in the local configuration, never
in Git.

### Enabling optional providers

Edit `/etc/zabbix/blacklist-checker.json` locally and change `enabled` to `true`
for the required provider. For an API-key zone, replace the
`replace-with-api-key` label first. Never commit that local file or its key.

Validate every change before restarting the agent:

```bash
sudo -u zabbix /usr/local/libexec/zabbix_blacklist_checker.py \
  --discover --config /etc/zabbix/blacklist-checker.json --pretty
```

Enabling UCEPROTECT Level 2 or Level 3, Team Cymru Bogons, blocklist.de, or
another aggregate/security list will still use the template's high-severity
listing trigger. Only enable such a list if that alerting policy is intentional.

Always review the current provider documentation:

- [Spamhaus DNSBL usage](https://www.spamhaus.org/faqs/dnsbl-usage/)
- [Spamhaus DNSBL fair-use policy](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/)
- [Spamhaus DBL documentation and test points](https://www.spamhaus.org/faqs/domain-blocklist/)
- [SpamCop DNS lookup documentation](https://www.spamcop.net/fom-serve/cache/351.html)

### Configure a dedicated resolver

Set `resolver` in `/etc/zabbix/blacklist-checker.json`:

```json
{
  "resolver": "192.0.2.53"
}
```

Keep the existing `targets`, `timeout_seconds`, `tries`, and `zones` fields in
the actual file.

An individual provider can override the global resolver. This is useful when a
local resolver returns `SERVFAIL` for one zone but must still be used for
Spamhaus. The bundled configuration therefore contains this override only for
the `fabel-spamsources` object:

```json
{
  "id": "fabel-spamsources",
  "resolver": "8.8.8.8"
}
```

The remaining fields of that provider object must stay in place. A zone-level
resolver always takes precedence over the top-level `resolver`. Re-running the
installer adds this default to older configurations unless the local Fabel
object already defines its own `resolver` value.

### Troubleshoot Spamhaus and SERVFAIL responses

The Zabbix query-error event shows a count. Read the target's **Error details**
item (`blacklist.errors`) to identify the failing provider and its error.
To repeat the check on the agent host with its actual configuration:

```bash
sudo -u zabbix /usr/local/libexec/zabbix_blacklist_checker.py \
  --target 192.0.2.42 --type ip \
  --config /etc/zabbix/blacklist-checker.json --pretty
```

Using Cloudflare as a domain's authoritative DNS provider does not mean that
the agent uses Cloudflare's public recursive resolver. The Spamhaus restriction
concerns the resolver used for the DNSBL query.

Test the exact resolver path used by the agent:

```bash
dig +short 2.0.0.127.zen.spamhaus.org A
dig 2.0.0.127.spamsources.fabel.dk A +noall +comments +answer
```

`127.255.255.254` from Spamhaus means the request was sent through a public,
open, or otherwise unattributable resolver. Do not point Spamhaus at Cloudflare,
Google, or Quad9 to work around it. Use a local full-recursive resolver with
attributable forward and reverse DNS, or configure Spamhaus DQS according to its
current documentation.

`SERVFAIL` for Fabel is a DNS resolution failure, not a listing. Compare the
system resolver with another resolver:

```bash
dig 2.0.0.127.spamsources.fabel.dk A +noall +comments +answer
dig @8.8.8.8 2.0.0.127.spamsources.fabel.dk A +noall +comments +answer
```

If only the system resolver fails, re-run the installer to apply the bundled
Fabel-specific resolver override. If every resolver fails, leave the warning
active and check the provider status instead of treating the target as clean.

### Automatic Spamhaus safety check

The installer queries Spamhaus' official listed test point through the resolver
path that the checker will use. If the response contains `127.255.255.254` or
`127.255.255.255`, the generated local configuration disables `spamhaus-zen`
and `spamhaus-dbl` and prints a prominent warning. The installer does not change
`/etc/resolv.conf`, install a recursive resolver, or create a system service.

The test is skipped when Spamhaus is already disabled or the existing local
configuration replaces the legacy zones with DQS/custom zones. Existing global
and zone-specific resolvers are tested directly. After configuring DQS or an
allowed resolver, set `enabled` to `true` for both Spamhaus providers and run
the installer again.

### Enable Barracuda BRBL

1. Register the resolver IP according to the current Barracuda Central rules.
2. Set `enabled` to `true` for `b.barracudacentral.org` in the local JSON file.
3. Run a direct check as the `zabbix` user before relying on the result.

## Adding another DNSBL

Only add a provider after reviewing its current terms and documented response
codes:

```json
{
  "name": "Example DNSBL",
  "zone": "dnsbl.example.net",
  "target_types": ["ipv4"],
  "listed_cidrs": ["127.0.0.2/32"],
  "error_cidrs": ["127.255.255.0/24"],
  "lookup_url": "https://dnsbl.example.net/lookup/{target}",
  "enabled": true
}
```

Valid target types are `ipv4`, `ipv6`, and `domain`. Never use an IP list as a
domain list or vice versa. Spamhaus DBL, for example, deliberately returns a
positive special response when queried with an IP address.

## Development checks

```bash
bash -n install.sh
python3 -m py_compile scripts/zabbix_blacklist_checker.py
python3 -m unittest discover -s tests -v
python3 -m json.tool config/blacklist-checker.json >/dev/null
```

Unit tests mock DNS responses and do not query blocklist providers. Run an
intentional integration test on the final agent host with its real resolver.
