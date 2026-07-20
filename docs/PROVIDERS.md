# Provider coverage and status

This document records the provider review performed on 2026-07-20. A DNS zone
being present in an old multi-RBL website does not prove that it is still
operational, publicly queryable, or suitable for a high-severity Zabbix alarm.
The project therefore distinguishes active defaults, optional integrations,
combined replacements, and retired or unverifiable zones.

## Enabled by default

| ID | DNS zone | Targets | Notes |
|---|---|---|---|
| `spamhaus-zen` | `zen.spamhaus.org` | IPv4, IPv6 | Combined SBL, XBL and PBL result. Subzones are deliberately not queried again. |
| `spamcop-scbl` | `bl.spamcop.net` | IPv4 | SpamCop's public blocking list. |
| `0spam-main` | `bl.0spam.org` | IPv4 | Main 0spam DNSBL. |
| `0spam-realtime` | `rbl.0spam.org` | IPv4 | Automated realtime 0spam list. |
| `nosolicitado` | `bl.nosolicitado.org` | IPv4 | Public Spanish-language spam-source list. |
| `suomispam` | `bl.suomispam.net` | IPv4 | Main Suomispam IP list; all documented listing codes are recognized. |
| `suomispam-dbl` | `dbl.suomispam.net` | Domain | Suomispam sender/domain reputation. |
| `truncate` | `truncate.gbudb.net` | IPv4 | GBUdb's strict, automated Truncate list. |
| `zapbl` | `dnsbl.zapbl.net` | IPv4 | ZapBL IP reputation. |
| `calivent` | `dnsbl.calivent.com.pe` | IPv4 | Current public Calivent DNSBL Peru. |
| `mailspike-bl` | `bl.mailspike.net` | IPv4 | Combines Mailspike's zero-hour and bad-reputation levels. |
| `psbl` | `psbl.surriel.com` | IPv4 | Passive Spam Block List. |
| `fabel-spamsources` | `spamsources.fabel.dk` | IPv4 | Fabel spam-source list; queried through its bundled `8.8.8.8` resolver override. |
| `dronebl` | `dnsbl.dronebl.org` | IPv4 | Drone and compromised-host list. |
| `spfbl` | `dnsbl.spfbl.net` | IPv4, IPv6, domain | SPFBL address and sender-domain results. |
| `anonmails` | `spam.dnsbl.anonmails.de` | IPv4 | Anonmails spam-source list. |
| `s5h-all` | `all.s5h.net` | IPv4 | Combined s5h.net result. |
| `spamhaus-dbl` | `dbl.spamhaus.org` | Domain | Spamhaus sender-domain blocklist. |

Primary provider documentation: [Spamhaus DNSBL usage](https://www.spamhaus.org/faqs/dnsbl-usage/),
[SpamCop](https://www.spamcop.net/fom-serve/cache/351.html),
[0spam](https://0spam.org/check),
[NoSolicitado](https://www.nosolicitado.org/),
[Suomispam](https://www.suomispam.net/),
[GBUdb Truncate](https://www.gbudb.com/truncate/),
[ZapBL](https://zapbl.net/using),
[Calivent](https://dnsbl.calivent.com.pe/),
[Mailspike](https://mailspike.io/ip_verify/usage),
[PSBL](https://psbl.org/howto/),
[Fabel](https://www.spamsources.fabel.dk/),
[DroneBL](https://dronebl.org/docs/howtouse), and
[SPFBL](https://spfbl.net/en/rspamd/).

Resolver note: Spamhaus error responses in `127.255.255.0/24` are configuration
or access failures, never listings. A provider can define its own `resolver` in
the local JSON configuration when only that zone fails through the global
resolver. This is appropriate for a Fabel `SERVFAIL` workaround, but public
resolvers must not be used to bypass Spamhaus access requirements.

When a legacy Spamhaus query through its effective resolver returns
`127.255.255.254` or `127.255.255.255`, the installer disables ZEN and DBL in
the generated local configuration and prints a warning. It does not modify DNS
settings or install a local resolver. DQS and explicitly configured custom
resolvers take precedence over this safety check.

## Integrated but disabled

These definitions can be enabled in the local JSON configuration after their
requirements and alert semantics have been reviewed.

| ID | DNS zone | Why it is disabled |
|---|---|---|
| `barracuda-brbl` | `b.barracudacentral.org` | The querying resolver must be registered with Barracuda. |
| `abusix-combined` | `<key>.combined.mail.abusix.zone` | Abusix API key required; policy-only codes are treated as non-listing responses. |
| `abusix-domain` | `<key>.dblack.mail.abusix.zone` | Abusix API key required. |
| `spamrats-all` | `<key>.all.spamrats.com` | SpamRATS API key required; replaces Dyna, NoPtr and Spam with one query. |
| `uceprotect-level1` | `dnsbl-1.uceprotect.net` | Optional policy choice and provider terms should be reviewed. |
| `uceprotect-level2` | `dnsbl-2.uceprotect.net` | Lists provider network ranges, not only the monitored IP. |
| `uceprotect-level3` | `dnsbl-3.uceprotect.net` | Lists entire autonomous systems. |
| `backscatterer` | `ips.backscatterer.org` | Backscatter-specific rather than general sender reputation. |
| `blocklist-de` | `bl.blocklist.de` | Includes attacks on internet services beyond email. |
| `interserver` | `rbl.interserver.net` | Includes brute-force and web attackers as well as spammers. |
| `hostkarma` | `hostkarma.junkemailfilter.com` | Mixed whitelist, yellow-list, blacklist and informational return codes. |
| `zapbl-rhsbl` | `rhsbl.zapbl.net` | Active advertised-domain list, but validation listed several neutral reference domains; its broad policy is not a safe default sender-domain alarm. |
| `lashback-ubl` | `ubl.unsubscore.com` | Unsubscribe-compliance-specific; verify resolver reachability first. |
| `singularis` | `singular.ttk.pte.hu` | Regional/institutional list without an uptime guarantee. |
| `cymru-bogons` | `bogons.cymru.com` | Address-allocation diagnostic, not mail reputation. |
| `korea-services` | `korea.services.net` | DNS responds, but current authoritative documentation was not found. |
| `digibase-spambot` | `spambot.bls.digibase.ca` | DNS responds, but current authoritative documentation was not found. |
| `woody-blacklist` | `blacklist.woody.ch` | Current return-code documentation and a reliable test point were not found. |

Access and semantics references: [Barracuda registration](https://www.barracudacentral.org/account/login),
[Abusix production zones](https://docs.abusix.com/docs/guardian-mail/production-zones),
[SpamRATS lists](https://spamrats.com/lists.php),
[UCEPROTECT DNS zones](https://www.uceprotect.net/en/index.php?m=2),
[blocklist.de](https://www.blocklist.de/en/rbldns.html),
[InterServer](https://rbl.interserver.net/usage.php), and
[HostKarma](https://wiki.junkemailfilter.com/index.php/Spam_DNS_Lists).

## Covered by a combined query

The following screenshot entries are not queried separately because doing so
would duplicate an active combined provider query:

| Screenshot entry | Covered by |
|---|---|
| `sbl.spamhaus.org`, `xbl.spamhaus.org`, `pbl.spamhaus.org` | `zen.spamhaus.org` |
| `cbl.abuseat.org` | Spamhaus ZEN/XBL; the old CBL endpoint was retired |
| `z.mailspike.net` / “MAILSPIKE Z” | `bl.mailspike.net` |
| `dyna.spamrats.com`, `noptr.spamrats.com`, `spam.spamrats.com` | `<key>.all.spamrats.com` |
| “Abusix Mail Intelligence Blacklist”, “Exploit list” | `<key>.combined.mail.abusix.zone` |
| “Abusix Mail Intelligence Domain Blacklist” | `<key>.dblack.mail.abusix.zone` |

Spamhaus explicitly recommends ZEN instead of separate SBL/XBL/PBL queries.
See the [Spamhaus usage FAQ](https://www.spamhaus.org/faqs/dnsbl-usage/) and
the [CBL migration notice](https://www.spamhaus.org/resource-hub/dnsbl/update-for-composite-blocklist-cbl-users/).

## Not queried

### Retired or no longer useful

| Screenshot entries | Decision |
|---|---|
| All `*.dnsbl.sorbs.net` and `dnsbl.sorbs.net` zones | SORBS was shut down in June 2024. |
| `ix.dnsbl.manitu.net` | NiX Spam was shut down in January 2025. |
| `db.wpbl.info` | WPBL ceased operation in 2024. |
| `dnsbl.inps.de` | Service ended in 2020. |
| `virus.rbl.jp`, `short.rbl.jp`, “RBL JP” | RBL.JP ended in 2017. |
| `combined.abuse.ch`, `drone.abuse.ch`, `spam.abuse.ch` | Legacy zones; abuse.ch now publishes different threat feeds. |
| `ubl.lashback.com` | Obsolete hostname; the configured current endpoint is `ubl.unsubscore.com`. |

Retired zones are intentionally omitted: an empty or wildcarded dead zone could
otherwise look like a successful clean check. References include the
[SORBS shutdown announcement](https://www.mail-archive.com/postfix-users%40postfix.org/msg102408.html),
[NiX Spam status](https://www.dnsbl.com/2025/01/status-of-ixdnsblmanitunet-dead.html),
and the [RBL.JP closure notice](https://www.promark-inc.com/news/811.html).

### No safe current integration verified

The following screenshot entries were tested or researched but were not added
as executable checks because no current authoritative return-code contract,
stable public service, or unambiguous DNS zone could be verified:

- `cdl.anti-spam.org.cn` returned non-loopback public addresses for both listed
  and clean test names and is unsafe to interpret as a DNSBL.
- `dnsbl.anticaptcha.net`, `orvedb.aupads.org`, `proxy.bl.gweep.ca`,
  `relays.bl.gweep.ca`, `dnsbl.dnsbl.org`, `dynip.rothen.com`,
  `relays.nether.net`, `spamrbl.imp.ch`, and `wormrbl.imp.ch`.
- Legacy MXToolbox display names without a verified public contract: DRMX, HIL,
  HIL2, IBM DNS Blacklist, ICMFORBIDDEN, KEMPTBL, Konstant, MSRBL Phishing,
  MSRBL Spam, NETHERRELAYS, NETHERUNSURE, SCHULTE, SEM BACKSCATTER, SEM BLACK,
  SERVICESNET, SWINOG, TRIUMF, DAN TOR, DAN TOREXIT, and JIPPG.
- Invaluement ivmSIP and ivmSIP/24 are commercial services. Exact customer
  query namespaces and response contracts must come from the customer's
  subscription configuration, so no guessable placeholder is installed.
- “Sender Score Reputation Network” is not treated as a conventional public
  binary DNSBL and needs a separate licensed reputation integration.

If a provider publishes a new authoritative usage contract, add it to
`config/blacklist-checker.json` with its exact listed, non-listing, and error
response ranges and keep it disabled until a live test point succeeds.
