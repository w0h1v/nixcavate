# `analyze`: from evidence to a triage package

`auto-parse` turns evidence into records. `analyze` goes one step further: it parses the
evidence the same way, runs every detector over the records and over a bounded selection of
files no parser reads, merges the timeline, and says what it looked at and what it could not.

```sh
nixcavate analyze -f uac-web01-linux-20261205.tar.gz -o case \
    --start 2026-12-01 --end 2026-12-06 \
    --timezone America/Chicago \
    --ioc iocs.yml --profile teamforge --rules my-rules/
```

Everything it reports is a lead with its evidence, its reasoning and a way to check it. It
does not decide what happened.

## What it writes

Into the output directory, beside the per-host folders and `manifest.json` of an
`auto-parse` run (records are always JSON Lines here):

| File | Content |
|---|---|
| `findings.jsonl` | One finding per line, the most severe first |
| `suspicious-files.jsonl` | One record per file that file triage listed |
| `artifact-hashes.csv` | SHA-256 of every file triage read |
| `timeline.jsonl` | The merged timeline, cut to `--start` and `--end` |
| `coverage.json` | What was collected, parsed and searched, per host and artifact |
| `summary.md` | The same for a reader: hosts and zones, findings by check, what was searched, gaps |
| `ioc-matches.jsonl` | With `--ioc-details`: every record that holds an indicator, as a finding |

`--compact` keeps only these files and `manifest.json`: once they are written it deletes the
parsed records of each host and the timeline's intermediate files, which are most of what a
run writes (several times the size of the evidence). `coverage.json` then has
`parsed_records_kept: false`, and `super-timeline` cannot be run on the directory again.

Exit codes are those of `auto-parse` (see [OUTPUT.md](OUTPUT.md)).

## Findings

```json
{"host":"web01","severity":"critical","confidence":"high","id":"exec-root-runs-world-writable-file",
 "detector":"execution-join","category":"privilege-modification","technique":"T1053.003",
 "tactic":"Privilege Escalation","title":"Root runs a file anyone can change",
 "time":null,"time_note":"the record has no time of its own; its file was last written 2026-12-05T02:00:00Z, so it is from then or earlier",
 "in_period":null,"artifact":"cron","source_path":"etc/cron.d/space","source_line":1,"source_offset":null,
 "reasoning":"a cron job run as root runs /usr/local/scripts/trim-cache (mode 0777, uid 0, gid 0, from the file listing): every account on the host can replace what root runs",
 "validation":"Read the file and compare it with a known-good copy; ...",
 "evidence":"{...the record, secrets redacted...}"}
```

| Field | Meaning |
|---|---|
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `confidence` | `low`, `medium`, `high`: how sure the check is that the thing is what it looks like |
| `id` | The check or rule that matched |
| `detector` | `command`, `persistence`, `execution-join`, `rule`, `sigma`, `ioc`, `file-triage`, `secret`, `aggregate`, `yara` |
| `technique`, `tactic` | ATT&CK, when one applies |
| `time` | When it happened, if the evidence says. Never invented |
| `time_note` | What bounds the time when the evidence gives none, or how far the time can be trusted |
| `in_period` | Whether `time` lies in `--start` to `--end`; `null` without a period or a time |
| `artifact`, `source_path`, `source_line`, `source_offset` | Where the evidence is, as in every record |
| `reasoning` | Why it matched |
| `validation` | What to look at to confirm or dismiss it |
| `evidence` | The record as JSON, with secret values replaced by `[redacted]` |

A shell history without timestamps gives findings with `time: null`. The file's modification
time is offered as an upper bound in `time_note`, not as the time of the command.

One check writes at most 500 findings for one host; the rest are counted in
`coverage.json` (`detection.findings_not_written`). An indicator is one finding for one
host, however many records hold it, and so is a program run from a hidden or temporary path:
the finding shows the earliest run and says how many there were and over what time. Such a
program under the hidden directory a development tool installs itself in (`.vscode-server`,
`.cursor-server`, `.nvm`, `.cargo/bin`, `.rustup`, `.pyenv`, `.sdkman`, `.local/bin`,
`.dotnet`) is `low` and not `medium`: that is where those tools run from, and also somewhere
a program can be put to pass for one. The commands the Qualys scanner runs over SSH, which
write to a hidden file under `/tmp`, are one `low` finding together.

A command is one finding for one check and host however many records hold it: `sudo` writes
one run to its own log, to the auth log and to the journal, and a job runs the same line
every hour. The finding shows the earliest record, and `reasoning` says how many records it
stands for, in which artifacts, and over what time. Process ids in `/proc/<pid>/` paths are
not part of what makes two commands the same. A built-in or user rule that matches a
process listing is likewise one finding per command line, because a collection lists the
running processes several times over.

## Detectors

**`command`** reads every artifact that holds a command line as a shell would (quotes,
pipes, `sh -c`, `sudo`, `env`): shell and tool histories, `sudo` logs and I/O logs, audit
`EXECVE` records, `auth.log` sudo lines, process listings, cron, at, systemd units, boot and
login scripts. It reports log and system destruction, history tampering, timestomping,
disabled logging, private-key and credential-store access, credential searches (SYSVOL and
Group Policy passwords included), credential dumping and cracking tools, setuid bits, file
capabilities, UID 0 accounts, sudoers and `authorized_keys` writes, Kerberoasting and AS-REP
roasting, directory enumeration, remote execution over SMB, WMI and WinRM, network scans,
reverse shells, download-and-execute, encoded payloads, and Java compiled or run from a
temporary directory. It also reports a search of the host for keys (`find` for `id_*`,
`*.pem`, `authorized_keys`: `command-key-search`) and the reading of several accounts' shell
histories at once (`command-history-harvest`).

Three things that look like attacks and are not are told apart. `find` under a log directory
that deletes only files at least an hour old (`-mtime +2`, `-mmin +360`) is log retention:
`command-log-retention`, `low`, where a `find` that deletes without that limit stays
`command-log-destruction`, `critical`. Writing to `/dev/tcp/<host>/<port>` without reading
back or joining it to a shell is a test of whether the port answers: `command-port-probe`,
`medium`, not a reverse shell. And `rm -rf *` removes what is in the shell's directory, which
the line does not name, so it is not the removal of a system directory. A script delivered by
a cloud agent (`cloud-remote-exec`) has no time in it; its finding and its timeline event take
the time the agent wrote the script file, and `time_note` says so.

**`persistence`** is the checks of [`persistence-hunter`](PERSISTENCE_HUNTER.md).

**`execution-join`** joins what root is set to run (cron and anacron jobs, systemd units,
`rc.local`, login scripts, `sudo` rules) to the owner and mode of the file it runs: a file
that is world-writable, writable by a non-root group, owned by another account, in a
directory others can write to, or missing. Owner and mode come from the collection's file
listing (the UAC body file) when there is one, else from the collected copy of the file;
`reasoning` says which. Without a file listing a missing target cannot be told, and
`coverage.json` says so. Private keys (by name: `*.key`, `id_rsa`, SSH host keys, keytabs,
`.pem` files under a `private` directory) and password-hash files that the listing shows as
readable by every account are reported as `secret-file-world-readable`; the listing has no
content, so a key named otherwise is not seen and a `.key` file that is not a private key
is reported (the DNSSEC trust anchors are left out). Setuid files outside the system directories are reported from the
listing; a file in a container image layer (`.../overlay2/<id>/diff/usr/bin/su`) is judged by
its path inside the image.

A file that grants access or runs at boot and was changed recently is
`persistence-file-recently-changed`: `authorized_keys`, units and drop-ins under
`/etc/systemd/system`, cron tables, `/etc/ld.so.preload`, `rc.local`, the sudo rules and
`/etc/profile.d` scripts, by the inode change time in the file listing. With a period,
"recently" is inside the period; without one it is within 30 days of the newest input of the
host, which is about when the collection was made. It is `medium` (`high` for root's
`authorized_keys` and `ld.so.preload`), with low confidence: the listing says that the file
changed, not what changed in it. A modification time more than a day older than the change
time is pointed out, as a file copied with its times or with its times set by hand has.

**`aggregate`** counts web and proxy requests per client: a client whose requests were almost
all answered 5xx (with the status distribution, `<NOSRV>` count, termination states, first
and last request, rate and most requested paths), repeated connection errors (TLS handshake
failures), and a backend with no server. With `--start` or `--end`, only the requests inside
the period are counted, so a finding marked `in_period` describes that period and nothing
after it; the client's requests outside it are given as a count with their first and last
time.

**`file-triage`** and **`secret`** are described below. **`rule`**, **`sigma`** and **`ioc`**
are the rules and indicators you give it, and the built-in rule pack.

## File triage

A parser reads the files it knows. An intruder's tools are not among them. Triage looks at:

- every regular file in `/tmp`, `/var/tmp`, `/dev/shm` and `/run/user`;
- code, archives and tool output (`.txt`, `.json`, `.ldif`, `.kirbi`, ...) in home
  directories, outside caches and package trees;
- credential stores anywhere (`.jceks`, `.jks`, `.p12`, `.kdbx`, `.kirbi`, `.ccache`,
  `vault.dat`), Group Policy Preference files, JBoss and WildFly `configuration`
  directories, and `.properties` and `.env` files under `/opt`, `/srv` and `/etc`.

Each file gets a record in `suspicious-files.jsonl`: `path`, `place`, `size`, `modified`,
`mode`, `uid`, `gid`, `setuid`, `setgid`, `world_writable`, `content_read`, `sha256`, `kind`
(`elf`, `script`, `java-class`, `java-archive`, `zip`, `text`, ...), `shebang`, `entropy`,
`executable`, `hidden`, `endpoints` (URLs and addresses written in it), `capabilities` (what
its strings suggest it can do), `credential_material`, `indicators` and `reasons`.
Configuration files are listed only when they hold credential material; those read and not
listed are counted in `coverage.json` (`files_read_not_listed`).

A program in a temporary directory is rated by what is around it. A shared library among
four or more in one tree (`/tmp/build-root/usr/lib64/*.so`), with nothing else to single it
out, is `low`: an unpacked package or a runtime's cache. A library on its own is `medium`. A
program, or a library that is hidden, setuid, names a numeric network address, has a
capability in its strings, or matches an indicator, is `high`.

It is bounded: `--max-file-size` (32 MiB) for one file and `--max-triage-size` (2048 MiB) for
the run. A file over either is listed with `content_read: false`. In a compressed tar, which
is read once from front to back, the same selection and budgets decide what is kept as the
stream goes by; `coverage.json` counts what was not kept. `--no-file-triage` turns it off.

## Credential material

Triage describes credential material and never copies it:

| What | Reported |
|---|---|
| Kerberos service tickets and AS-REP replies (`$krb5tgs$`, `$krb5asrep$`, and logs of tagged `\|`-separated lines such as `TGS_AES\|requester\|service\|account\|etype=18\|...` and `TGSERR\|...\|7(S_PRINCIPAL_UNKNOWN)`) | Account, realm, service, encryption type, line, a fingerprint; per file the counts by encryption type and the tool's error lines by Kerberos error code |
| Directory dumps (LDIF, `ldapdomaindump` JSON) | Counts: accounts, computers, service principal names, accounts without pre-authentication, LAPS and password attributes |
| Group Policy Preferences `cpassword`, auto-logon `DefaultPassword` | Account, line, length |
| PEM private keys | Key type, whether encrypted, a fingerprint |
| Credential stores (JCEKS, JKS, PKCS#12, KeePass, Kerberos caches and keytabs, JBoss vault) | Type, size, a fingerprint |
| Configuration secrets (`password=`, `<password>`, `clear-text="..."`, vault options) | Key, line, length, and whether the value is plaintext, masked, hashed or a reference |

A fingerprint is the first 16 hex digits of a SHA-256, given only for long random material
(keys, tickets, stores). Passwords get a length and no fingerprint, because a fingerprint of
a short secret can be guessed back.

The `evidence` of a finding is redacted the same way: passwords on command lines
(`-p`, `--password`, `user:password@host`), `KEY=value` secrets, hashes and keys are replaced
by `[redacted]`. **The parsed records in the per-host folders and the timeline are the
evidence as it is**: a password typed on a command line is in the shell-history record, as it
is in the history file. Handle the output directory like the evidence.

## Indicators

`--ioc FILE` takes YAML, or plain text with one value per line (`#` starts a comment):

```yaml
iocs:
  ips: [203.0.113.9]
  domains: [{value: bad.example, note: C2 from the vendor report}]
  hashes: [9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08]
  paths: [/tmp/ReadStore.class]
  strings: [zq7probe]
```

Every record and every triaged file (content, path and SHA-256) is searched, without regard
to case. An address, a hash and a domain must stand alone (`10.0.0.1` does not match in
`110.0.0.12`). Values under four characters are refused. `coverage.json` lists each
indicator as `matched` or `searched_no_match`.

An indicator gets one finding per host: how many records hold it, in which artifacts, from
when to when, how many inside and outside the period, and up to five of the records as
examples (those inside the period first) in `evidence`. `--ioc-details` also writes every
matching record to `ioc-matches.jsonl`. A triaged file that holds an indicator is a finding
of its own.

## Rules

`--rules PATH` takes a YAML file or a directory, in either of two formats. The built-in pack
(`crates/nixcavate/rules/builtin.yml`) is loaded unless `--no-builtin-rules` is given.

### nixcavate's format

```yaml
id: linux-log-destruction
title: Files deleted under /var
artifact: bash-history          # or a list; omit for every artifact
severity: critical              # info, low, medium, high, critical
confidence: high                # low, medium, high
attack: T1070.002
match:                          # all of these
  command_regex: '\bfind\s+/var\b.*-delete|rm\s+-rf\s+/var/log'
not:                            # none of these
  command_contains: /var/tmp
validation: Find the same command in the sudo log and audit records
```

A file holds one rule, a list of rules, or `rules: [...]`. `any:` takes a list of maps, one
of which must match. A key is a field with optional modifiers, written `field|contains|all`
or `field_contains`: `contains`, `startswith`, `endswith`, `regex`, `gt`, `gte`, `lt`,
`lte`, `exists`, `all` (every value, not any), `cased` (matching is otherwise without regard
to case). A plain value is equality; `*` and `?` in it are wildcards; a list is "any of".

Fields are the detection view's names, the same over every artifact, or any field of the
record itself:

| Field | Short name | From |
|---|---|---|
| `process.command_line` | `command` | histories, sudo, audit, process listings, cron, systemd, boot and login scripts |
| `process.executable`, `process.name`, `process.pid`, `process.parent.pid` | | audit, process accounting, process listings |
| `user.name`, `user.id` | | most artifacts |
| `source.ip` | `ip` | web, proxy, authentication and login records |
| `http.request.method`, `http.response.status_code`, `url.path`, `url.original` | `method`, `status`, `url` | web and proxy logs |
| `file.path` | `path` | file listing, file triage |
| `event.category`, `event.action` | | every artifact |
| `any` | | any text in the record |

### Sigma

A file with `detection` and `logsource` is read as a Sigma rule. What is supported: field
equality, lists, `contains`, `startswith`, `endswith`, `re`, `all`, `cased`, `exists`, `gt`
to `lte`, keyword lists, and conditions of `and`, `or`, `not`, parentheses, `1 of`, `any of`
and `all of` with wildcards and `them`. Tags give the technique and tactic; `level` the
severity; `status` the confidence.

A rule that needs anything else is **rejected with the reason and listed**, never loaded
with the unsupported part ignored: aggregation (`| count()`, `near`), `timeframe`,
correlation rules, `N of` above 1, a list of conditions, modifiers outside the list above
(`base64offset`, `cidr`, `windash`, ...), and rules on single audit `EXECVE` arguments
(`a0`, `a1`: arguments are parsed as one command line here).

Log sources map to artifacts: `process_creation` to the command sources, `webserver` and
`proxy` to the web and proxy logs, `auditd`, `auth`, `sshd`, `sudo`, `syslog` and `cron` to
their logs. On a record with a command and no image path (a history line),
`Image|endswith: /find` is also true of the command `find`.

A rule for a log source a Unix collection cannot hold (another product, file events,
network connections) is loaded and reported as **ineligible**, as is a rule whose artifacts
were not parsed in this run or whose fields no parsed artifact has. `--strict-rules` makes
any rejected rule stop the run instead.

`coverage.json` (`detection.rules.status`) lists every rule as `matched`, `no_match` or
`ineligible`, with the reason.

### YARA

A build with `--features yara` scans the triaged files with YARA-X rules
(`--yara-rules PATH`, `.yar` and `.yara` files). Rules are compiled once, before any evidence
is read, so `--strict-rules` stops at once on a rule file that does not compile, or of which
some rule does not. Without it the rules that compile are used and `partial` is `true`: a
file of which nothing compiled is in `rule_files_rejected` with the compiler's message, and
a file that lost some of its rules stays in `rule_files` with `partial`, `rules_declared`,
`errors` and `first_error`. A large public bundle is usually of the second kind: one file
with a few rules that import a module the build does not have. The build has the `console`,
`cuckoo`, `dotnet`, `elf`, `hash`, `lnk`, `macho`, `math`, `pe`, `string` and `time` modules,
and not `crx`, `dex`, `vt` or `zip`. When no rule compiles the detector is `not_searched`, not
`searched_no_match`. A file is scanned
for at most 20 seconds; a match is reported by rule name, namespace, tags and the rule's
`description` and `severity` metadata. Matched bytes are not copied into the finding.
`coverage.json` records each rule file with its SHA-256, the number of rules, and the files
scanned and timed out. A build without the feature refuses `--yara-rules` before reading any
evidence.

## Zones

Syslog lines and shell histories carry no zone. Getting the host's zone wrong moves every
one of them by hours. Each host's zone is decided, in order, from:

1. `--timezone ZONE` (an IANA name or a POSIX TZ string), for every host;
2. zone data in the evidence (`/etc/localtime`);
3. a zone name in the evidence (`/etc/timezone`, the `localtime` link, `/etc/sysconfig/clock`,
   a collected `timedatectl`), resolved in `--zoneinfo` or in the IANA database built into
   nixcavate, so it works on any analysis machine;
4. UTC, as an assumption.

`manifest.json` records the choice per host (`timezone_name`, `timezone_source`,
`timezone_confidence`). An assumed zone is a warning in every summary. `super-timeline` and
`analyze` refuse to merge several hosts when the zone of one was assumed, unless
`--accept-assumed-zone` is given.

## Profiles

`--profile` (also on `auto-parse`) adds an application's log paths to the artifacts that can
read them. Built-in: `teamforge` (its bundled HAProxy and Apache logs) and `jboss` (JBoss EAP
and WildFly access logs). A profile file:

```yaml
artifact_paths:
  haproxy-log:
    - /opt/vendor/app/log/haproxy/haproxy.log*
  web-access-log:
    - /srv/app/logs/**/access*.log*
```

## Coverage

`nixcavate coverage -d OUT` writes `coverage.json` for any parsed run; `analyze` writes it
with a `detection` section added. Each artifact of each host is in one of six states:
`not_collected`, `collected_empty`, `collected_unsupported`, `failed`,
`parsed_with_warnings`, `parsed`. With a period, each is also placed against it (`covers`,
`begins_after_period_start`, `ends_before_period_end`, `outside_period`, `no_events`).

`gaps` lists what the run cannot speak for, the heaviest first: an assumed zone, an evidence
family that was not collected (authentication, command history, process execution, ...), logs
that begin after the period starts or end before it ends, inputs that could not be read, and
shell histories without timestamps.

`detection.detectors` gives each detector a status: `matched`, `searched_no_match` (the
artifacts it reads were there, and nothing matched) or `not_searched` (nothing for it to
read). "No finding" means something only next to that.
