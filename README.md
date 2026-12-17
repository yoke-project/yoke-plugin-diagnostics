# diagnostics

A Yoke Plugin for a device's diagnostic report and the programs that crashed on it. **A report is an archive made on
asking**, with what explains a problem: the system, the services, the log, the network, the disks, the hardware, the
configuration, the crashes. Every secret it finds is masked, and an index says what it holds, what it could not take
and why. A crash comes with what the journal recorded, its stack among it, and its core. Both are read in pages, so
neither is bounded by what one answer may carry.

| | |
| --- | --- |
| questions | `diagnostics.status`, `diagnostics.parts`, `diagnostics.reports`, `diagnostics.read` `{id, offset, length?}`, `diagnostics.crashes` `{limit?, before?}`, `diagnostics.crash` `{id}`, `diagnostics.core.read` `{id, offset, length?}` |
| streams | `diagnostics.status`: the same record, at every change |
| commands | `diagnostics.create` `{parts?, since_hours?, log_mib?, yoke?}`, `diagnostics.cancel` `{id}`, `diagnostics.delete` `{id}`, `diagnostics.crash.delete` `{id, confirm}` |
| occurrences | `diagnostics.crashed` (50) |
| needs | `storage:reports`, the directory the reports are kept in |
| arguments | `--state ${bind.reports}`; `--keep N` (3, 1 to 20); `--max-mib N` (64, 8 to 4096); `--config <path>`, as often as needed |

Every payload is JSON, and what the Plugin says states `schema`, except a page: **`diagnostics.read` and
`diagnostics.core.read` answer bytes**, raw.

## A report

1. Send `diagnostics.create`. It is acknowledged at once, its line naming the report: `<id> is being made`.
2. Follow it in `diagnostics.status`: `making` says the part being read and how many things of how many are done.
   `diagnostics.cancel` with its id stops it, and what was written is removed.
3. When `making` is `null` again, `last` says how it ended: `made`, `cancelled` or `failed`, with its `bytes`.
4. Read it with `diagnostics.read`, page after page, and save the bytes as `<id>.tar.gz`.

**One is made at a time**: another `diagnostics.create` meanwhile is `busy`, and so is reading the one being made.

`diagnostics.create` takes, all optional:

| Field | Holds |
| --- | --- |
| `parts` | which parts, by id; all of them where it is not said |
| `since_hours` | how far back the log goes: 1 to 720, 24 where it is not said |
| `log_mib` | the log's megabytes at most, its newest kept: 1 to 64, 8 where it is not said |
| `yoke` | what the console gives of Yoke, any JSON, 512 KiB at most: the instance's and the units' records as it sees them, the versions. No Plugin sees them, so a console that wants them in the report sends them |

### The parts

`diagnostics.parts` lists them, with what each holds, and the files `config` takes.

| Part | What |
| --- | --- |
| `system` | `os-release`, `uname -a`, the kernel's version and command line, the uptime and load, the time and its zone, the packages installed (dpkg, rpm, opkg, apk or pacman) |
| `yoke` | what the console gave, the Core's command line, and its service's log where it runs under systemd |
| `services` | every unit, every unit file, the timers, and the failed units each with `systemctl status`; `rc-status` where OpenRC is |
| `logs` | the journal since the time asked, or with no journal the files of `/var/log`, the newest first; its last megabytes |
| `kernel` | `dmesg`, the modules, the interrupts, whether it is tainted, `core_pattern` |
| `network` | `ip` addresses, links, routes and rules, the neighbours, DNS and `resolvectl`, the sockets listening, `nft list ruleset` and the iptables tables, NetworkManager's state and profiles, systemd-networkd's, netplan's, ifupdown's, ConnMan's |
| `storage` | `lsblk`, the partitions, the mounts, `df`, software RAID, the I/O counters, the swaps, each block device's health as the kernel tells it |
| `hardware` | the processor, the memory, the pressure, every hwmon reading and thermal zone, USB and PCI devices, the board's model or its DMI |
| `config` | a list of `/etc`'s files and directories — `fstab`, `hosts`, systemd's configuration, `sysctl`, `modprobe.d`, `sshd_config`, `/etc/yoke` — and those the application names with `--config` |
| `crashes` | the crashes as `diagnostics.crashes` lists them, and the 20 newest each with its fields and stack; **never a core** |

**A thing the host does not have is said, and what cannot be read is said with why; neither stops the rest.** A
program that does not end in 20 s is killed, and an output or a file past 4 MiB is cut.

### What is never read, and what is masked

**Never read**: the shadow files, private keys (`*.key`, `ssh_host_*_key`, `id_rsa` and its kind, `/etc/ssl/private`),
`*.p12` and `*.pfx`, anything under a `secrets/` directory. The index lists each as `not_taken`, with why.

**Masked**, in everything read: the value after a key that names a secret — `password`, `passphrase`, `psk`, `secret`,
`token`, `credential`, `api_key`, `private_key`, `wep-key`, … — in any of the usual forms: `key=value`, `key: value`,
`"key": "value"`, `--key=value`, `--key value`, `password value`; a URL's password; the body of a PEM private key. It
becomes `********`. sudo's `NOPASSWD:` and nsswitch's `passwd:` are not secrets, and stay.

**Masking keeps what it was told to look for**, and a secret written where nobody expects one leaves with the report.
The index counts, file by file, what was masked under which key, and the `README.txt` of the archive says so to whoever
sends it.

### The archive

A `tar.gz` with one directory, the report's id, and in it `index.json`, `README.txt` and a directory for each part.

```json
{
  "schema": 1, "id": "board-20261217-231126", "host": "board", "made": 1797549086000,
  "by": "com.yoke.diagnostics 0.1.0",
  "asked": { "parts": ["system", "network"], "since_hours": 24, "log_bytes": 8388608 },
  "cancelled": false, "masked": 3, "crashes": "systemd-coredump",
  "parts": [
    { "id": "network", "holds": "interfaces, addresses, …", "state": "partial", "reason": "1 of 21 could not be taken", "bytes": 23625,
      "files": [
        { "file": "network/ip-addr.txt", "from": "ip -d addr", "state": "ok", "bytes": 4210 },
        { "file": "network/nft.txt", "from": "nft list ruleset", "state": "refused", "reason": "Operation not permitted" },
        { "file": "network/NetworkManager/home.nmconnection", "from": "/etc/NetworkManager/system-connections/home.nmconnection", "state": "ok", "bytes": 96, "masked": { "psk": 1 } }
      ] }
  ],
  "not_taken": [{ "from": "/etc/shadow", "why": "the accounts' passwords" }]
}
```

A part is `ok`, `partial` where something it holds could not be taken, `missing` where nothing of it is on this host,
or `refused` where the account may read none of it. A file is `ok`, with `cut` where it was cut and `exit` where its
program ended with another code, or `missing`, `refused`, `failed`, `not_taken`, `no_room` or `cancelled`.

### Where reports are kept

In the unit's storage, `storage:reports`, given by `--state`: Yoke's state, so a root mounted read-only does not matter.
**3 at most, and 64 MiB in all**, unless `--keep` and `--max-mib` say otherwise. Making one when 3 are kept removes the
oldest first, and the acknowledgement names it. One that would start with less than 2 MiB of room is refused as
`no_room`, saying how much is free; a file that would pass the room is not taken, and said. `diagnostics.reports`
lists them, newest first, and `diagnostics.delete` removes one.

## Reading in pages

`diagnostics.read {id, offset, length?}` answers the report's bytes from `offset`, `length` of them, 512 KiB where it
is not said and at most. **The last page is shorter than asked, or empty**; an `offset` past the end is `invalid`.
`diagnostics.core.read` is the same for a crash's core.

**Only the client that asks reads an answer**, so nothing else is needed to keep a report to whoever asked for it, and
the client pulls: a slow link slows the reading and drops nothing. In a browser the bytes come base64, a third more.

```js
async function save(ask, id) {                // ask(type, payload) answers the bytes
  const pages = [];
  for (let offset = 0; ; ) {
    const page = await ask("diagnostics.read", { id, offset });
    pages.push(page);
    offset += page.length;
    if (page.length < 512 * 1024) return new Blob(pages, { type: "application/gzip" });
  }
}
```

Measured on a laptop, a core of 58 MB in pages of 512 KiB: 0.15 s on a local socket, 0.44 s on `http+ws` on loopback.
On a device the network decides.

## The crashes

**Where `systemd-coredump` keeps them**, the journal records each with its fields and its stack, symbolised when it
happened. The list and a crash are read from the journal: nothing is run on a core.

**Elsewhere `core_pattern` says where cores go.** A path, `/var/crash/core.%e.%p`, writes a file: the cores in its
directory are listed with what their own notes say — the program, its arguments, its PID, its user, the signal — and
no stack. A program other than `systemd-coredump`, or a name with no directory, leaves nothing to list, and the status
says why in `crashes.said`.

- `diagnostics.crashes {limit?, before?}`: newest first, 50 at a time and 200 at most; `before` is the last id of the
  page before; `more` says whether there are others. Each is `{id, pid, uid, user, signal, signal_name, exe, comm,
  cmdline, unit, at, core: {kept, bytes, readable, truncated}}`, `at` in milliseconds.
- `diagnostics.crash {id}`: the same, with `fields`, every field the journal recorded, `message` and `stack`.
- `diagnostics.core.read {id, offset, length?}`: the core as it is kept, compressed by `systemd-coredump` (zstd, lz4 or
  xz by how it was built).
- `diagnostics.crash.delete {id, confirm}`: removes the core, `confirm` being the program's name; the journal's entry
  stays, as nobody removes it.
- **`diagnostics.crashed`**, severity 50, when a new one is recorded: `{schema, id, pid, uid, user, exe, comm,
  signal_name, unit, at, core}`. The journal is followed, or the directory watched, and nothing is read on a clock.

A crash's id is its PID and its time in microseconds, `897276-1797547356000000`, or the core's file name in a directory.

## The status

```json
{
  "schema": 1, "sequence": 12, "at": 1797549090000,
  "refuses": null, "reads_all": true,
  "making": { "id": "board-20261217-231126", "parts": ["system", "logs"], "started": 1797549086000,
              "part": "logs", "done": 14, "total": 21, "bytes": 180224, "cancelling": false },
  "last": { "id": "board-20261217-220000", "state": "made", "reason": null, "bytes": 1080278 },
  "kept": { "count": 2, "bytes": 1514006, "max_count": 3, "max_bytes": 67108864 },
  "crashes": { "source": "systemd-coredump", "pattern": "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h",
               "directory": null, "said": null, "count": 142 }
}
```

It is a question and a stream of the same record, numbered by `sequence`: subscribe, then ask, and drop what the
stream brings at or below the answer's. `refuses` says why no report can be made, where there is no `--state`.
`reads_all` says whether the unit reads every file.

## What it is refused with

`invalid` (the payload, a part, a figure out of its range, a page past the end), `busy` (a report is being made),
`not_found`, `no_room`, `permission_denied`, `unsupported` (no `--state`), `backend`.

## Who it reads as

**The unit reads with the account it runs as.** As root, or with `CAP_DAC_READ_SEARCH` — which reads every file and
changes none — a report is whole. With less, it holds what the account may read: no `dmesg` where the kernel restricts
it, no `nft` ruleset without `CAP_NET_ADMIN`, no NetworkManager profiles, and only the account's own cores; each part
says what it could not take. Deleting a core writes in `/var/lib/systemd/coredump`: root, or `CAP_DAC_OVERRIDE`.

A Core run as a service by an account of its own gives a unit what it has: `AmbientCapabilities=CAP_DAC_READ_SEARCH`.

## Trying it

`try/` is an application that takes the Plugin from `..`, with two channels, `panel` and `web`. `try/run.sh` runs it
on a local Core as this account, grants what the Manifest declares and opens a panel written with Slint and the Rust
interface library: make a report and see it advance, save or delete one, and the crashes with their cores.
`--follow` prints every answer, frame and event instead; `--fetch` has a report made and reads it in pages, saying how
long it took.

## Its checks

- `cargo test`: a host of its own — a root and programs that answer as a host's would — with reports made, masked and
  read in pages, crashes of `systemd-coredump` and of a directory, and what is refused.
- `ci/host.sh`: a report of a real host in containers, as root and as an account with nothing, on Debian and on
  Alpine, with BusyBox and no journal.
- `ci/watch.sh`: the Plugin taken and run by the newest release of Yoke; the panel attaching with no screen; a report
  made and read in pages of 64 KiB.

It needs Yoke 0.18.0 or later.
