# Trying diagnostics

This directory is an application project that uses the Plugin in `..`: `yoke-compose` made it and
`add plugin .. --yes` took the Plugin into it. Nothing here is the Plugin, and taking the Plugin into
another application never takes this directory.

| Path | What it is |
| --- | --- |
| `yoke.yaml` | the application: the unit `diagnostics`, given the directory it keeps its reports in, the channel `panel`, a local socket for one client, and `web`, on loopback, for a browser's way of reading |
| `ui/` | the panel: an interface client written with Slint and the Rust interface library. It makes a report and shows it advance, saves a report or a crash's core by reading it in pages, deletes either, and lists the crashes, again whenever one is reported. It reaches the Plugin through the contract alone and links none of its code |
| `fetch/` | an interface client: it has a report made, or names a crash's core, reads it in pages into a file, and says how long that took |
| `follow/` | an interface client: it asks the questions, follows the stream and every event of the unit, and prints each as one line |
| `run.sh` | runs the application on a local Core, grants what the Plugin declares, and opens the panel; or follows the unit with `--follow`; or fetches a report with `--fetch` |

```sh
./run.sh                                  # the panel; closing it stops everything; it saves where it was started
./run.sh --read-only                      # the panel, with no command granted
./run.sh --follow --seconds 10            # one line per answer, frame and event, in place of the panel
./run.sh --fetch --parts system,network   # a report made and read into ./report.tar.gz
./run.sh --fetch --core <id> --page 131072
```

**The Plugin runs as this account**, so a report holds what this account may read, and the crashes listed are those
the journal shows it. **The report holds this host's own state**, its log and its configuration with their secrets
masked: look at it before sending it anywhere.

While it runs, from another terminal, with the instance `run.sh` names:

```sh
echo '{"parts": ["system", "storage"], "log_mib": 1}' |
  YOKE_INSTANCE=<instance> yoke unit command diagnostics diagnostics.create --input -
YOKE_INSTANCE=<instance> yoke unit ask diagnostics diagnostics.reports
```

The application's identifier is short on purpose: a socket's path is bounded at 107 characters, and the instance's
name, the unit's and the stream's are all in the longest one.
