# The watch

| | |
| --- | --- |
| **Feature** | this Plugin against what Yoke last published |
| **Planning item** | yoke-project/yoke-plugin-diagnostics#1 |

## yoke-plugin-diagnostics:the-watch.01 — built and taken by the newest release of Yoke, the Plugin runs under its Core and answers its status

| Field | Value |
| --- | --- |
| **Cites** | specs/95.40 |
| **Level** | L3 |
| **Method** | check |
| **Not applicable in** | — |
| **Label** | blocking |
| **Precondition** | the newest published programs of Yoke |
| **Action** | build the Plugin, take it into `try/`, run it, grant `diagnostics.status`, its stream and `diagnostics.crashes`, and ask both |
| **Expected** | the instance comes up; the status says a report can be made and where the crashes are read; the crashes are answered |

## yoke-plugin-diagnostics:the-watch.02 — the panel in `try/ui`, built against the published library, attaches to the instance with no screen

| Field | Value |
| --- | --- |
| **Cites** | specs/70.9 · arch/90-sdks/07 §What each one is |
| **Level** | L3 |
| **Method** | check |
| **Not applicable in** | — |
| **Label** | blocking |
| **Precondition** | the instance of `.01`, running; X under Xvfb, and Slint's software renderer |
| **Action** | build the panel in `try/ui` and run it on the application's channel `panel` of that instance |
| **Expected** | within 60 s the panel says *Attached* — the window it draws and its stderr say the same — so a Slint panel written with the Rust interface library opens a Session on the published contract and reads its opening |

## yoke-plugin-diagnostics:the-watch.03 — a report is made and read in pages, whole

| Field | Value |
| --- | --- |
| **Cites** | specs/95.40 · arch/50-plugin-surface/08 §The figures this document sets |
| **Level** | L3 |
| **Method** | check |
| **Not applicable in** | — |
| **Label** | blocking |
| **Precondition** | the instance of `.01`, running |
| **Action** | grant `diagnostics.create`, `diagnostics.read` and `diagnostics.reports`; with the application's fetcher, ask for a report, follow it in the status, and read it in pages of 64 KiB |
| **Expected** | the report is made, and what is read, page after page until one is shorter, is a `tar.gz` longer than a page with `index.json` in it: more than one answer carries, read by the asker alone |
