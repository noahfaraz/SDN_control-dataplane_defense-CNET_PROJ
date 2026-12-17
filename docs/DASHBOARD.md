# Local live demonstration dashboard

The dashboard launches a fresh `lab.verify_mitigation` benign diagnostic through a signal-safe worker. It preserves the fixed two-switch, four-host topology, detector, thresholds, controller evidence writer and runner. The only new dependencies are Python standard-library modules. It needs the existing Ubuntu WSL environment and its pinned virtual environment; nothing needs installing.

## Start from Windows

Open **PowerShell** and paste:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Users\hp\Documents\ChatGPT\CNET projct\sdn-security\Start-Dashboard.ps1"
```

This starts the existing OVS service, launches the dashboard in Ubuntu, starts one defense-enabled diagnostic automatically and opens `http://localhost:8088` in your browser when the page is ready. Type the Ubuntu password if sudo prompts. Keep the terminal open. `ExecutionPolicy Bypass` applies only to this launcher process, not the machine's persistent policy.

To open the dashboard without automatically starting a simulation, append `-NoAutostart`. Optional launcher parameters: `-Distro SDN-Ubuntu-20.04` and `-Port 8088`.

If the automatic browser opening is unavailable, open that address manually. This is a local app; it needs the Ubuntu server running.

## Start manually

In PowerShell:

```powershell
wsl.exe -d SDN-Ubuntu-20.04 --cd "/mnt/c/Users/hp/Documents/ChatGPT/CNET projct/sdn-security"
```

Then in Ubuntu:

```bash
sudo service openvswitch-switch start
sudo /opt/sdn-lab/venv/bin/python -B -m lab.dashboard --autostart
```

Open `http://localhost:8088` in a Windows browser. Omit `--autostart` to wait for the Start button. Ctrl+C in the Ubuntu server terminal stops the current runner, lets its existing cleanup finish, and closes the server. A second dashboard cannot own the same output root. Another runner or occupied OVS/6653 port produces a visible error rather than destructive cleanup.

## Present the live run

1. In **Live simulation**, watch switches connect. Initial successful pings verify ordinary connectivity and are expected.
2. The runner sends finite UDP probes: h1 at 5/s and h3 at 1/s to h4. Diagnostic thresholds intentionally trigger on benign h1 traffic. h2 remains a fixed lab host.
3. Watch the data-plane alarm and h1 ingress highlight. Red means exact rule verification. Amber means a forwarding hold or uncertain state, including reconciliation; it does not prove a switch rule is active.
4. Observe cumulative probe delivery. h1 can lose probes; h3 is the reference. The network diagram animates observed status/rate changes, not individually captured packets. Measured rate plots show gaps when a complete valid cycle is unavailable.
5. The finite runner also checks switch reconnection, stops Mininet/Ryu and validates evidence. A normal run typically takes roughly 35–45 seconds, depending on the machine. The underlying watchdog is 90 seconds.
6. In **Run results**, inspect accepted whole-session delivery, per-rule interval delivery and rule timing. Use **Download summary** to save JSON in Windows. Select a completed recording to review earlier runs from this server session.
7. Return to Live simulation, choose **Defense disabled** and click **Run again** for a baseline. Only one run can execute at a time. Configuration changes apply to the next run.

**Stop** requests a graceful interruption. The interrupted recording has no accepted final result even if some telemetry or an evidence status file exists. Start stays blocked until the child exits and final handling finishes. Slow cleanup remains explicit; the dashboard does not force-kill Ryu or delete uncertain bridges/rules. If another bridge remains, inspect the terminal instead of assuming a successful reset.

## Interpret the results

- This is a fresh **live benign mitigation diagnostic**, not live A2/A3 attack generation. Existing synthetic A2/A3 replay remains a separate CLI capability.
- Low diagnostic thresholds intentionally exercise the existing rule path; they do not replace the provisional calibrated threshold sets.
- The result interval called `verified_active` by the existing evaluator extends from verification to **confirmed removal/absence**. A late removal or inventory confirmation can extend it past the switch's five-second hard timeout; some probes may arrive in that uncertain tail. Do not claim every probe in the whole interval must be dropped.
- First post-removal probe timing is a sampled forwarding observation, not the exact restoration instant. Actual counts and latencies can differ from the archived pair.
- CPU/RSS are not collected by this diagnostic, and switch capacity is unverified. The UI shows absolute sampled table entries and does not invent these missing values.
- Live values are provisional. Only return code zero plus the existing strict manifest, JSONL, sequence, count, clock, loss and omission checks produce a validated result. A failed rule lifecycle can be a valid recording with a reported issue; it is not a mitigation-success claim.

## Files and interfaces

- `lab/dashboard.py`: standard-library loopback HTTP server, fixed command supervisor, incremental read-only projection of current logs and strict final result handling.
- `lab/dashboard_worker.py`: early signal handling followed by the unchanged existing diagnostic.
- `lab/dashboard_static/`: offline HTML/CSS/JS. No external network or frontend packages.
- `Start-Dashboard.ps1`: Windows-to-WSL launcher and browser opener.
- `tests/test_dashboard.py`: isolated projection, supervisor and HTTP regression fixtures.

The server binds `127.0.0.1:8088`. Controls accept only defense selection or Stop, with loopback Host/Origin and a per-server page token. There is no arbitrary command, shell-input, topology-editing or filesystem-browsing API. The server runs with sudo because the existing Mininet runner needs root. The control interface must remain local.

Endpoints: `GET /api/state`, optionally `?run=RUN_ID` for a current-session completed run; `POST /api/start` with exactly `{"defense_enabled": true}` or `false`; `POST /api/stop` with `{}`. POST requires `Content-Type: application/json`, the page's `X-SDN-Token` and same-local-origin `Origin`. Fixed static paths are `/`, `/app.js`, `/style.css`.

Default artifacts live under `/tmp/sdn-dashboard-runs/`: one run directory plus a sibling `.console.log`. Completed runs also contain `dashboard-summary.json`, derived by the existing evaluator. A private owned output root is required. `/tmp` can be cleared by the OS; download/copy results that you want to retain. Browser history covers this server session; files survive server shutdown until the OS or user removes them. No existing research results are overwritten.

## Troubleshooting

- **OVS unavailable:** run `sudo service openvswitch-switch start` in the dedicated lab.
- **Existing bridges / port 6653 occupied:** finish the other Mininet/Ryu run. The dashboard will not clean up unknown resources automatically.
- **Port 8088 in use:** close the previous dashboard, or use `-Port 8089` in the launcher and open the matching URL.
- **Cannot open localhost:** keep the WSL server terminal open and try `http://127.0.0.1:8088`. Check the terminal's startup error first.
- **Read-only preview:** `--view-only` serves the UI without lab controls, useful for layout checks. It is not a simulation.
- **Run failed / evidence issue:** expand Terminal output. Keep the recording. No final success is inferred from partial logs.
