# Phase 2 runbook — Raspberry Pi (vehicle) + MacBook (RSUs) over Wi-Fi

Decisions behind this runbook: DECISIONS.md D15 (persistent load connections), D16 (two hosts
without SSH, clock check), D17 (energy). The Fabric lookup is replaced by a LOCAL credential store
on the Mac; every output says so.

## 0. Who runs what

| Host | Runs | Never has |
|---|---|---|
| **Mac** (RSU host) | RA setup, RSU-A, RSU-B (started by `bench/rsu_agent.py`), E1 (Mac), E4b, E6, joins and analysis | — |
| **Pi** (vehicle host) | vehicle, probe, load generators, E1 (Pi), E5 phases | RSU private keys, PR_RA, credential store |

- The two machines are operated **separately** (own keyboard and screen). There is no SSH, rsync or remote control.
- The only coordination is the Pi's experiment talking to the Mac's **agent** on the B-FAIL control port (`rsu_host_agent.port`, default 9010). The agent starts and stops the RSU side on request and accepts only the Pi's IP.
- Code, the vehicle credentials file and results move by **USB stick**.
- Each split run makes two folders with the same run id:
  - Pi: `results/raw/<pi-host>/<exp>/<RUN>`
  - Mac: `results/raw/<mac-host>/<exp>_rsu/<RUN>`

  After the Pi's results are copied to the Mac, `bench/split_join.py` joins them on the Mac.

---

## 1. One-time preparation

### 1.1 Network and IPs (both)
1. Put both on the same router. The Pi uses Wi-Fi. The Mac can use LAN or Wi-Fi; write down which, because it goes in the paper's setup table.
2. Find the IPs:
   - Mac: `ipconfig getifaddr en0` (Wi-Fi) or `ipconfig getifaddr en1`/`en5` (LAN adapter).
   - Pi: `hostname -I`.
3. Recommended: give both a fixed DHCP reservation in the router, so the config stays valid.

### 1.2 On the Mac
1. Commit everything (`git status` must be clean; the code zip refuses otherwise).
2. Create the Phase 2 config (the old `config/testbed.yaml` predates several sections):
   ```bash
   cp config/testbed.example.yaml config/testbed.yaml
   ```
   Edit `config/testbed.yaml`:
   - `rsu_a.host`, `rsu_b.host`, `rsu_host_agent.host`: **the Mac's IP**
   - `rsu_host_agent.allow_from: [<Pi IP>]`
   - `energy.meter_model`, `energy.meter_firmware`, `energy.meter_csv` (the column mapping, see 4.E5)
   - leave `clock.ntp_server: pool.ntp.org`, or set your router's IP if the router serves NTP. Both hosts query the same server.
3. RA setup with enough vehicles for the storm (E4a N up to 500):
   ```bash
   source .venv/bin/activate
   PYTHONPATH=src python -m net.ra_setup --k 500 --force     # writes state/ (RSU keys stay here)
   ```
4. Firewall: System Settings → Network → Firewall. Either allow incoming connections for `python3` (macOS asks on the first agent start; click **Allow**) or turn the firewall off for the session.
5. Power and sleep: connect the power adapter. Battery runs are excluded from the full profile. Keep the Mac awake with `caffeinate` (see 3).

### 1.3 USB stick: Mac → Pi
On the Mac (stick mounted at `/Volumes/USB`):
```bash
python tools/make_code_zip.py /Volumes/USB/bfail-code.zip            # tracked files + .git + config/testbed.yaml
PYTHONPATH=src python -m net.cred_export --out /Volumes/USB/bfail_vehicle_creds.json
```
- The zip never contains `state/`, `results/` or `.venv/` (checked).
- The credentials file holds only vehicles 0..K-1 (K = 500 with the default config), their login inputs and OBU state (D4), and the public beacon list. It holds no RSU private key, PR_RA or credential store (checked).
- If you change `config/testbed.yaml` later, re-make the zip. The agent refuses a run if the two hosts' config SHA-256, git commit or RSU public keys differ.

### 1.4 Pi setup (Raspberry Pi OS 64-bit)
```bash
sudo apt update
sudo apt install -y python3-venv python3-dev libgmp-dev libmpfr-dev libmpc-dev chrony git unzip
# code from the stick (path of the mounted stick: ls /media/$USER)
unzip -q /media/$USER/USB/bfail-code.zip -d ~/bfail-testbed && cd ~/bfail-testbed
git status --short                    # must print nothing (same commit as the Mac)
python3 -m venv .venv && source .venv/bin/activate
grep -v arkworks requirements.txt > /tmp/req.txt && pip install -r /tmp/req.txt   # Option B lib not needed
PYTHONPATH=src python -m net.cred_import /media/$USER/USB/bfail_vehicle_creds.json
python -m pytest -q                   # all green before measuring
```
Then delete `bfail_vehicle_creds.json` from the stick.

Per boot (not persistent):
```bash
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor          # performance
sudo iw dev wlan0 set power_save off && iw dev wlan0 get power_save  # Power save: off
vcgencmd get_throttled                                              # throttled=0x0
vcgencmd measure_temp                                               # heatsink/fan on; idle well below 60'C
timedatectl status                                                  # System clock synchronized: yes
chronyc tracking                                                    # Leap status: Normal
```
Close everything else on the Pi: no desktop apps, no other workloads.

---

## 2. Before EVERY experiment: clock check (both hosts)
- **Mac:** `python bench/clockcheck.py`
  - If it says NOT SYNCHRONISED, or the offset is close to the 100 ms limit, step the clock: `sudo sntp -sS pool.ntp.org`. Then rerun the check.
  - During Phase 1 preparation (2026-11-22) this Mac measured 30–80 ms behind pool.ntp.org, so expect to step it.
- **Pi:** `python bench/clockcheck.py --peer`
  - This prints the NTP status and offset, and the Pi↔Mac offset measured over the agent port. The agent must already be running (section 3).
- You don't have to run this by hand for the record: every experiment runs the same check itself and stores it in `meta.json` (`clock`, and on the Pi also `session.peer_clock`).
- A run **refuses to start** if a clock is not synchronised (|offset| > `clock.max_offset_ms`).

## 3. Start the agent on the Mac (once per session)
```bash
cd ~/…/bfail-testbed && source .venv/bin/activate
caffeinate -dims python bench/rsu_agent.py
```
- It prints its clock check, the beacon fingerprint, config hash and commit, then `RSU-host agent on <Mac IP>:9010 (allow_from [<Pi IP>])`.
- Leave it running. It logs every start and stop, and `[agent] REFUSED …` for a foreign peer.
- **Start order for every split experiment: the agent first (Mac), then the experiment on the Pi.**
- While a Pi experiment runs, don't use the Mac for anything else, and don't run Mac-only experiments (E1-Mac, E4b, E6).

---

## 4. Experiments

All Pi commands run in `~/bfail-testbed` with the venv active. `--profile full` writes `profile.json`, which analysis needs to treat a run as a paper run. Run one experiment at a time and do its checks before moving on.

Durations are the `python bench/run_all.py --estimate` values. Those per-unit costs were calibrated on this Mac over loopback; on the Pi over Wi-Fi expect them to be longer, so treat them as lower bounds.

| Exp | Where / start order | Command | Est. duration |
|---|---|---|---|
| E1 primitives | Pi alone; then Mac alone (agent idle) | Pi: `python bench/run_all.py --profile full --split --only E1` · Mac: `python bench/run_all.py --profile full --only E1` | ~1 min each (Pi longer) |
| E2 handshake | Mac agent → Pi | `python bench/run_all.py --profile full --split --only E2` | ~9 min |
| E3 failover | Mac agent → Pi | `… --split --only E3` | ~108 min (3600 trials) |
| E4a storm | Mac agent → Pi | `… --split --only E4a` | ~5 min |
| E4b store scale | Mac alone | Mac: `python bench/run_all.py --profile full --only E4b` | ~2 min |
| E4c throughput | Mac agent → Pi | `… --split --only E4c` | ~12 min |
| E4d load-latency | Mac agent → Pi | `… --split --only E4d` | ~4 min |
| E5 energy | meter logging → Mac agent → Pi | `… --split --only E5` | ~6 min + setup (60 s idle + 12 phases × (20 s + 5 s rest)) |
| E6 wire sizes | Mac alone | Mac: `python bench/run_all.py --profile full --only E6` | < 1 min |

What happens in each split experiment (all Pi-side, driven through the agent):

- **E2:**
  - Mac: RSU-A.
  - Pi: pings, then handshakes (fresh connection each); warm (gap 0) and cold (gap 500 ms) blocks.
- **E3:**
  - Mac: RSU-B, plus RSU-A in a respawn loop.
  - Pi: the measured vehicle heartbeats to RSU-A, sends CTRL_KILL on RSU-A's port, detects the failure and fails over to RSU-B.
  - Pi: the background load on RSU-B runs as a separate Pi process on persistent connections (D15).
- **E4a:**
  - Mac: RSU-B, plus RSU-A respawning.
  - Pi: the load generator (processes × asyncio vehicles).
- **E4c:**
  - Mac: per (workers W, run), the agent starts RSU-A with W workers.
  - Mac: worker counts follow the Mac's cores, which the agent reports.
  - Pi: load clients on persistent connections.
  - The agent marks the measured window on the Mac's clock.
- **E4d:**
  - Mac: per rate, a fresh RSU-A.
  - Pi: background on persistent connections; the probe uses a fresh connection per handshake.
  - The agent marks the probe window on the Mac's clock.
- **E5:**
  - Mac: RSU-A (handshake phase) and a discard sink (radio phase).
  - Pi: all phases, with markers in UTC.

### E5 energy — extra steps
1. Wire the inline USB-C meter between the PSU and the Pi. Set it to log at **≥ 10 Hz** to CSV, with timestamps in UTC or a known offset.
2. Start meter logging **before** the Pi command. Stop it after the Pi prints `wrote …/markers.json`.
3. Copy the meter's CSV **unchanged** into the Pi's run folder as `meter.csv`, next to `markers.json`. It goes there once the Pi results are on the Mac.
4. Fill `energy.meter_csv` in the config from the CSV header:
   - `timestamp` and `timestamp_format` (`unix_s`, `unix_ms`, `iso` or a strptime format)
   - `timezone` (for naive timestamps)
   - either `power`, or `voltage` + `current` (plus `current_scale: 0.001` if the current is in mA)
   - `clock_offset_s` if the logger's clock is known to be off

   Keep the config identical on both hosts. Changing it only for the analysis on the Mac is fine after the runs, because analysis does not compare hashes.
5. Mac: `python analysis/energy.py results/raw/<pi-host>/energy/<RUN>`. It writes `results/summary/energy_<pi-host>.{json,csv}` and `T_energy_<pi-host>.tex`.

### Checks after each experiment
On the host that ran it, open the run folder's `meta.json`:
- `"valid": true`, `"invalid_runs": []`. On the Pi this means `get_throttled` was 0x0 before and after every run; otherwise repeat the run.
- `clock.synchronized: true`; on the Pi also `session.peer_clock.offset_ms` well inside ±100 ms.
- `host.freq_governor: performance` (Pi); `host.power_source` is AC (Mac).
- Console failure counts:
  - E2: `N/N ok`
  - E3: `ok/n` per row; the failure list is empty or explained
  - E4a: stale = 0, all ok
  - E4c / E4d: `fail 0` / `bg failures 0`
- On the Mac, the agent log shows `finished <exp>/<RUN>`, not `ABORTED`. An aborted run is unusable; rerun it.
- After the join (section 5):
  - E2: `unmatched: 0` in every run
  - E3: `trials_ok_unmatched: 0`
  - E4a: `vehicle_rows_unmatched: 0`
  - E4c: `points_without_rsu_rows: []`
  - E4d: `rates_without_rsu_rows: []` and `probe_unjoined` 0
- E4c: check `saturated` per point after the join. The Pi (4 cores, slower crypto) may not saturate a multi-worker Mac. Unsaturated points are kept and flagged; then the Pi load generator is the limit, not the RSU, and the table must say so.

---

## 5. Results back: Pi → Mac, join, analysis
On the Pi:
```bash
cd ~/bfail-testbed/results/raw && zip -qr /media/$USER/USB/pi-results-$(date -u +%Y%m%d).zip "$(hostname)"
```
On the Mac:
```bash
cd results/raw && unzip -q /Volumes/USB/pi-results-<date>.zip && cd ../..
# copy each E5 meter CSV into its Pi run folder as meter.csv (unchanged)
for d in results/raw/<pi-host>/{handshake,failover,storm,throughput,load_latency}/*/; do
  python bench/split_join.py "$d"; done
python analysis/tables.py && python analysis/figures.py && python analysis/energy.py results/raw/<pi-host>/energy/<RUN>
python analysis/check_consistency.py      # internal sanity check only, not a paper table
```
`split_join.py` finds the matching `<exp>_rsu/<RUN>` folder on the Mac and adds the joined files to the Pi folder. It never edits raw files. The analysis reads the Pi folders; their role is `pi`, so the "Phase 1 shared host" note disappears.

Then decide D14's `rsu_b_warm_rate` from E4d (T5d last column: the lowest rate within 10 % of E2 warm). Record the choice in DECISIONS.md D14 and rerun E3 with it.

## 6. Troubleshooting
| Message | Fix |
|---|---|
| `RSU-host agent not reachable` | agent running? Mac firewall? `rsu_host_agent.host` = Mac IP? same Wi-Fi? |
| `peer not allowed` / `[agent] REFUSED` | the Pi's IP is not in `rsu_host_agent.allow_from` (IP changed? use a DHCP reservation) |
| `hosts do not match — config_sha256 / commit / beacon_fp` | re-make the code zip after editing the config or committing; re-export the credentials after a new RA setup |
| `CLOCK NOT SYNCHRONISED … Run refused` | Mac: `sudo sntp -sS pool.ntp.org`; Pi: `sudo systemctl restart chrony; chronyc tracking`; router blocking NTP → set `clock.ntp_server` to a reachable server on both |
| `Pi<->Mac clock offset … exceeds` | step both clocks as above, rerun `clockcheck.py --peer` |
| `<dir> already exists and is not empty` (agent) | two Pi runs with the same UTC second — just rerun |
| E4c/E4d `net:` failures | Wi-Fi drops / power save: `iw dev wlan0 get power_save` must be off |
