# PortaPack Quartz Guard

A **BLE Physical-Layer Crystal-Spoof & Evasion Detector** — built as **both** a standalone **HackRF PortaPack Mayhem `v2.4.0` external app (`quartz_guard.ppma`)** and a **PC 8 MSPS Wideband Companion (`pc/quartz_guard_pc.py`)**.

While [Quartz Radar](https://github.com/mein9/portapack-quartz-radar) fingerprints BLE devices by their physical quartz crystal frequency offset (CFO), **Quartz Guard** hunts for transmitters actively trying to **hide, randomize, or spoof** their crystal offset using an SDR or custom low-level firmware.

<p align="center">
  <img src="docs/screenshot-clean.jpg" alt="PortaPack Quartz Guard v0.1.1 — clean real BLE crystals with flat green CFO sparkline" width="360">
  &nbsp;&nbsp;
  <img src="docs/screenshot-alert.jpg" alt="PortaPack Quartz Guard — flagged anomaly alerts with orange/red suspicion badges and jitter spikes" width="360">
</p>

*Left (`v0.1.1`): Clean real BLE crystals (`0! / 7 OK`) with a razor-flat green CFO sparkline (`Q:-4.6p`, `J:0.4`, `Max:0.2p`, `37:-5 38:-4 39:-4`). Right: Flagged anomaly state showing red/orange suspicion badges (`JC` / `CD`), jitter excursions on the sparkline, and forensic flag breakdown (local MAC addresses blurred).*

---

## What It Detects

Real consumer BLE hardware has a single quartz crystal driving both its 2.4 GHz RF carrier and its 1 Mbps bit clock, with constant-envelope GFSK modulation and slow thermal inertia. An attacker trying to disguise or clone a crystal offset leaves measurable physical-layer tells:

| Flag | Anomaly | Physical-Layer Tell | PortaPack | PC 8 MSPS |
|---|---|---|---|---|
| **`JMP`** | **CFO Step / Hopping** | Instantaneous packet-to-packet CFO jumps (`> 3.5 ppm`) faster than any real quartz crystal can thermally drift | Yes | Yes |
| **`JIT`** | **CFO Randomization** | Persistent high CFO variance (`> 2.2 ppm` EMA jitter) from per-packet frequency dithering | Yes | Yes |
| **`SCO`** | **Carrier vs. Bit-Clock Mismatch** | Divergent RF Carrier Offset (`CFO`) vs. 1 Mbps Symbol Clock Offset (`SCO`) — catches **stealth PLL-only frequency shifters** even when they hold a steady fake CFO | — | **Yes** |
| **`CHX`** | **Cross-Channel Scaling Error** | Divergent `ppm` between BLE channels `37 (2402 MHz)`, `38 (2426 MHz)`, and `39 (2480 MHz)` from fixed-Hz shifting or erratic per-channel spoofing | Yes | Yes |
| **`DRF`** | **Intra-Packet Frequency Chirp** | Frequency drift (`> 4.2 kHz`) between the first and second half of a single 300 µs BLE packet | Yes | Yes |
| **`AM`** | **Constant-Envelope AM Ripple** | Elevated amplitude ripple across a GFSK packet caused by SDR I/Q gain/phase imbalance or digital frequency shifting | Yes | Yes |
| **`DEV`** | **Modulation Deviation Anomaly** | Out-of-spec GFSK frequency deviation (`< 185 kHz` or `> 295 kHz`) common in misconfigured software transmitters | Yes | Yes |
| **`CLN`** | **Crystal-Clone Collision** | Two distinct transmitters sitting at the exact same `ppm` (`<= 1.2 ppm`) with mismatched deviation or AM ripple signatures | Yes | Yes |

---

## 1. PortaPack App (`quartz_guard.ppma`) — Quick Install (Stock Mayhem `v2.4.0`)

> Built directly against unmodified official **Mayhem `v2.4.0`** (`VERSION_MD5 = 0xa6685c6b`) — **no firmware reflash needed**.

1. Download **`quartz_guard.ppma`** from the [Releases](../../releases) page.
2. Copy it onto your PortaPack SD card at:
   ```
   /APPS/quartz_guard.ppma
   ```
3. Open **Receive -> Quartz Guard**.

### PortaPack Interface
- **Top Strip:** Channel selector (`Auto` hopping Ch 37/38/39 or fixed channel), RF `Amp` / `LNA` / `VGA`, Sensitivity (`Norm` / `High` / `Lab`), live RSSI/CH bars.
- **Action Row:** `All` / `Sus!` alert filter toggle, `<` / `>` target step, `Clr` reset, and live threat summary (`alerts! / clean OK`).
- **Sorted Threat Table (Top Center):** Highest-suspicion devices bubble to the top (`0–100%`, color-coded green / orange / red) with compact anomaly flags (`J V C D A M X`). Turn the rotary dial or tap any row to inspect.
- **Live CFO Sparkline (Mid Center):** Plots the last 32 packets' CFO around the device's mean (`±15 ppm`). A real crystal draws a **flat green line**; a CFO hopper/randomizer draws **jagged red spikes**.
- **Forensic Readout (Bottom 4 Lines):** Full flag list, exact `CFO`, `Jitter`, `Max Jump`, `Deviation (kHz)`, `Intra-packet Chirp (kHz)`, `AM Ripple (%)`, and per-channel `Ch37 / Ch38 / Ch39` comparison.

---

## 2. PC Wideband Companion (`pc/quartz_guard_pc.py`)

Unlocks **8 MSPS (8 samples/symbol)** sub-sample zero-crossing analysis to measure **1 Mbps Symbol Clock Offset (SCO) vs. Carrier Frequency Offset (CFO)** — catching stealth attackers who shift their PLL to a steady fake crystal offset without shifting their bit clock.

### Run the Built-In RF Physics Self-Test
Synthesizes 4 realistic 8 MSPS BLE GFSK scenarios (clean crystal, CFO hopper, stealth PLL-only CFO/SCO spoofer, and I/Q-imbalanced SDR spoofer) and verifies every detector:
```bash
python3 pc/quartz_guard_pc.py --selftest
```

### Live Modes
```bash
# Mode A: Direct HackRF 8 MSPS capture + live Web Dashboard (http://127.0.0.1:8095)
python3 pc/quartz_guard_pc.py --hackrf --web 8095

# Mode B: Attach to an already-running sdrtop / monasd instance
python3 pc/quartz_guard_pc.py --monas http://127.0.0.1:7373 --web 8095
```

Dependencies for `--hackrf` / `--selftest`: Python 3.9+, `numpy`, and `hackrf_transfer` (from `libhackrf` / `hackrf` tools). `--monas` mode uses Python stdlib only.

---

## Build PortaPack `.ppma` From Source

```bash
git clone https://github.com/mein9/portapack-quartz-guard.git
cd portapack-quartz-guard
./build.sh
```

Output: `dist/quartz_guard.ppma` (`~28.5 KB`, bundles both the `PQGD` M4F forensic baseband and M0 UI app inside Mayhem's 32 KB external-app slot).

---

## Honest Limits
- **High-end SDR spoofing:** A well-calibrated SDR that simultaneously resamples its 1 Mbps bit clock to match its fake `CFO`, flattens I/Q imbalance, and holds the fake offset steady across all three advertising channels can mimic a real crystal's CFO+SCO — though PA turn-on transients and multipath/RSSI correlation can still separate transmitters.
- **Noisy/weak packets:** Very weak packets near the noise floor (`< -88 dBm`) naturally show higher AM ripple and phase jitter; use `Norm` sensitivity in noisy rooms and `High` / `Lab` at close range.

## License
GNU General Public License v2.0 or later — see [LICENSE](LICENSE).
