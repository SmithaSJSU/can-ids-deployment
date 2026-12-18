# CAN IDS Deployment Study
![CI](https://github.com/SmithaSJSU/can-ids-deployment/actions/workflows/ci.yml/badge.svg

**Deploying a CAN intrusion detector on a new vehicle: calibration data and embedded cost**

What does it take to move a CAN bus intrusion detector to a car it was not trained on? This project measures three things on one reproducible harness:

1. **Zero-shot transfer** – how much detection drops when a detector trained on one vehicle runs unchanged on another (all 12 directed pairs of the four can-train-and-test vehicles).
2. **Calibration** – how many minutes (0, 1, 5, 10) of the new vehicle's normal traffic bring performance back.
3. **Embedded cost** – latency, throughput and memory per detector on a laptop CPU and a Raspberry Pi, and whether each keeps up with a busy 500 kbit/s bus.

The result is a **deployment scorecard**: for each detector, per-attack recall after each amount of calibration, false alarms per hour, and runtime cost.

> Status: in progress (winter 2026–27). Go/no-go feasibility check on Dec 28, 2026.

## Detectors

| ID | Detector | Looks at | Status |
|----|----------|----------|--------|
| D1 | Per-ID timing rule | Gap between frames of each CAN ID vs. its benign range | Implemented |
| D2 | Payload rule | Byte values and rates of change outside benign ranges | Planned |
| D3 | Isolation Forest | Window-level timing and byte statistics | Planned |
| D4 | Small GRU forecaster | Next-frame prediction error per ID | Planned |

All detectors train on benign traffic only, so none needs attack labels from the target vehicle.

## Data

Datasets are **not** stored in this repository. Download them into `data/` (see `docs/data.md`).

| Dataset | Role |
|---------|------|
| can-train-and-test (Lampe & Meng, 2024) | All three research questions |
| ROAD (Oak Ridge, Verma et al., 2024) | Pipeline check against a published result |
| HCRL Car-Hacking | Positive controls per attack type |

## Evaluation rules (fixed before any training)

- Split by recording (capture), never by random frames or overlapping windows.
- Choose every threshold on benign validation captures only, then freeze it before touching attack data.
- Report results per attack type and per vehicle pair, never as one pooled score.
- Report each false-alarm operating point only where the benign test duration supports it.

## Secure engineering

A detector reads attacker-controlled data, so its own parser is attack surface. Malformed log lines are rejected cleanly, never crash the harness. Every push runs:

- **Unit tests** (pytest)
- **Coverage-guided fuzzing** of the parsers (Atheris)
- **Static analysis** (Bandit, Semgrep)

## Repository layout

```
src/canids/          harness code
  frames.py          validated CAN frame type
  parsers.py         strict CSV parsers per dataset format
  detectors/timing.py  D1 per-ID timing rule
tests/               unit tests
fuzz/                Atheris fuzz targets
docs/                plan, data notes, go/no-go checklist
data/                datasets (git-ignored)
results/             outputs (git-ignored)
```

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Scope

In scope: offline evaluation on recorded traffic, four detector families, CPU timing.
Out of scope: attacks on a real vehicle, adversarial evasion, claims about physical effects.

## Author

Smitha Soman – M.S. Artificial Intelligence, San José State University. Former embedded software engineer (engine ECUs, CAN communication) at Bosch and Navistar.

## License

MIT
