# Data

Datasets live in `data/` and are never committed. Record the exact version or download date of each one here.

| Dataset | Where to get it | Local path | Version / date | Verified |
|---------|-----------------|------------|----------------|----------|
| can-train-and-test | Link in Lampe & Meng, *Computers & Security*, 2024 | `data/can-train-and-test/` | | ☐ |
| ROAD | Zenodo, linked from Verma et al., *PLoS ONE*, 2024 | `data/road/` | | ☐ |
| HCRL Car-Hacking | Hacking and Countermeasure Research Lab website | `data/car-hacking/` | | ☐ |

## To check on download

- [ ] can-train-and-test: CSV column names match `SCHEMAS["can_train_and_test"]` in `src/canids/parsers.py`
- [ ] can-train-and-test: how its unseen-vehicle split is defined, and whether it conflicts with calibration splits
- [ ] ROAD: license and file layout; which fabrication capture each masquerade capture was built from
- [ ] Car-Hacking: file format (it differs from can-train-and-test; add a schema)
- [ ] Total benign minutes per vehicle (decides which false-alarm rates can be reported)
