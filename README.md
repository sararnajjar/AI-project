# AI-project
# Brute-Force and Credential-Stuffing Detection from Login Data

Course project, AI and Data Analytics (15350), Princess Sumaya University for Technology.

**Problem.** Attackers guess passwords (brute force) or try stolen username/password pairs (credential stuffing). We test whether an IP address on a known attacker list can be recognised from its login behaviour during one day.

## Dataset
Login Data Set for Risk-Based Authentication (Wiefling et al., 2022), 31.3 million logins, licence CC BY 4.0.

- Download (1.1 GB zip, 9 GB unzipped): https://github.com/das-group/rba-dataset/releases
- Zenodo record: https://doi.org/10.5281/zenodo.6782156

The dataset is not stored in this repository. The authors state that its values are synthesized from real logins, so it must not be used in production systems.

## How to run
```bash
pip install -r requirements.txt
python prepare_data.py path/to/rba-dataset.csv     # about 3 minutes, needs about 8 GB of memory
jupyter notebook login_attack_detection.ipynb      # Run All, about 2 minutes
```
`prepare_data.py` creates `ip_day.csv.gz` (14 MB). The notebook reads it, trains the models, and writes `figures/` and `results.json`.

## Files
| File | What it does |
|---|---|
| `prepare_data.py` | 31 million logins -> one row per IP address per day |
| `login_attack_detection.ipynb` | split, features, models, evaluation, error analysis |
| `results.json` | every number used in the report |
| `report/` | LaTeX report and figures |

## Main results (test months, Dec 2020 - Feb 2021)
| Model | Precision | Recall | F1 | ROC AUC |
|---|---|---|---|---|
| Rule (at least 5 failed logins) | 0.26 | 1.00 | 0.41 | 0.49 |
| Logistic regression | 0.33 | 0.82 | 0.47 | 0.68 |
| Random forest | 0.32 | 0.95 | 0.48 | 0.67 |
| Gradient boosting (chosen) | 0.33 | 0.81 | 0.47 | 0.68 |

On IP addresses never seen before, gradient boosting reaches ROC AUC 0.87.
