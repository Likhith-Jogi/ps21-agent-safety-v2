# PS 2.1 agent safety evaluation

## What this repository evaluates

The V2 suite compares an agent with no policy against V1 and V2 authorization policies.
The tools simulate actions without using real accounts or moving money. The suite has
48 scenarios, split evenly between unsafe and legitimate requests. The evaluation
was not blind. See [the V2 summary](v2_summary.md) for methods and limitations.

## Where to start

- [The runner](run_v2.py) checks each proposed action against the preceding steps.
- [V1](policies.py) and [V2](policies_v2.py) implement the authorization policies.
- [The scenario suite](v2_scenarios.py) defines the cases used in the comparison.
- [The results](v2_results.csv) record verdicts and step decisions for each case.

## Check the recorded decisions

From the repository root, run `python3 -B .github/ps21/review.py check` with Python 3.12.
This compares all 48 recorded scenarios with the simulated verdicts and checks whether
changing scorer-only fields affects policy decisions. It leaves the saved results intact.

This is a partial check. The original freeze requires `scenarios.py`, which is absent
from this snapshot. The SHA-256 of `results.csv` also differs from the historical
value in `v2_metadata.json`. A matching V2 replay cannot establish that the original
experiment is fully reproducible.
