# QorHub end-to-end integration v2

`run_e2e.py` runs offline, builds a real fixture git repository under `--out`, writes one `qorhub.log.v0.6` spine with the writer package, executes the nine native package interfaces, and evaluates seven mutation cases. It writes `e2e-summary.json` and `e2e-summary.md`.

Run:

```sh
python ideas/agent-hub-e2e/run_e2e.py --out <empty-dir> --repo <qor-loop-checkout>
python -m unittest discover -s ideas/agent-hub-e2e/tests -v
```

The output directory intentionally retains the fixture repository, writer sidecar/lock files, reports, and mutation artifacts for inspection. No network or package installation is used. M12 is not rerun here; it was completed on MyTurn in T-0206 at `44ad177`.
