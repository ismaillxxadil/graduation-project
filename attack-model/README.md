# Module 8: feasible attack actions and attacker state

Lists every attack action that is feasible in the twin graph, with its prerequisites, effects
and an assumed probability. Module 9's Monte Carlo samples from this list. See `CONTRACT.md`.
It uses only the Python standard library.

```bash
# pipeline: Module 6 sync -> Module 7 -> Module 6 sync (attaches the CVEs) -> Module 8
cd attack-model
python3 -m attack.main          # writes data/attack_model.json and prints what is reachable
python3 -m attack.main --worst-case   # also counts labelled 'possible' CVEs -> data/attack_model.worst_case.json
python3 -m unittest -v          # tests, synthetic network
```

Edit `config/model.json` to change the entry, the targets or the assumptions.
