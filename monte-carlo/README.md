# Module 9: Monte Carlo adversary simulation

NotLine Algorithm 1. Module 9 runs N walks per target and per strategy (MaxProb, Stealth, MaxPriv, Random)
over Module 8's action model. It reports the success rate R_σ, the traversal probability P_t,
choke points (P_t > 0.8) and the most common attack paths. See `CONTRACT.md`. It uses only
the Python standard library.

```bash
# pipeline: ... -> Module 8 (attack-model) -> Module 9
cd monte-carlo
python3 -m simulation.main                    # N = 10^5, writes data/simulation.json
python3 -m simulation.main --iterations 1000 --seed 1
python3 -m unittest -v                        # tests on a synthetic network
```
