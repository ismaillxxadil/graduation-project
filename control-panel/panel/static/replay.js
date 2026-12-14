// Monte Carlo replay for the graph explorer: the same rules as monte-carlo/simulation/engine.py walk(),
// in JavaScript, so a handful of attacks can be watched step by step. No DOM here, so node can test it.
// shortcut: its own seeded RNG, so a walk differs from M9's; the explorer shows M9's real numbers at the end.
"use strict";

const RANK = { none: 0, user: 1, root: 2 };

// mulberry32: small, seeded, good enough to pick moves
function seededRandom(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), a | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// NotLine eq. 6-9: how much an attacker style likes an action
function utility(action, target, strategy) {
  if (strategy === "maxprob") return action.p;
  if (strategy === "stealth") return action.alpha / (target.noise || 1);
  if (strategy === "maxpriv") return (target.priv_level || 1) * action.p;
  return 1;
}

// model: the panel's m8 view for one mode ({actions[{p, alpha, tid, needs, effects}], assets, initial}).
// Returns one entry per walk: {steps: [{action, ok, held, options}], reached, end}.
function replayWalks(model, target, strategy, walks, seed, lmax = 32) {
  const assets = Object.fromEntries(model.assets.map((a) => [a.asset_id, a]));
  const moves = model.actions.map((a) => ({
    action: a, w: utility(a, assets[a.tid] || {}, strategy),
    needs: a.needs.map(([x, l]) => [x, RANK[l]]), gives: a.effects.map(([x, l]) => [x, RANK[l]]),
  }));
  const rnd = seededRandom(seed), out = [];
  for (let w = 0; w < walks; w++) {
    const held = Object.fromEntries(Object.entries(model.initial).map(([x, l]) => [x, RANK[l]]));
    const steps = [];
    let end = "lmax";
    while ((held[target] || 0) < RANK.user && steps.length < lmax) {
      // a move is open when its needs hold and it raises some privilege (Adj(Current) \ Path)
      const open = moves.filter((m) => m.needs.every(([x, r]) => (held[x] || 0) >= r) && m.gives.some(([x, r]) => (held[x] || 0) < r));
      const total = open.reduce((s, m) => s + m.w, 0);
      if (!total) { end = "stuck"; break; }
      let x = rnd() * total;
      const pick = open.find((m) => (x -= m.w) < 0) || open.filter((m) => m.w > 0).at(-1); // eq. 10: P = U / ΣU
      const ok = rnd() < pick.action.p;
      if (ok) for (const [a, r] of pick.gives) held[a] = Math.max(held[a] || 0, r);
      steps.push({ action: pick.action, ok, held: { ...held }, options: open.length });
      if (!ok) { end = "failed"; break; }
    }
    const reached = (held[target] || 0) >= RANK.user;
    out.push({ steps, reached, end: reached ? "reached" : end });
  }
  return out;
}

if (typeof module !== "undefined") module.exports = { replayWalks, seededRandom, utility };
