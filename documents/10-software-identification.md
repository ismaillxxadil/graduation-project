# 10. Better software identification: OS versions, client software and proven logins

## 1. The problem

The first full Thursday run of CIC-IDS2017 (document 9) found every host, but it described them poorly:

- **OS versions were weak: 3 of 8 right.** Most Windows hosts had only "Windows", and Ubuntu hosts only "Ubuntu".
- **Only servers got CVEs.** All 186 verified CVEs sat on the web server 192.168.10.50. The
  workstations run old Firefox, Internet Explorer and Java, but they had no CVEs. Software a host
  runs as a client was never looked up. The infiltration that the dataset records (a Vista PC opens
  a booby-trapped download) could not appear in the attack model at all.
- **552 services, most of them fake.** Every FTP data-channel port was counted as a service.
- **44 of 74 attack actions were `valid_account`.** That action was created for any flow to an
  auth port, even when the login was never shown to succeed.
- **The scorer was too lenient.** It counted "Ubuntu" as a correct answer for "Ubuntu 16.04".

## 2. What we changed

No lab hardcoding. Every rule reads only the evidence Zeek records.

| Module / file | Change |
|---|---|
| `network/config/lab.zeek` | The NTLM challenge carries the server's Windows version (major.minor.build). We log it as `Windows NT x.y.z` software of type `NTLM::OS`. Build 0 is skipped: Samba sends a fake "6.1" with build 0. |
| M5 `discovery/osfp.py` | New tables: Windows NT version → Windows release (`6.1` → 7, `10.0` → 10, …). The `Microsoft-CryptoAPI/x` and `Windows NT` text rules use them. The `apt-http/x` User-Agent gives the Ubuntu/Debian release (`1.2` → Ubuntu 16.04, …). |
| M5 `discovery/rules.py` | An FTP data port is not a service. An NTLM `success` or SSH `auth_success` creates a `login` evidence item. |
| M6 `graph/builder.py` | When two OS claims have the same score, the one with a version wins. Edges carry `login_evidence_ids`. A client User-Agent is treated as relayed only across a web hop: hosts that share an apt User-Agent over SMB/SSH keep their own claims. |
| M7 `enrich/main.py`, `kb.py`, `match.py`, `config/products.json` | OS targets are looked up with NVD part `o`. Every OS record is `possible` (`os_patch_level_unknown`), so OS CVEs count only in worst case. Client software (browsers, Java) becomes a target with its `protocol`. Versions compare without "update" and trailing zeros. A name that cannot be a CPE name gets no NVD query (it caused a 404). Records keep 5 evidence ids; the full list stays on the target (the file was 1.2 GB). |
| M8 `attack/rules.py`, `config/model.json` | New `exploit_client`: when a victim fetches from a server, the attacker who controls that server can hit the victim's browser CVEs (user interaction is assumed). `valid_account` now needs a proven login. Local OS CVEs give `exploit_local`, and remote OS CVEs need an observed OS-level protocol (`os_protocols`). |
| `datasets/cic-ids2017/score.py` | An OS version counts as right only if a number agrees (`16.04` fits `16`, `14.04` does not). |
| `control-panel` | `exploit_client` has an explanation and its own edge label. |

## 3. How it works

```
Zeek NTLM challenge ─► Windows NT 10.0.14393 ─┐
CryptoAPI / apt User-Agent ───────────────────┼─► M5 OS claim ─► M6 OS (versioned wins)
                                              │
browser User-Agent (client) ─► M7 client target ─► CVEs needing user interaction
                                                   │
victim ──fetches──► server (observed edge) ────────┴─► M8 exploit_client: server → victim
NTLM success / SSH auth_success ─► login evidence ─► M8 valid_account
```

OS CVEs are only `possible`: we know the release, not the patch level. They never enter the
observed attack model, only the labelled worst case.

## 4. How to run and check

```
env -u NEO4J_URI -u NEO4J_PASSWORD bash scripts/test-all.sh     # all suites
python3 -I datasets/cic-ids2017/test_score.py                    # scorer rules
```

In the panel, choose dataset `cic-ids2017` and run M4 to Score with Zeek day `thursday`. The new
`lab.zeek` has to be used for the Zeek step. The live lab sensors pick it up only after a restart.

## 5. Results and limits

CIC-IDS2017 Thursday, same M4/M5 input, panel run 20261214T124522 / 124727:

| Measure | Before | After |
|---|---|---|
| Services | 552 | 49 |
| OS family | 13/13 | 13/13 |
| OS version (stricter scorer) | 3/8 | 11/12 |
| Hosts with verified CVEs | 1 | 13 |
| Attack actions (observed) | 74 (44 `valid_account`) | 69 (24 `valid_account`, 15 `exploit_client`, 28 `exploit_remote`, 2 `exploit_local`) |
| DC feasible from the Vista PC | yes | yes, through a proven NTLM login |
| R, MaxProb (observed) | 0.2031 | 0.2105 |
| R, worst (observed / worst case) | — | 0.2189 random / 0.2422 maxpriv |
| M7 output | — | 94 MB, 57,591 records (was 1.2 GB) |

The infiltration hosts (the Vista PC 10.8 and the Mac 10.25) now get `exploit_client` actions. These
are the dataset's real attack paths: a victim opens content from a host the attacker controls.

**Held-out check: Monday.** The rules above were found by looking at Thursday. Monday was then run
with no code change (panel run 20261214T130155):

| Measure | Monday, before (doc 9) | Monday, after |
|---|---|---|
| Hosts found | 14/14 | 14/14 |
| OS family | 13/13 | 13/13 |
| OS version | 8/11 (old, lenient scorer) | 9/12 (strict scorer) |
| Services | 479 | 24 |
| Recorded attacks marked "seen" | — | 0 of 13 (correct: Monday has no attacks) |
| DC feasible from the Vista PC | — | yes; R MaxProb 0.3227 (observed), 0.4375 (worst case) |

The three Monday misses: the DC (the NT 10.0 limit below), and 10.17 and 10.51, whose only Monday
traffic says "Ubuntu" with no release (Firefox 31 User-Agent, JSch, Python-urllib). Thursday has their
apt User-Agent, Monday does not. That is missing evidence, not a wrong rule. Monday has no
`exploit_client` actions: the scope filter keeps only internal traffic, and on Monday the
workstations browse only the internet. R differs a lot between days (0.21 Thursday, 0.32 Monday),
because it depends on which flows each day happens to contain.

Limits:

- **NT 10.0 is ambiguous.** Build 14393 is both Windows 10 1607 and Server 2016, so the DC is shown
  as Windows 10. It is the one wrong version.
- **172.16.0.1 (the NAT firewall)** takes the OS of the clients behind it. It is not scored.
- **NVD's newer Windows names** (`windows_10_1607` and similar) are not queried. Only
  `windows_10` is, so some OS CVEs are missing from the worst case.
- **Client CVEs are many.** Firefox 31 alone has 2,356. The action count stays small because there
  is one action per (server, victim, software).
- The `lab.zeek` change is not active on the live lab sensors until they restart.
