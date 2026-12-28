# Real-workload false denials (SWE-bench instance)

Reproduces the G6 measurement against a real toolchain instead of handwritten tasks.

## Setup

Instance `django__django-10914` from SWE-bench Lite (`princeton-nlp/SWE-bench_Lite`),
repo `django/django` at base commit `e7fd69d051`. Python 3.9, because Django 3.0.dev
imports `cgi` and `distutils`, both removed in 3.12+.

```sh
git clone --filter=blob:none https://github.com/django/django.git
cd django && git checkout e7fd69d051
/usr/bin/python3.9 -m venv .venv39 && .venv39/bin/pip install -e .
.venv39/bin/python tests/runtests.py basic          # baseline, ungated: passes
```

## Method

`myos-run` supervises the test runner, gating every `openat` in the process tree through
`capsec`, and reports refusals grouped by path prefix. The grant is widened in three
stages, each stage being what an operator would plausibly write at that level of
understanding.

## Results

| grant | gated opens | refused | tests |
|---|---|---|---|
| repo only | 3 | **3 (100%)** | cannot start |
| + `/usr /lib /lib64 /etc` | 928 | 15 (1.6%) | fail |
| + `/proc /sys /dev /tmp /var/tmp` | 950 | 3 (0.3%) | **pass** |
| same grant, 6 test modules | 1065 | 3 (0.3%) | **pass** |

Refusals at stage 2, which is the actionable list for manifest authoring:

```
/proc/stat  /proc/self  /proc/sys      process and system state
/sys/devices                           cpu topology
/dev/null  /dev/urandom  /dev/tty  /dev/shm
/tmp  /usr/tmp  /var/tmp                scratch space
```

The three refusals that survive at stage 3 are `/.git/config` — git walking *upward* from
the working directory to the filesystem root looking for a repository. **The tests pass
anyway**, so these are speculative probes the program does not need.

## What this says

- **The naive grant does not fail gracefully, it fails immediately.** Granting an agent
  "its repository" does not grant it an interpreter. The first casualty is `ld.so`, before
  a line of program code runs — the same lesson as the earlier loader and `libgcc`
  findings, now at the level of a complete toolchain.
- **Once the runtime is granted, the false-denial rate is low** — 1.6%, then 0.3%. I
  predicted a bloodbath at this level and was wrong; the bloodbath is confined to the
  naive grant.
- **"Accesses a program makes" is not "accesses a program needs."** 0.3% of accesses were
  refused and the suite still passed. A false-denial rate counted from refusals alone
  would have reported a failure that did not occur, so outcome must be measured
  alongside it.
- **The needed-path list is short and mostly ecosystem-independent** — runtime, `/proc`,
  `/sys`, `/dev`, scratch. That is an argument that floor *inference* (the open Q2
  problem) is tractable for the runtime portion, even if the project-specific portion is
  not.

## Honest limits

One instance, one ecosystem, one architecture (aarch64). Test-suite access patterns are
not agent access patterns: a real agent also greps, reads documentation, and runs linters
and formatters. This is a lower bound on breadth. The `/.git/config` probes also show the
measurement is sensitive to the working directory, which a broader study would control for.
