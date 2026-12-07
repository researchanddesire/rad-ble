# AGENTS.md - RadBLE

RadBLE is the shared ESP32 implementation and machine-readable contract for the Research and Desire BLE Control Protocol v1, used by the OSSM, RADR, DTT and LKBX firmware. `README.md` describes the protocol contract and how firmware integrates it.

## Branch and Release Policy

These rules are the same in every R+D repository (rad-app, OSSM, LKBX, DTT, RADR and RadBLE) and apply to everyone who changes this one, people and coding agents alike. The repository's own details follow them.

### What `main` and `staging` mean

- **`main` is production.** What is on `main` is what customers get: the live dashboard, the published documentation and the firmware release line. Treat every merge into `main` as a release. Firmware has one more manual step after `main`; see "Firmware releases after `main`" below.
- **`staging` is release-candidate work.** It holds finished, reviewed work that is waiting to go to production. `staging` is promoted to `main` as a whole, in one same-repository `staging` → `main` pull request, so everything merged into `staging` reaches production at the next promotion. Nothing is left out at promotion time: keep `staging` ready to ship.

### Which pull request your work needs

1. **A hotfix opens a pull request into `main`.** A hotfix is an urgent fix for a problem in production. Branch from `origin/main`, keep the change to the fix itself, and open a ready-for-review pull request into `main`. After it merges, `main` is carried back into `staging`.
2. **A feature opens a pull request into `staging`.** Features, improvements, non-urgent repairs, refactors and tooling are feature work. Branch from `origin/staging` and open a ready-for-review pull request into `staging` once the work is complete, tested and meant to ship. It is checked and tested before it is merged into `staging`. `staging` is merged into `main` when a release is due; do not open or merge a `staging` → `main` promotion unless AJ asks for one.
3. **Experimental or unfinished work opens a draft pull request into `staging`.** Prototypes, concepts, spikes, hardware concepts, work that still needs design or testing, and anything nobody has agreed to ship stay in a **draft** pull request into `staging`. A draft is never merged. Mark it ready for review only when the work is finished and meant to ship; from then on it is feature work. If you are not sure whether work is ready, leave it as a draft.

Never merge a draft, and never merge experimental work into `staging` just to keep it somewhere: the next promotion takes it to production. A promotion has already carried experimental work into `main` this way.

### Firmware releases after `main`

A firmware merge into `main` does not reach customer devices by itself. It allocates the next version, then builds, signs and publishes an immutable `validating` candidate. Once the candidate passes validation it becomes the latest build, on the Internal channel that only R+D devices follow. A person then checks it and promotes it by hand on the admin firmware page: Alpha (early testers), then Beta (wider testing), then Production (all customers). Never skip, automate or work around that step.

### In this repository

- Persistent branches are lowercase `staging` and `main`. Fetch before branching.
- RadBLE is a library, so a merge into `main` changes no device by itself. Releases are `v*` tags cut from `main` (semantic versioning; see `CHANGELOG.md` and "Compatibility" in `README.md`), and pushing a tag runs `release.yml`. Firmware picks up a release only when a firmware repository pins the new tag in `lib_deps`, and that firmware then goes through its own `staging`, `main` and manual firmware release steps above.
- Tag releases only from `main`, so a feature reaches a release once `staging` has been promoted.
- After a hotfix merges into `main`, carry `main` back into `staging` with a `main` → `staging` merge so the branches do not drift.
- Before opening a pull request, run what CI runs: `python -m unittest discover -s tests -v` (with `ARDUINOJSON_INCLUDE` set to a directory holding `ArduinoJson.h`) and `python scripts/generate_protocol.py --check`.
