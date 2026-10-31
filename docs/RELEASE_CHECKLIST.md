# Release checklist

For v0.1.0, an **experimental** developer release. Passing every gate does not make
this project production-ready. Evidence is in "Verification record" in `ROADMAP.md`.

## Gates

| Gate | Status |
|---|---|
| Clean-checkout build, native tests, WASM, DNA and hApp | Done locally |
| Conductor suite and both demonstration cases | Done locally |
| Mutation check and advisory review | Done locally |
| Key storage gated and documented | Done |
| Secret scan of history and tracked files | Done. Nothing found |
| Crate version 0.1.0; share, plan, packet and protocol formats all 1 | Confirmed, unchanged |
| Changes committed | Done, on `release/v0.1.0-rc.1` |
| `CI` workflow green on GitHub | Done for `8045d10`: run 41133834475. Must pass again on the tagged commit |
| `Conductors` workflow green on GitHub, or a recorded manual run on the tagged commit | **Open.** Cannot run until the workflow is on `main`. Clean-clone manual run recorded for `8045d10` |
| Heap-corruption abort disclosed | Done. Cause still unknown, so no public release |
| Restart test timing under load disclosed | Done |
| Decide repository visibility | **Open.** The repository is private |

## What CI covers

| Check | Runs |
|---|---|
| Integrity, locking, format, native and zome lints, native tests, key boundary, WASM and hApp | Automatically, on push and pull request |
| Advisories | Automatically, on push, pull request and weekly |
| Whole-workspace lint, conductor suite, both demonstrations | By hand, through the `Conductors` workflow |
| Mutation check, bundle reproducibility | By hand, locally |

Conductor tests are not on push because a run needs roughly 8 to 12 GB of target
directory and 30 minutes or more. Whether a hosted runner can finish is unknown,
especially for a private repository, whose runners have less memory. If it cannot,
pass a self-hosted label as `runner`, or run `scripts/test-all.sh` locally and record it.

## Steps

Run only with the owner's authorization. Each one publishes something.

```sh
# 1. Commit and push, then wait for CI.
git add -A
git commit -m "Prepare v0.1.0 experimental release"
git push origin main
gh run watch

# 2. Run the conductor suite against that commit.
gh workflow run Conductors -f repeats=3
gh run watch

# 3. Date the changelog, replacing "Unreleased", then commit and push that.

# 4. From a clean clone of that commit, in the flake's shell, build the bundles.
git clone https://github.com/ConorTttttt/holochain-sss release && cd release
nix develop
scripts/build-happ.sh     # Compare the DNA hash with ROADMAP.md if no zome changed.
sha256sum dnas/sss/workdir/sss.dna workdir/holochain-sss.happ > SHA256SUMS

# 5. Tag and release, marked as a prerelease.
git tag -a v0.1.0 -m "v0.1.0: experimental, unaudited, not production-ready"
git push origin v0.1.0
gh release create v0.1.0 --prerelease --verify-tag --title "v0.1.0 (experimental)" \
  --notes-file CHANGELOG.md dnas/sss/workdir/sss.dna workdir/holochain-sss.happ SHA256SUMS
```

Crates are not published: every package sets `publish = false`.
