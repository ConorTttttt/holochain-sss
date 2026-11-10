# RC2 manual verification procedure — Sprint 1 / G6 fallback

**Status:** Reproducible procedure documented, **not executed or independently witnessed** in this review. This is an alternative if GitHub's `Conductors` workflow remains unavailable on the default branch. It requires a Linux x86-64 host with Nix flakes enabled, sufficient disk (at least 12 GiB free for target builds **in addition** to the Nix closure), Git and authenticated read access to this private repo.

## Candidate selection and immutability

```bash
set -euo pipefail
CANDIDATE_SHA=b80e39f1edf67cf3f69d553cc922ed4b2397ba9d
mkdir -p ~/rc2-release-verify
cd ~/rc2-release-verify
git clone git@github.com:ConorTttttt/holochain-sss.git candidate
cd candidate
git checkout --detach "$CANDIDATE_SHA"
test "$(git rev-parse HEAD)" = "$CANDIDATE_SHA"
test -z "$(git status --porcelain)"
mkdir -p release-evidence
printf 'candidate_sha=%s\n' "$CANDIDATE_SHA" | tee release-evidence/provenance.txt
printf 'run_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a release-evidence/provenance.txt
uname -a | tee -a release-evidence/provenance.txt
nix develop --command rustc --version | tee -a release-evidence/provenance.txt
nix develop --command cargo --version | tee -a release-evidence/provenance.txt
```

Always fetch a fresh checkout or explicitly verify the full SHA. Do not replace it with a mutable branch name. Never `git push`, tag, release, merge, or edit the frozen candidate as part of verification.

## Required checks (stop and record any failure)

Every command is executed from the checked-out repository directory, using the flake's locked environment. Keep the shell in `set -euo pipefail` mode so `tee` does not conceal an upstream failure.

```bash
nix develop --command scripts/check-repo.sh 2>&1 | tee release-evidence/01-repository-integrity.log
nix develop --command cargo fmt --all --check 2>&1 | tee release-evidence/02-format.log
nix develop --command cargo clippy --locked --workspace --all-targets -- -D warnings 2>&1 | tee release-evidence/03-workspace-clippy.log
nix develop --command cargo test --locked 2>&1 | tee release-evidence/04-native-tests.log
nix develop --command cargo test --locked -p sss-holochain 2>&1 | tee release-evidence/05-adapter-tests.log
nix develop --command cargo test --locked -p sss-native --features insecure-dev-keyfile 2>&1 | tee release-evidence/06-dev-feature-tests.log
nix develop --command scripts/check-key-boundary.sh 2>&1 | tee release-evidence/07-dev-key-boundary.log
nix develop --command scripts/check-advisories.sh 2>&1 | tee release-evidence/08-advisories.log
nix develop --command scripts/build-happ.sh 2>&1 | tee release-evidence/09-build-happ.log
```

The GitHub fast CI job additionally covers native, development-feature and WASM-target Clippy variants; preserve its job URL in the verification record. If those commands must be rerun, copy them verbatim from `.github/workflows/ci.yml` at the candidate SHA.

## Full conductor suite and both demonstrations

```bash
# Use 3 repeats at minimum for a baseline, and record the chosen host/concurrency.
for rep in 1 2 3; do
  SSS_RESULTS_DIR="$PWD/release-evidence/conductor-run-$rep" \
    nix develop --command scripts/test-conductors-isolated.sh \
    2>&1 | tee "release-evidence/10-conductors-$rep.log"
done
nix develop --command scripts/demo.sh --check 2>&1 | tee release-evidence/11-both-demos.log
```

Both demonstration scenarios must be checked: 5 guardians with 2 offline recovers; 5 with 3 offline refuses recovery. The script `--check` evaluates both outcomes; do **not** interpret the deliberately refused recovery as a test failure.

## Artifact identity, report and audit trail

```bash
sha256sum dnas/sss/workdir/sss.dna workdir/holochain-sss.happ \
  | tee release-evidence/SHA256SUMS
printf 'final_head=%s\n' "$(git rev-parse HEAD)" | tee -a release-evidence/provenance.txt
# The generated files/logs are evidence, not material to commit into the frozen RC2 branch.
```

Record command exit codes, CI URL, Nix/flakelock version or revision, OS/arch, 3 conductor results, the printed DNA hash, file `SHA256SUMS`, UTC timestamps and the independent verifier's name/approval. Preserve logs and test artifacts in a protected audit location; do not upload core dumps, keys, decrypted shares, environment credentials or private DHT data to an unrestricted bucket.

If any command fails or is unavailable, report **FAIL/BLOCKED** along with logs, do not skip it or mark it passing. **No manual execution evidence has been attached yet**, so G6's fallback is documented but not proven.
