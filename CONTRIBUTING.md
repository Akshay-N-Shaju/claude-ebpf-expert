# Contributing to claude-ebpf-expert

Thanks for helping. This project is an agent skill for eBPF work in C and Rust. Good
contributions include new lint rules, fixes for false positives, corrected kernel facts, better
templates, and new evals.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to contribute

- **Report a bug or wrong fact**: open a *Bug report* issue. For wrong kernel versions or API
  details, link the kernel commit or documentation.
- **Lint false positive or missed problem**: open a *Lint rule issue* with the smallest source
  that shows it.
- **Propose a new rule, reference or template**: open a *Feature request* first, so we can agree on
  scope before you write code.
- **Pick up work**: issues labelled `good first issue` or `help wanted`.

## Branching strategy

We use a simple trunk-based flow:

- `main` is protected and always releasable. Nobody pushes to it directly; every change goes
  through a pull request.
- Create a short-lived branch from the latest `main`, named `<type>/<short-description>`:
  - `feat/` new capability (rule, template, reference)
  - `fix/` bug fix (including lint false positives)
  - `docs/` documentation only
  - `rule/` a new or changed lint rule
  - `ci/` workflows and tooling
  - `chore/` maintenance
  - Examples: `rule/mem007-vla-detection`, `fix/loop002-while-false-positive`, `docs/lsm-hooks`
- Keep a branch to one topic. Rebase on `main` instead of merging `main` into it.
- Branches are deleted automatically after merge.
- Releases are tags on `main` (`v0.x.y`, semantic versioning).

## Commits

- Make small, focused commits, each doing one thing that builds and passes tests.
- Write messages in the imperative mood, under 72 characters: `Add MAP008 rule for zero-size values`.
- Add a body when the reason is not obvious: what was wrong, and why this fixes it.
- Reference issues in the body: `Fixes #12`.

## How to open a pull request

1. **Fork** the repository and clone your fork (maintainers can branch in the main repo).
   ```bash
   git clone https://github.com/<you>/claude-ebpf-expert.git
   cd claude-ebpf-expert
   git remote add upstream https://github.com/Akshay-N-Shaju/claude-ebpf-expert.git
   ```
2. **Branch** from an up-to-date `main`:
   ```bash
   git fetch upstream && git switch -c fix/my-change upstream/main
   ```
3. **Make the change**, following the checklist below.
4. **Run the checks locally**:
   ```bash
   python3 -m unittest discover -v tests
   python3 skills/ebpf-architect/scripts/ebpf_lint.py skills/ebpf-architect/templates --strict
   shellcheck install.sh skills/ebpf-architect/scripts/*.sh
   ```
   Template changes also need a build and load on Linux (see
   `skills/ebpf-architect/references/testing.md` for a VM on macOS):
   ```bash
   make -C skills/ebpf-architect/templates/c/tracer && sudo ./skills/ebpf-architect/templates/c/tracer/tracer
   ```
5. **Push** and open a PR against `main`:
   ```bash
   git push -u origin fix/my-change
   gh pr create --fill      # or use the GitHub web UI
   ```
6. **Fill in the PR template**, link the issue, and say how you tested it.
7. **Review**: CI must pass, and a moderator (code owner) must approve. Resolve every review
   conversation. New commits after approval need another review.
8. **Merge**: a moderator merges with *squash* (single-topic PRs) or *rebase* (PRs whose
   commits are each meaningful).

## Change checklist

- **Lint rules** (`scripts/ebpf_lint.py`):
  - Give the rule the next free ID in its family (`LIC`, `MEM`, `NUL`, `LOOP`, `RB`, `PKT`, `MAP`,
    `SEC`, `CORE`, `INC`, `DBG`, `RS`).
  - Add a bad example to `tests/fixtures/bad/` and make sure `tests/fixtures/good/` stays clean.
  - Add the ID to the expected set in `tests/test_lint.py`.
  - Document it in `references/rules.md`: level, reason, fix.
  - Prefer a missed problem to a noisy false positive: use a warning when unsure.
- **References**: state minimum kernel versions, and link a source for anything non-obvious.
  Keep each file focused; `SKILL.md` stays short and points to references.
- **Templates**: must build, load, and pass `ebpf_lint.py --strict`. Keep the C and Rust versions
  functionally the same where there are both.
- **SKILL.md**: changes to the workflow or description need an eval update in `skills/ebpf-architect/evals/`.
- Every new source file starts with an SPDX header.

## Labels

- Type: `bug`, `enhancement`, `documentation`, `new-rule`, `false-positive`, `question`
- Area: `area: linter`, `area: c-libbpf`, `area: rust-aya`, `area: references`, `area: templates`, `area: ci`
- Status: `needs-triage`, `needs-review`, `blocked`, `wontfix`, `duplicate`
- Community: `good first issue`, `help wanted`

New issues get `needs-triage`; a moderator adds type and area labels.

## Moderators

Moderators are listed in [.github/CODEOWNERS](.github/CODEOWNERS). They triage issues, review
and merge PRs, and enforce the Code of Conduct. Approval from a code owner is required to merge.

## License

By contributing you agree that your work is licensed under the [MIT License](LICENSE).
