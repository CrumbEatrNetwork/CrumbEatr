# Contributing to CrumbEatr

Thank you for wanting to help. This file explains how to get a change into CrumbEatr and what we look at in a pull request.

## Before You Start

- Set up your machine with the [local development guide](../docs/LOCAL_DEVELOPMENT.md). The section "Tests Without DFX" gets you to a first green test run with the least setup.
- Read the [architecture overview](../docs/ARCHITECTURE.md) to find your way around the code.
- For anything bigger than a small fix, open an issue first and say what you want to do. That saves you from writing something we can't take.
- Found a security problem? Don't open an issue or a pull request. Follow [SECURITY.md](./SECURITY.md).

## What Happens to Your Change

1. You open a pull request against `main`.
2. A maintainer reviews it and merges it.
3. Merged changes don't go live by themselves. They ship with the next release, which is built from `main` with the reproducible build described in the [README](../README.md).

Changes to the rules of the platform (prices, limits, rewards, the token, moderation) affect everyone who uses CrumbEatr. Please open an issue and discuss such an idea before you write code for it.

## Making a Change

1. Fork the repository and create a branch from `main`.
2. Make your change. Keep a pull request to one topic: a fix and an unrelated clean-up are two pull requests.
3. Add or update tests (see below).
4. Run the checks (see below).
5. Open a pull request against `main` and fill in the template.

Keep your branch up to date by rebasing it on `main`. Please don't merge `main` into your branch: the history of `main` is linear.

### Commit Messages

Write the subject as a short sentence that says what the commit does, in the imperative, without a prefix and without a full stop. Look at `git log` for the tone:

```
Move integration tests to their own workspace on PocketIC 16
Wait for the edit form to load in the posts e2e test
Charge 10 credits for external image URLs in posts
```

If the reason isn't obvious from the subject, add a blank line and one or two sentences about why.

### Tests

- Logic in the backend gets unit tests next to the code (`#[cfg(test)] mod tests` at the end of the file).
- Behaviour that needs a real canister (upgrades, calls between canisters, what a client gets back) gets an integration test in `tests/`.
- A new flow in the user interface gets an e2e test in `e2e/`, or an extension of an existing one.
- A fix comes with a test that fails without it.

### Checks

CI runs three workflows on every pull request, and all of them have to pass: `Lint and Test`, `e2e Tests` and `Docker Image CI` (the reproducible release build). The exact commands and what they need are in the [local development guide](../docs/LOCAL_DEVELOPMENT.md#tests-and-checks). At the very least run these before you push:

```shell
cargo fmt --all -- --check
cargo clippy --locked --tests --benches -- -D clippy::all
cargo test --locked
npm run format:check
```

If this is your first pull request here, the workflows wait until a maintainer has approved their run.

## Rules of the Code

A few things are easy to get wrong in this codebase. The [architecture overview](../docs/ARCHITECTURE.md) explains the reasons.

- **Stored data has to survive upgrades.** A new field in `State`, or in a type stored inside it, needs `#[serde(default)]` or has to be an `Option`. Don't rename or retype a stored field without a migration, and say so in the pull request if you remove one: its data is dropped at the next upgrade.
- **Every new canister method is registered in `src/backend/access.rs`.** A query starts with `query_only();` and goes into `QUERIES`. A Candid method gets its own guard with `candid_guard!`. Unit tests check both.
- **A Candid method is also changed in `src/backend/crumbeatr.did`** and in its encoding in `src/frontend/src/api.ts`.
- **Backend types that the frontend reads are mirrored by hand** in `src/frontend/src/types.tsx`.
- **Test methods stay behind the `dev` feature** (`src/backend/dev_helpers.rs`, `DEV_METHODS` in `access.rs`). CI checks that a release build doesn't export them.
- **Constants go into `src/backend/env/config.rs`.** If the white paper mentions the value, check `docs/WHITEPAPER.md` too.
- **The release build has to stay reproducible.** Nothing in the build may depend on the time, the machine or the network. If you change the version of a pinned tool, add the hash of the new download to `fetch-tool.sh` (or to `tests/download-pocket-ic.sh` for PocketIC).
- **Dependency updates are their own pull request.** Don't let `Cargo.lock` or `package-lock.json` change as a side effect of something else. Both builds use the lock files as they are (`--locked`, `npm ci`).

### Style

- Rust: `rustfmt` with its defaults, and no `clippy` warnings.
- TypeScript, CSS, Markdown, YAML, JSON: Prettier (`npm run format`). The settings come from `.editorconfig`.
- Comments say why, not what. Write them for someone who reads the code a year from now.

## Licence

CrumbEatr is free software under the [GNU General Public License v3.0](../LICENSE). It is a fork of [Taggr](https://github.com/TaggrNetwork/Taggr), which has the same licence.

By sending a pull request you agree that your contribution is released under the same licence, and you confirm that you have the right to contribute it. Only add code from elsewhere if its licence is compatible with the GPL v3.0, and say where it comes from in the pull request.

## Reviews

CrumbEatr is maintained by a very small team, so a review can take a while. Thank you for your patience.

A maintainer has to approve a pull request, and all review comments have to be resolved before it is merged.

## Conduct

Be kind and stay on the subject. Talk about the code and the idea, not about the person.
