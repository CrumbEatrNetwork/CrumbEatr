# Architecture

This is a map of the code for people who want to change it. It says where things live and which rules the code relies on. It doesn't explain the product. For that, read the [white paper](./WHITEPAPER.md).

## The Big Picture

CrumbEatr runs on the [Internet Computer](https://internetcomputer.org) as two kinds of canisters:

- The main canister (`src/backend`, package `crumbeatr`). It holds all users, posts, realms, proposals and the token ledger, and it serves the website.
- Storage canisters, called buckets (`src/bucket`). They only hold pictures. The main canister creates a new bucket when the last one is full, and the browser loads pictures straight from the buckets.

The frontend (`src/frontend`) is a React app written in TypeScript. It is not deployed on its own. The build puts it into the main canister:

1. `npm run build` bundles the frontend into `dist/frontend` and gzips the scripts.
2. `./build.sh bucket` compiles the storage canister to `target/wasm32-unknown-unknown/release/bucket.wasm.gz`.
3. `./build.sh crumbeatr` compiles the main canister. `src/backend/assets.rs` includes the files from `dist/frontend`, and `src/backend/env/storage.rs` includes `bucket.wasm.gz`.

So the main canister doesn't compile before steps 1 and 2, and one Wasm file contains everything that gets installed. An upgrade of the main canister is also an upgrade of the website.

## Repository Layout

| Path                                        | What it is                                                                         |
| ------------------------------------------- | ---------------------------------------------------------------------------------- |
| `src/backend`                               | The main canister (Rust)                                                           |
| `src/bucket`                                | The storage canister (Rust)                                                        |
| `src/frontend`                              | The website (React, TypeScript) and its static files                               |
| `tests`                                     | Integration tests that run the built canisters in PocketIC. A workspace of its own |
| `e2e`                                       | Browser tests (Playwright) against a local replica                                 |
| `docs`                                      | The white paper (shown inside the app), the local development guide, this file     |
| `build.sh`                                  | Builds one canister: `cargo build`, `ic-wasm shrink`, Candid metadata, gzip        |
| `Dockerfile`, `release.sh`, `fetch-tool.sh` | The reproducible release build (`make release`)                                    |
| `.github`                                   | CI workflows and the actions they share                                            |
| `dfx.json`, `canister_ids.json`             | DFX project file and the IDs of the production and staging canisters               |

## Backend

### Entry Points

`src/backend/lib.rs` holds the state and the two functions every method uses to get to it:

```rust
read(|state| ...)    // shared access
mutate(|state| ...)  // exclusive access
```

The methods of the canister are in four files:

- `updates.rs`: everything that changes state, plus `init`, `pre_upgrade` and `post_upgrade`.
- `queries.rs`: read-only methods.
- `http.rs`: `http_request` and `http_request_update`, which serve the website.
- `dev_helpers.rs`: methods for tests. They only exist in builds with the `dev` feature.

Most methods don't use Candid. They are exported by name, read their arguments as JSON and answer with JSON:

```rust
#[export_name = "canister_query check_invite"]
fn check_invite() {
    query_only();
    let code: String = parse(&arg_data_raw());
    read(|state| reply(state.valid_invite(&code, time())))
}
```

The frontend calls them through `api.query(...)` and `api.call(...)` in `src/frontend/src/api.ts`.

A smaller group uses Candid, with the `#[query]` and `#[update]` macros: the token standards, the methods that take binary data (posts with pictures, avatars, release binaries) and a few methods for controllers. `src/backend/crumbeatr.did` is the public description of these methods, so keep it in step with the code.

### Who May Call What

`src/backend/access.rs` decides which calls the canister accepts before it spends cycles on them. Every method is in one of its lists (`QUERIES`, `PUBLIC_METHODS`, `SIGNED_IN_METHODS`, `CONTROLLER_METHODS`, `DEV_METHODS`) or falls under the default rule for registered users. `inspect_message` in `lib.rs` applies these rules to calls from users.

These checks only save cycles. Each method still checks its caller and its arguments itself, as the comment at the top of `access.rs` explains.

Two things follow for new methods, and unit tests in `access.rs` check both:

- A query starts with `query_only();` and is listed in `QUERIES`.
- A Candid method gets a guard, defined with `candid_guard!(name_guard, "name")` and used as `#[update(guard = "name_guard")]`.

### State

All data is one struct, `State`, in `src/backend/env/mod.rs`. This file is the centre of the backend and by far its largest. Besides the struct it contains most of the logic that touches more than one part: users and invites, realms, reactions and rewards, the periodic jobs, minting and payouts.

The other files in `src/backend/env` each own one area:

| File           | Area                                                                                   |
| -------------- | -------------------------------------------------------------------------------------- |
| `user.rs`      | Users, their settings, filters, notifications, credits and rewards                     |
| `post.rs`      | Posts, comments, polls, tags, and moving old posts out of the heap                     |
| `token.rs`     | The token ledger and the ICRC-1, ICRC-2, ICRC-3 and ICRC-21 methods                    |
| `proposals.rs` | Proposals and voting: releases, funding, rewards, ICP transfers, realm controllers     |
| `reports.rs`   | Reports of posts and users, and how arbiters decide them                               |
| `invoices.rs`  | ICP payments for credits, calls to the ICP ledger and the cycles minting canister      |
| `canisters.rs` | Calls to the management canister: creating buckets, installing code, cycles, upgrading |
| `storage.rs`   | Bookkeeping of the buckets and of the pictures in them                                 |
| `memory.rs`    | Stable memory: saving and loading the state, and the store for archived posts          |
| `search.rs`    | Search over users, realms and posts                                                    |
| `config.rs`    | `CONFIG`, all constants of the app. Some values differ by build feature                |

### Persistence and Upgrades

The state lives on the heap. Around an upgrade it moves through stable memory (`memory.rs`):

- `pre_upgrade` calls `heap_to_stable`, which serializes `State` with `serde_cbor` and writes it behind the archived posts.
- `post_upgrade` calls `stable_to_heap` and then `State::load`, which rebuilds everything that is not stored.

What this means for changes to `State` or to any type inside it:

- A new field has to load from data that was written before the field existed. Give it `#[serde(default)]` or make it an `Option`. `State` has examples.
- Fields marked `#[serde(skip)]` are not stored. They start empty after every upgrade, and `load` rebuilds the ones that are needed. The token balances are the main example: they are computed from the ledger.
- Renaming a stored field or changing its type needs a migration, and removing a field drops its data at the next upgrade. One-off migrations go into `sync_post_upgrade_fixtures` or `async_post_upgrade_fixtures` in `updates.rs`.

Old posts are moved from the heap into stable memory by `archive_cold_posts` in `post.rs`. `Post::get` finds a post in either place, so always go through it instead of reading `state.posts` directly.

The integration test `test_upgrades` in `tests/src/backend_tests.rs` upgrades a canister with data in it.

### Token, Credits and ICP

There are three kinds of value. They are easy to mix up:

- The token (symbol `CRUMB`, `SCRUM` on staging) is the governance token. Its ledger is `state.ledger`, a list of transactions, and `state.balances` is derived from it. `token.rs` implements the ICRC standards on top, so wallets and other canisters can use it like any ICRC ledger.
- Credits are what users spend on actions in the app. They are plain numbers on the user (`user.rs`). Users mint them by paying ICP (`invoices.rs`).
- ICP sits in accounts of the main canister on the ICP ledger: the treasury, the accounts that payments for credits go to and the account with the ICP that belongs to users (`invoices.rs`).

### Periodic Jobs

A timer calls `State::chores` every 15 minutes. It first installs a release that was adopted, then runs the hourly, daily and weekly jobs that are due. The weekly job does the minting and the payouts. All of this is in `env/mod.rs`.

### Governance and Releases

Merging to `main` doesn't change what runs in production. A new version has to be installed as a release, and the canister has its own path for that:

1. Someone builds the release from a commit with `make release` and submits the binary and the commit as a release proposal (`propose_release`).
2. Token holders vote. Whoever votes to adopt has to enter the hash of the binary, which they get by building that commit themselves. A wrong hash is refused.
3. Once the proposal is adopted, the canister installs the binary on itself (`upgrade_main_canister` in `canisters.rs`).

This is why the release build has to be reproducible, and why CI builds it for every push and pull request.

### Serving the Website

`http_request` in `http.rs` answers the browser. Static files come from `assets.rs`, which keeps them in memory with the hashes the Internet Computer needs to certify them. Pages for single posts, users, realms and feeds get their own title and description for link previews (`metadata.rs`). A few small JSON endpoints live under `/api/v1/`.

## Storage Canister

`src/bucket/src/lib.rs` is small. A bucket appends the bytes it gets from the main canister to its stable memory (`write`) and serves them by offset and length over HTTP (`/image?offset=...&len=...`). Only the main canister may write. A post stores the bucket ID, the offset and the length of each of its pictures.

Buckets are created and installed by the main canister (`storage.rs`), with the bucket Wasm that was built into it.

## Frontend

| File                                                  | What it does                                                                                        |
| ----------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `index.tsx`                                           | Start-up, login state, routing, the cache of backend data                                           |
| `api.ts`                                              | All calls to the canister                                                                           |
| `env.ts`                                              | Network settings baked in at build time: canister ID, Internet Identity address                     |
| `types.tsx`                                           | The TypeScript side of the backend types                                                            |
| `common.tsx`                                          | Shared components and helpers                                                                       |
| `content.tsx`                                         | Rendering of post text (Markdown, pictures, embeds)                                                 |
| `form.tsx`, `new.tsx`                                 | The post editor                                                                                     |
| `post.tsx`, `post_feed.tsx`, `feed.tsx`, `thread.tsx` | Posts and lists of posts                                                                            |
| `logins.tsx`                                          | Login methods: Internet Identity, and a password login that only exists outside of mainnet builds   |
| `theme.ts`, `style.css`                               | Themes and styles                                                                                   |
| everything else                                       | One page each: `profile.tsx`, `realms.tsx`, `wallet.tsx`, `proposals.tsx`, `settings.tsx` and so on |

Things to know before you change it:

- Routing is hash based (`#/post/123`). `App` in `index.tsx` is one long `if` chain from the first part of the hash to a component. A new page is a new branch there.
- Pages are rendered as frames on a stack, so going back shows the previous page without loading it again.
- `window.backendCache` holds data that nearly every page needs (user names, realms, config, stats). It is loaded at start-up and refreshed every 10 minutes. `window.user` is the signed-in user.
- There are no generated bindings. When a backend type changes, change `types.tsx` by hand. When a Candid method changes, change its encoding in `api.ts` by hand too.
- The webpack build is the type check. `tsconfig.json` is strict, so unused variables fail the build.

## Networks and Build Features

| Build                        | Frontend network | Cargo feature | Used for                               |
| ---------------------------- | ---------------- | ------------- | -------------------------------------- |
| `make e2e_build`             | local replica    | `dev`         | Local work, integration and e2e tests  |
| `make build`, `make release` | production       | none          | Releases                               |
| `make staging_deploy`        | staging          | `staging`     | The staging canister, maintainers only |

Production and staging are both canisters on the Internet Computer mainnet. Their IDs are in `canister_ids.json`.

The `dev` feature adds the test methods and changes a few values in `config.rs`. A canister built with `dev` or `staging` refuses to upgrade the production canister (`post_upgrade` in `updates.rs`).

## Tests

| Kind              | Where                     | What it covers                                                   |
| ----------------- | ------------------------- | ---------------------------------------------------------------- |
| Unit tests        | next to the code in `src` | Logic of the backend, run natively with `cargo test`             |
| Integration tests | `tests/`                  | The built Wasm files in PocketIC: installs, upgrades, real calls |
| e2e tests         | `e2e/`                    | Whole flows in a browser against a local replica                 |

How to run them is in the [local development guide](./LOCAL_DEVELOPMENT.md).

## Where Do I Change What

| I want to                          | Start here                                                                                                                                                                                                             |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Add a read-only method             | `queries.rs` (with `query_only()`), `QUERIES` in `access.rs`, then `api.query` in the frontend                                                                                                                         |
| Add a method that changes state    | `updates.rs`, the logic as a method of `State`, then `api.call`. In `access.rs`: the right list if the default rule for registered users doesn't fit, and `max_argument_size` if the arguments can be larger than 4 KB |
| Add or change a Candid method      | As above, plus a guard, `crumbeatr.did` and the encoding in `api.ts`                                                                                                                                                   |
| Store something new                | A field in `State` or one of its types, with `#[serde(default)]`                                                                                                                                                       |
| Change a price, limit or threshold | `config.rs`. Many values also show up in the white paper through `$name` placeholders                                                                                                                                  |
| Add a page                         | A component in `src/frontend/src`, a branch in `App` in `index.tsx`, a link in `header.tsx` or wherever it belongs                                                                                                     |
| Change the text of the white paper | `docs/WHITEPAPER.md`. The app shows this file and fills in the `$` placeholders from the config                                                                                                                        |
