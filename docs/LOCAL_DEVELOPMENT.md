# Local Development

This guide takes you from a fresh clone to a local copy of CrumbEatr that you can open in the browser, and to the checks that run on every pull request. The commands are written for Linux and macOS.

For how to send changes, see [CONTRIBUTING.md](../.github/CONTRIBUTING.md). For a map of the code, see [ARCHITECTURE.md](./ARCHITECTURE.md).

## Command Reference

Follow the rest of this file first. Most of these commands need a running local replica and a built frontend.

| Description                                    | Command               | Note                                                                                             |
| ---------------------------------------------- | --------------------- | ------------------------------------------------------------------------------------------------ |
| Start the local replica                        | make start            | Keeps the data of the last run. For an empty replica use `dfx start --clean --background`        |
| Build everything for local use                 | make e2e_build        | Frontend for the local network, then both canisters with the `dev` feature                       |
| Deploy the canister locally                    | make local_deploy     | Builds the main canister again, then installs or upgrades it. Keeps the data                     |
| Rebuild the frontend                           | make fe               | Development mode, for the local network. Follow it with `make local_deploy`                      |
| Rebuild the frontend and start with empty data | make local_reinstall  | Reinstalls the canister, so all local data is gone                                               |
| Build the canisters with the `dev` feature     | make dev_build        | Needs a built frontend                                                                           |
| Production build                               | make build            | For releases only. Its frontend talks to the production canister, so don't use it for local work |
| Run the unit tests                             | cargo test            | Needs a built frontend and bucket, see [Tests Without DFX](#tests-without-dfx)                   |
| Run the integration tests                      | make integration_test | Needs the canisters built with the dev feature (`make e2e_build`)                                |
| Run the e2e tests                              | npm run test:e2e      | Needs the full setup, see [e2e Tests](#e2e-tests). Erases the local data                         |
| Format the frontend code                       | npm run format        | `npm run format:check` only checks                                                               |
| Reproducible release build                     | make release          | Needs Docker, see the [README](../README.md)                                                     |

## System Dependencies

| Tool                                          | Version | Pinned in             |
| --------------------------------------------- | ------- | --------------------- |
| [NodeJS](https://nodejs.org/)                 | 22.19.0 | `.node-version`       |
| [Rust & Cargo](https://rustup.rs/)            | 1.97.0  | `rust-toolchain.toml` |
| [ic-wasm](https://github.com/dfinity/ic-wasm) | 0.5.1   | `.ic-wasm-version`    |
| DFX                                           | 0.24.3  | `dfx.json`            |

You also need [Git](https://git-scm.com/), `make`, `curl`, `jq` and `gzip`. [Docker](https://www.docker.com/) is only needed for `make release`.

Rust: install `rustup` and nothing else. The first `cargo` command in the repository installs the pinned toolchain together with the `wasm32-unknown-unknown` target, `rustfmt` and `clippy`.

ic-wasm: take the binary of the pinned version from its release page and put it on your `PATH`.

```shell
# Linux x86_64. On macOS the file is called ic-wasm-macos.
curl -fsSL -o ic-wasm "https://github.com/dfinity/ic-wasm/releases/download/$(cat .ic-wasm-version)/ic-wasm-linux64"
chmod +x ic-wasm
sudo mv ic-wasm /usr/local/bin/
```

DFX: DFINITY has deprecated DFX, but this repository still runs its local network, its e2e tests and its release check with DFX 0.24.3, so install exactly that version. You don't need DFX for the unit and integration tests.

## Tests Without DFX

This is the shortest way to a first green test run. It is what the `Lint and Test` workflow does.

```shell
git clone https://github.com/CrumbEatrNetwork/CrumbEatr.git
cd CrumbEatr
npm ci
NODE_ENV=production npm run build
FEATURES=dev ./build.sh bucket
FEATURES=dev ./build.sh crumbeatr
cargo test --locked
make integration_test
```

The order matters. The main canister contains the built frontend (`dist/frontend`) and the built storage canister (`bucket.wasm.gz`), so these two have to exist before it compiles. Until then `cargo build`, `cargo test` and `cargo clippy` stop with an error about a file they couldn't read.

The frontend of this build is made for the production network. That is fine for the tests, but don't deploy it locally: it would talk to the production canister.

## First Time Setup

This part gives you a running local copy with the ICP ledger and Internet Identity next to it. It is also what the e2e tests need.

Clone the CrumbEatr repo (or your fork of it) and install the frontend dependencies, if you haven't done so already:

```shell
git clone https://github.com/CrumbEatrNetwork/CrumbEatr.git
cd CrumbEatr
npm ci
```

Install DFX:

```shell
DFX_VERSION=$(jq -r .dfx dfx.json) sh -ci "$(curl -fsSL https://internetcomputer.org/install.sh)"
```

Create or edit `~/.config/dfx/networks.json`, and add the following:

```json
{
    "local": {
        "bind": "127.0.0.1:8080",
        "type": "ephemeral",
        "replica": {
            "subnet_type": "system"
        }
    }
}
```

The local replica has to listen on port `8080`. The app builds the local addresses of pictures, avatars and Internet Identity with that port, and `dfx nns install` only works with exactly this configuration. The file belongs to DFX and not to this repository, so it also changes the local network of your other DFX projects.

Install the NNS extension of DFX and import the identity that holds ICP on the local ledger. You only do this once:

```shell
dfx extension install nns
./e2e/import_local_minter.sh
```

The key in that script is the public test key from the [DFX NNS docs](https://github.com/dfinity/dfx-extensions/blob/main/extensions/nns/README.md). It is only worth something on your local replica. Never use it anywhere else.

Start DFX with a clean environment and install the NNS canisters (the ICP ledger, Internet Identity and others). They have to be installed before any other canister:

```shell
dfx stop
dfx start --clean --background
dfx nns install
```

Now create, build and install the CrumbEatr canister:

```shell
dfx canister create --all
make e2e_build
make local_deploy
```

The order matters here too. The frontend build for the local network reads the canister ID that `dfx canister create` has written to `.dfx/local/canister_ids.json`, and `make e2e_build` builds the frontend and the storage canister before the main canister.

Open the address that this command prints:

```shell
echo "http://$(dfx canister id crumbeatr).localhost:8080/"
```

## Working With Your Local Copy

### Accounts

A build for the local network has a password login next to Internet Identity (CONNECT, then PASSWORD). It only exists in development and any password works.

A new account needs credits before you can create a user. Sign in and press MINT CREDITS. The app shows an amount and an ICP account ID. Send local ICP to that account:

```shell
dfx --identity local-minter ledger transfer --memo 0 --amount 1 ${accountId}
```

Then press CHECK BALANCE and CREATE USER. If you send more than the app asked for, the rest ends up in the ICP wallet of the new user.

### Helper Methods

Canisters built with the `dev` feature have a few extra methods for testing (see `src/backend/dev_helpers.rs`). Release builds don't have them, and CI checks that.

| What                                                                                   | Command                                               |
| -------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| Make a user an arbiter and a dev                                                       | `dfx canister call crumbeatr make_arbiter '("name")'` |
| Run the periodic job now: the jobs that are due, and the install of an adopted release | `dfx canister call crumbeatr chores`                  |
| Run the weekly jobs now: minting, payouts, clean-up                                    | `dfx canister call crumbeatr weekly_chores`           |
| Erase all local data                                                                   | `dfx canister call crumbeatr reset`                   |

### After a Change

- Backend: `make local_deploy` builds the main canister and upgrades it. Your local data stays.
- Storage canister (`src/bucket`): run `FEATURES=dev ./build.sh bucket` first, then `make local_deploy`.
- Frontend: `make fe`, then `make local_deploy`. The frontend is part of the canister, so the canister has to be installed again.

`npm start` runs the webpack dev server. Its `/api` proxy points at port `4943`, the default port of DFX, and not at port `8080` from the setup above. With this setup it doesn't reach your replica, so use the build and deploy steps instead.

## Tests and Checks

A pull request has to pass all of these. The workflows are in `.github/workflows`.

| Check                             | Command                                                       | Needs                       |
| --------------------------------- | ------------------------------------------------------------- | --------------------------- |
| Frontend build, also a type check | `NODE_ENV=production npm run build`                           | `npm ci`                    |
| Rust lint                         | `cargo clippy --locked --tests --benches -- -D clippy::all`   | built frontend and bucket   |
| Unit tests                        | `cargo test --locked`                                         | built frontend and bucket   |
| Rust formatting                   | `cargo fmt --all -- --check`                                  |                             |
| Integration tests                 | `make integration_test`                                       | canisters built with `dev`  |
| Lint of the integration tests     | `cd tests && cargo clippy --locked --tests -- -D clippy::all` |                             |
| Formatting, integration tests     | `cd tests && cargo fmt -- --check`                            |                             |
| Frontend formatting               | `npm run format:check`                                        | `npm ci`                    |
| e2e tests                         | `npm run test:e2e`                                            | see [e2e Tests](#e2e-tests) |
| Release build                     | `make release`                                                | Docker. CI runs it for you  |

The integration tests live in `tests/` and are a workspace of their own, with their own `Cargo.lock`. They install the built canisters into PocketIC and call them from the outside. `make integration_test` downloads the PocketIC server into `tests/pocket-ic` and checks its hash before it runs them. They use methods that only exist in canisters built with the `dev` feature, so build with `FEATURES=dev` or `make e2e_build` first, not with `make build`.

Prettier checks every file it finds in the folder, including notes of your own that are not part of the repository.

`make test` runs the build, the Rust lint, the unit tests, the integration tests and the e2e tests in one go. It needs the full setup of the e2e tests and it doesn't run the formatting checks.

## e2e Tests

The e2e tests drive a browser against your local canister. They need everything from the [first time setup](#first-time-setup): port `8080`, the local minter, the NNS canisters and a deployed canister built with `make e2e_build`.

They also expect the CrumbEatr canister to have the ID `bkyz2-fmaaa-aaaaa-qaaaq-cai` (see `e2e/setup.ts`). You get this ID when the canister is the first one you create after `dfx start --clean` and `dfx nns install`, which is the order of the first time setup. Check it with `dfx canister id crumbeatr`.

The tests erase all data of your local canister before they start.

Install the browser. You only do this once. On Linux this also installs system packages and may ask for your password. If you're using Ubuntu, it must be an LTS version.

```shell
npm run install:e2e
```

Run the tests:

```shell
npm run test:e2e
```

`make e2e_test` builds the canisters and runs the tests, but it doesn't deploy what it has built. Use the steps above instead.

Run the test UI, this is great for watching the tests run as they are happening and checking screenshots at each stage:

```shell
npm run test:e2e -- --ui
```

Failed tests keep a trace in the report (`npx playwright show-report`). To collect a trace for all tests:

```shell
npm run test:e2e -- --trace on
```

To help determine if tests are flaky, run them multiple times, note that only the file's name is required, not its full path. If the filename is omitted then all tests will be run multiple times:

```shell
npm run test:e2e -- ${test_filename}.spec.ts --trace on --repeat-each 10
```

During development, it can be common to write an incorrect selector or something else that will cause the test to timeout. If it's happening frequently and slowing down the feedback cycle then the max timeout can be set to a lower value. Be careful not to set it too low or you may get false negatives in the tests:

```shell
npm run test:e2e -- --timeout 10000
```

## Common Errors

| Message                                                                | Reason and fix                                                                           |
| ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `couldn't read` ... `dist/frontend/index.html` from `cargo`            | The frontend isn't built yet. Run `npm run build` or `make e2e_build`                    |
| `couldn't read` ... `bucket.wasm.gz` from `cargo`                      | The storage canister isn't built yet. Run `FEATURES=dev ./build.sh bucket`               |
| `Cannot convert undefined or null to object` from `webpack`            | `.dfx/local/canister_ids.json` is missing. Start DFX and run `dfx canister create --all` |
| `the canister has no create_test_user method` in the integration tests | The canisters were built without the `dev` feature. Build them with `FEATURES=dev`       |
| `no PocketIC server at` ... in the integration tests                   | Run `make pocket_ic`                                                                     |
| The e2e tests can't open the page                                      | The canister has another ID than the tests expect. Start again from `dfx start --clean`  |
