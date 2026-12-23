# CrumbEatr

CrumbEatr is a decentralized social network that runs entirely on the [Internet Computer](https://internetcomputer.org). Posts, communities (called realms), the token and the votes of the token holders all live in canisters, and the website is served by the same canister that holds the data. You can use it at <https://bpqth-gaaaa-aaaaj-qntfq-cai.icp0.io>, and the [white paper](./docs/WHITEPAPER.md) explains how it works.

- Want to contribute? Start with [CONTRIBUTING.md](./.github/CONTRIBUTING.md).
- Want to run it on your machine? See [local development](./docs/LOCAL_DEVELOPMENT.md).
- Want to find your way around the code? See the [architecture overview](./docs/ARCHITECTURE.md).
- Found a security problem? See [SECURITY.md](./.github/SECURITY.md) and please don't open an issue.

## Project Origins & Attribution

This project, **CrumbEatr**, is a rebranded and community-driven fork of the original [Taggr](https://github.com/TaggrNetwork/Taggr) decentralized social network platform.

We gratefully acknowledge the work of the original authors and all contributors to Taggr. The full commit history and original LICENSE (GNU GPL v3.0) have been preserved in accordance with open source best practices.

**Original project:** [TaggrNetwork/Taggr](https://github.com/TaggrNetwork/Taggr)  
**Contributors:** [See original contributors](https://github.com/TaggrNetwork/Taggr/graphs/contributors)  
**Changes since the fork:** [MODIFICATIONS.md](./MODIFICATIONS.md)

All modifications and new features in CrumbEatr are also released under the GNU General Public License v3.0.

---

_If you contributed to Taggr and would like to be recognized in a special way, please open an issue or pull request!_

---

## Upgrade proposal verification

Assume you want to verify a new upgrade proposal with code commit `<COMMIT>`.

0. Install Docker (only once).
1. `git clone https://github.com/CrumbEatrNetwork/CrumbEatr.git` (only once)
2. `cd CrumbEatr`
3. `git fetch --all && git checkout <COMMIT>`
4. `make release`
5. Vote on the proposal. If you vote to adopt it, the app asks you for the hash: enter the one that `make release` printed. If it is not the hash of the binary in the proposal, your vote is refused, and you know that the binary was not built from `<COMMIT>`.

`make release` builds the commit that is checked out. Changes that aren't committed don't go into the build.

The `Docker Image CI` workflow runs the same build for every commit on `main`. It prints the hash in its log and keeps the binary as an artifact, so you can compare your result with it.

## Release proposal

To propose a release, follow the steps above first.
If they were successful, you'll find a binary `crumbeatr.wasm.gz` in the `release-artifacts` directory.
Use the printed code commit and the binary to submit a new release proposal.

## Local development and contributions

Refer to the [local development](./docs/LOCAL_DEVELOPMENT.md) docs for instructions on how to work with CrumbEatr locally, and to [CONTRIBUTING.md](./.github/CONTRIBUTING.md) before you open a pull request.

## License

CrumbEatr is released under the [GNU General Public License v3.0](./LICENSE).
