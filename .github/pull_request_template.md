<!-- Security problem? Please don't open a pull request for it. See SECURITY.md. -->

## What and Why

<!-- What does this change do, and why is it needed? Link the issue if there is one. -->

## How I Tested It

<!-- Which tests did you add or run? For changes to the user interface a screenshot helps. -->

## Checklist

- [ ] The pull request is about one topic.
- [ ] I added or updated tests.
- [ ] `cargo fmt`, `cargo clippy`, `cargo test` and `npm run format:check` pass on my machine.
- [ ] Stored data: new fields load from old data (`#[serde(default)]` or `Option`), and no stored field was removed, renamed or retyped. Or: the stored data is not touched.
- [ ] Canister methods: new or changed methods are registered in `src/backend/access.rs`. Candid changes are also in `src/backend/crumbeatr.did` and `src/frontend/src/api.ts`. Or: no method was added or changed.
- [ ] Frontend types in `src/frontend/src/types.tsx` match the backend.
- [ ] `Cargo.lock` and `package-lock.json` only changed if this pull request is about dependencies.
