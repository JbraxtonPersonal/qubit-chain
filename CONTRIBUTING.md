# Contributing to qubit-chain

Thanks for looking at qubit-chain. This is a post-quantum Layer-1 blockchain written in Rust, and it is a testnet-stage project: the code has not been externally audited, so careful review matters more than speed.

## Before you start

Questions and discussion happen in the Discord: https://discord.gg/AtBUpzhDuM

- **Bugs and small fixes**: open an issue or go straight to a pull request.
- **Larger changes** (consensus, networking, storage, anything that changes what a valid block is): open an issue first and describe the change. Rule-changing work has extra process, see [docs/UPGRADES.md](docs/UPGRADES.md). A pull request that changes consensus rules without that discussion will be asked to stop.
- **Security problems**: do not open a public issue. Email the maintainers (see "Reporting a vulnerability" below).

## Sign the CLA

Every outside contributor has to sign the [Contributor License Agreement](CLA.md) once, before a pull request can be merged. The CLA bot comments on your first pull request with instructions: reply with the sentence it asks for and the check turns green. The signature is recorded against your GitHub account, so you do not sign again for later pull requests.

Why we ask: the code is licensed under the [Business Source License 1.1](LICENSE) and each version converts to Apache 2.0 after the change date. The project owner has to be able to relicense contributions on that schedule, which only works if every contributor has granted that right.

If you contribute on behalf of an employer, make sure you are allowed to. If your employer has rights in your work, they need to agree before you sign.

## How to send a change

1. Fork the repository and create a branch from `staging`.
2. Make the change. Keep it focused: one concern per pull request.
3. Run the same checks CI runs:

   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked
   cargo test --workspace --release --locked
   ```

   Tests run in release mode on purpose. The post-quantum signatures are very slow unoptimized: the full suite takes about 17 minutes in debug and about one minute in release.
4. Open a pull request against `staging`, not `main`. Describe what changed and why, and how you tested it.
5. CI has to be green before anything is merged. Merging is done by a maintainer: feature branch to `staging`, then `staging` to `main`.

## What a good change looks like

- **Comments explain why, not what.** The code already says what it does.
- **Keep it simple.** Prefer the small, direct solution. No god files, no deep nesting, and no repeated logic that could live in one place.
- **Validate at the edges.** Check inputs early and return a clear error. A node faces untrusted peers and untrusted RPC callers.
- **Add tests.** A bug fix comes with a test that fails without it. A new behavior comes with unit tests, and an integration test when it crosses crates.
- **Leave no clutter behind.** If your change makes something obsolete (dead code, old names, stale docs, leftover files), remove or update it in the same pull request.
- **Naming and dates.** Use ISO 8601 for dates (`2026-12-20`) and no spaces in file or directory names.
- **Never commit secrets.** No keys, key files, `.env` files, or tokens. Test keys come from the dev-key path, not from real validators.

## Licensing of your contribution

By signing the CLA you keep the copyright in your work and grant the project owner the licenses described in it. The project stays under the Business Source License 1.1 until each version's change date, when it converts to Apache 2.0.

## Reporting a vulnerability

Please report security issues privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not post details in a public issue or pull request. Include what you found, how to reproduce it, and what you think the impact is. Please give the maintainers a reasonable time to fix the problem before you disclose it.
