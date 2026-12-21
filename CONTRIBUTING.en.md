# Contributing to LocOps

[Русский](CONTRIBUTING.md) · **English**

Thank you for your interest in contributing to **LocOps**! Please follow these guidelines when submitting changes.

1. **Branching:** create short-lived branches from `main` (`feat/<topic>`, `fix/<topic>`, `docs/<topic>`).
2. **Quality Gates:** ensure the full workspace verification pipeline passes before submitting a pull request:
   ```powershell
   powershell -ExecutionPolicy Bypass -File tools/scripts/check-all.ps1
   ```
3. **Commit Format:** follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`).
4. **Meaningful Tests:** include regression or behavior tests for bug fixes and new logic.
5. **Keep Docs Updated:** update user documentation and `CHANGELOG.md` / `CHANGELOG.en.md` alongside behavior or setting changes.
6. **Security Boundaries:** never commit secrets, keys, credentials, or shell-interpolated user input. See [`SECURITY.en.md`](SECURITY.en.md).
7. **License:** contributions are accepted under the terms of [`LICENSE`](LICENSE) (Elastic License 2.0).
