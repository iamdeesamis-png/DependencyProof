# DependencyProof status — Repo 7

- Implementation: Python standard library only.
- Supported formats: requirements.txt, Pipfile.lock, poetry.lock, npm package-lock/npm-shrinkwrap JSON (modern package map and legacy nested dependency map), Yarn classic lock text.
- SBOM: local DependencyProofSBOM/1 JSON evidence schema; not claimed SPDX/CycloneDX conformant.
- Features: lockfile parsing, expected hash ingestion, caller-supplied local artifact hash comparison, SBOM validation, add/remove/version drift, local advisory evaluation, pinning/git/direct-URL policy gates, duplicate/conflict detection, declared license capture, URL/secret redaction, evidence report digest and hash-chained report ledger, read-only ApkProof/SignProof references, CLI.
- Synthetic fixtures only; no package download, execution, or installation.
- Final test suite: 44/44 PASS including unit, parser integration, CLI, negative, tamper and fuzz tests.
- CLI smoke: all five supported lockfile formats generated and validated SBOMs; ApkProof and SignProof reference imports PASS; report/audit verification PASS; expected policy/advisory/hash-mismatch BLOCK results PASS.
- Limitations: pnpm YAML and Yarn Berry formats unsupported; requirements include-directives/editable installs are not resolved; advisory ranges are exact lists or simple numeric introduced/fixed bounds; no live advisory feed; license evidence is only captured when declared; evidence hashes are not digital signatures.
- No network, phone, installation, spend, secrets, signup, publication, GitHub, commit or push.
