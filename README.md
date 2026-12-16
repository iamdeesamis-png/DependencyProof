# DependencyProof — Repo 7

Offline Python-standard-library verifier for dependency lockfiles, local SBOM evidence, package hashes, version drift, local advisory matches, license declarations, and supply-chain policy.

## Supported lockfiles

- Python: requirements.txt (pinned specifiers and pip --hash), Pipfile.lock (JSON), and poetry.lock (TOML).
- JavaScript: npm package-lock.json / npm-shrinkwrap.json (lockfile package maps and legacy nested dependency maps), and Yarn classic yarn.lock text blocks.
- Unsupported formats, including pnpm-lock.yaml, are rejected explicitly rather than guessed. Requirements directives that include nested files or editable installs are recorded as ignored/unsupported.

## Quick start

    python3 -m unittest -v
    python3 -m dependencyproof parse fixtures/requirements.txt
    python3 -m dependencyproof sbom fixtures/package-lock.json --project demo --out sbom.json
    python3 -m dependencyproof validate-sbom sbom.json
    python3 -m dependencyproof policy sbom.json --policy examples/policy.json
    python3 -m dependencyproof advisories sbom.json fixtures/advisories.json
    python3 -m dependencyproof diff before.json after.json
    python3 -m dependencyproof report sbom.json --policy examples/policy.json --advisories fixtures/advisories.json --out evidence.json
    python3 -m dependencyproof verify-report evidence.json
    python3 -m dependencyproof audit-report evidence.json --audit audit.jsonl
    python3 -m dependencyproof verify-audit audit.jsonl

## SBOM and evidence semantics

The emitted DependencyProofSBOM/1 is a project-local JSON evidence schema, not a claim of full SPDX or CycloneDX conformance. It records package name/version, purl-like identifier, source lockfile, hashes, declared license evidence, pinning state, git/URL source flags, and duplicate/conflicting-version analysis. Missing license information is marked NOT_PROVIDED; the tool does not infer a license.

Hash verification compares lockfile-declared digests with caller-supplied local observed digests keyed by normalized name@version. No downloads or package installation occur. npm SRI digests are decoded and accepted only when digest byte length matches the declared algorithm.

Advisory evaluation uses only the locally supplied DependencyProofAdvisories/1 fixture/database. It supports exact affected-version lists and simple introduced/fixed numeric version bounds. It is not a live vulnerability feed, full ecosystem version-range engine, or CVE completeness claim.

## Policy and change detection

Default policy requires pinned versions and blocks git and direct URL dependencies. Optional gates require package hashes and declared license evidence. Duplicate and conflicting versions are reported; conflicting versions block policy. SBOM comparison reports added, removed, and version-drift components.

## ApkProof / SignProof compatibility

Imports are read-only references. ApkProof SHA-256 and package identity can be attached as related evidence; ApkProof does not provide dependency inventory, so coverage remains explicitly NOT_PROVIDED_BY_APKPROOF. SignProof verdict digest and decision can be attached as related evidence; SignProof does not provide dependency inventory, so coverage remains explicitly NOT_PROVIDED_BY_SIGNPROOF. Neither repository is modified.

## Security boundary and limitations

Local/offline only. No network, registry query, package download, installation, execution of package setup scripts, signing, external account, secret, or credential use. The project uses only Python standard library. Lockfile parsers intentionally support documented subsets; unsupported syntax must fail closed or be reviewed. Hashes establish byte equality only when an independently obtained local artifact hash is supplied. Hash-chained evidence detects tampering relative to a retained head but does not authenticate an author or provide remote attestation.
