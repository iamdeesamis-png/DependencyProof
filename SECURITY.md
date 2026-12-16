# Security notes

- Treat lockfiles and advisory files as untrusted input. Parsers reject malformed structure and do not execute package code.
- Never resolve URLs, fetch registries, run install scripts, or install dependencies; no network functionality is implemented.
- Require exact pins and block git/URL dependencies by default. Review exceptions explicitly.
- A lockfile hash is only an expected digest. Verify it against an independently obtained local artifact digest; this tool does not download artifacts.
- Advisory matching is only as complete as the local advisory dataset and supported version syntax. It is not a live security feed.
- License labels are captured only when declared in lockfile metadata; missing evidence remains NOT_PROVIDED.
- Redact URLs and secret-like values in reports. Avoid placing credentials in lockfiles or metadata.
- SBOM/report hashes and audit chains detect content changes but do not sign or authenticate the producer.
- ApkProof and SignProof integrations import references only; no existing repository files are modified.
