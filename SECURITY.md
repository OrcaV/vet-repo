# Security

## Reporting a vulnerability

Please report a vulnerability in vet-repo itself privately, using GitHub's
**Security → Report a vulnerability** form in this repository. Don't open a public issue.

Examples of what counts:
- a way for a scanned repo to run code on the host or escape the container
- a way to read the Claude token
- a way to get a malicious repo marked SAFE that the documented limits don't already cover

Missed malware that falls under the documented [limits](README.md#limits-and-gaps) is welcome as a
normal issue, ideally with an inert fixture that reproduces it.

## Threat model in short

- **Trusted:** your machine, this repo's code, the pinned tool versions, and the Claude API.
- **Untrusted:** everything in the scanned repo, and everything derived from it: scanner output, the AI
  review text, code excerpts.
- **Main protections:**
  - The repo is only handled inside a container with no host mounts and all Linux capabilities dropped.
  - Nothing from the repo is ever executed.
  - The AI reviewer has read-only tools and doesn't load the repo's own `.claude/` settings.
  - Excerpts are cleaned of control characters before they're printed.
  - A rule-based minimum verdict can't be lowered by the AI.
  - Only SAFE repos are copied to the host, and they're copied read-only.
- **Image integrity:** local builds pin every input by digest, hash or exact version. The published
  image is signed with cosign (keyless, by this repo's GitHub release workflow) and pinned by digest
  in your config.
