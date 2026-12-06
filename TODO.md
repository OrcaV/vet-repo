# TODO

## Network allow-list for the containers (planned)

**Now:** both containers have normal outbound network access. Repo code never runs, so on its own
that is not a leak. But if a tool ever has a code-execution bug, open network access is how a token
or other data would get out.

**Design:**
- Put both containers on an `--internal` Docker network with no route to the internet, your LAN,
  your machine, or cloud metadata (`169.254.169.254`).
- Add a small forward proxy container (for example tinyproxy or squid with a CONNECT allow-list) that
  is the only thing joined to both the internal network and the default network.
- Set `HTTPS_PROXY` / `HTTP_PROXY` in each container. git, pip, npm, osv-scanner and Claude Code all
  honour these.
- Use a different allow-list for each container:
  - **scan container:**
    - git: `github.com`, `codeload.github.com`
    - npm: `registry.npmjs.org`
    - PyPI: `pypi.org`, `files.pythonhosted.org`
    - Go: `proxy.golang.org`, `sum.golang.org`
    - Maven: `repo1.maven.org`, `repo.maven.apache.org`
    - OSV and semgrep: `api.osv.dev`, `osv-vulnerabilities.storage.googleapis.com`, `semgrep.dev`
    - also whatever GuardDog uses for its typosquatting lists (check its source)
  - **AI container:** `api.anthropic.com` only.
- Make the lists configurable: `VET_ALLOW_SCAN`, `VET_ALLOW_AI`.
- Add a fixture that tries to reach a non-allowed host and expects a failure, checked from inside
  the container.

**Effort:** about half a day.

## Other ideas
- Check `gradle-wrapper.jar` against the official Gradle checksums (`https://services.gradle.org/versions/all`).
- Resolve indirect (transitive) dependencies for Android without running Gradle.
- Windows support for the host scripts (they run under WSL2 today but this is untested).
