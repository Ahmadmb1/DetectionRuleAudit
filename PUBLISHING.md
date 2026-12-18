# Owner's publication checklist

This package prepares v0.2.1-preview without changing the engine or adapter
behavior. Confirm all items before publishing. No repository or package
registry has been created by this package.

- Confirm that Ahmed Almutairi is the correct rights holder and that
  employment/IP agreements, third-party rights and applicable law permit
  this release. Obtain appropriate legal review of the custom LICENSE.
- Confirm the final project and distribution names directly on GitHub and
  PyPI, and perform any relevant trademark clearance. Public web searches
  did not establish availability. The chosen name is provisional.
- The owner supplied 10ahmad@gmail.com as the contact for licensing and security.
  Confirm that the mailbox is monitored and suitable for public contact.
- Start from the extracted package, with a new Git repository and no
  inherited Git history. Review every file before adding it.
- Create a private repository first; enable private vulnerability reporting
  when offered and verify that the SECURITY.md fallback contact is usable.
- Review .gitignore and ensure no internal reports, examples, credentials,
  real endpoint addresses, or customer material have been added.
- Run local tests. GitHub Actions workflow is included for CI; its actual
  execution/results must be verified after pushing. Python 3.9 and the
  non-Linux systems have not been tested locally.
- Attach the exact reviewed release ZIP and its matching SHA-256 checksum.
  Use the release tag v0.2.1-preview. Recalculate the checksum for any
  changed archive. Review license and documentation before public release.
- The installable package metadata and PyPI publication are deferred.
  The portable Python script is the supported delivery path.

## Start a fresh repository

Run from the extracted DetectionRuleAudit directory; review staged changes
before committing. Use your own verified Git identity.

    git init -b main
    git add .
    git status --short
    git diff --cached --stat
    git commit -m "DetectionRuleAudit v0.2.1-preview"

Create the private remote separately using your own GitHub account.
No remote upload or public release is performed by these commands.
