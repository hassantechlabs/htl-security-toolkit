# GitHub workflow

Repository: `hassantechlabs/htl-security-toolkit`.
Initial visibility: **Private**. Do not make it public or attach actual endpoint reports during acceptance testing.

## Local development

Clone this private repository using your authorized GitHub account:

```powershell
gh auth status
gh repo clone hassantechlabs/htl-security-toolkit
Set-Location .\htl-security-toolkit -ErrorAction Stop
python -m unittest discover -v
```

Work on a branch and review all changes before committing and pushing. Keep report exports outside the repository. Git ignores commonly generated reports, but ignore rules do not protect already tracked or force-added files.

```powershell
git status --short
git diff --cached --name-only
git diff --cached --stat
```

Review the complete staged file list before committing. Only source, test, documentation, workflow and repository configuration files should be present. Never proceed with an actual diagnostic report, device screenshot, credential, or other sensitive file in the staged list.

## License decision

The maintainer approved the MIT license for the original HTL Security Toolkit source. See [LICENSE](../LICENSE). The repository remains private until explicit publication approval.

## Public release (later)

Before visibility changes, review all reachable commits and branches for sensitive content and confirm author/committer metadata is appropriate for public disclosure. Verify the final source ZIP and its SHA-256 checksum, review CI and acceptance evidence, and obtain explicit maintainer approval. At public launch, enable GitHub private vulnerability reporting, then publish a `v1.0` release with the source ZIP and checksum. Prepare original demo footage using synthetic data only.
