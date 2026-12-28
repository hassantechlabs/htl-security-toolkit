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

We propose considering the MIT license for a future public release. No license has been applied yet; the owner must approve the license and confirm that all included work can be distributed. Do not describe the project as open source or make it public until this decision is made. Keep private until the acceptance gates are satisfied.

## Public release (later)

After explicit maintainer approval: add the approved license, review documentation, confirm CI status and actual Windows acceptance, publish a versioned pre-release or release tag, and prepare an original demo video using synthetic data only.
