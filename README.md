# Rootscan free scan

A free GitHub Action that runs Rootscan's free passive scan on one public website and shows the result in your workflow's job summary (and, optionally, as a pull request comment). No Rootscan account or API key is needed.

> **This is a free passive check of a public website. It is not a pentest. No findings does not mean the site is secure.**

The scan checks the public site of the host you give it: the home page, a small set of linked pages, and well-known public paths. It is not a scan of one specific path. Only the host is sent to Rootscan; any path, query string or fragment in `url` is discarded and never logged.

Only scan a site you own or have permission to check. Job summaries and pull request comments in public repositories are public.

[Try it in your browser (no sign-up)](https://rootscan.ai/free-scan?url=YOUR-SITE.com&utm_source=github-action&utm_medium=readme&utm_campaign=free_scan_action&utm_content=free_scan)

[![Free security scan by Rootscan](https://rootscan.ai/badge/scan.svg)](https://rootscan.ai/free-scan?url=YOUR-SITE.com&utm_source=github-action&utm_medium=readme_badge&utm_campaign=free_scan_action&utm_content=badge)

## Usage

Save this as `.github/workflows/rootscan.yml` and replace `https://example.com` with your own public site:

```yaml
name: Rootscan free scan

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Scan public website
        id: rootscan
        uses: saahilgoel/rootscan-scan-action@v1
        with:
          url: https://example.com
          fail-on: none
```

Optional pull request comment:

```yaml
name: Rootscan pull request check

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Scan public website
        uses: saahilgoel/rootscan-scan-action@v1
        with:
          # Replace with your own public site.
          url: https://example.com
          fail-on: none
          pr-comment: "true"
          github-token: ${{ github.token }}
```

Do not use `pull_request_target` with this Action.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `url` | yes | — | One public website (bare domain or http(s) URL) that you own or have permission to check. |
| `fail-on` | no | `none` | `none`, `critical`, `high`, `medium` or `low`. Fails the step if any finding is at or above this severity. `none` never fails because of findings. `info` findings never fail the step. |
| `pr-comment` | no | `false` | Post or update a comment on the pull request. |
| `github-token` | no | empty | The workflow's `github.token`, needed only when `pr-comment` is `true`. Used only against the GitHub API and never sent to Rootscan. |

Invalid `url`, `fail-on` or `pr-comment` values fail the step before any scan request is sent.

## Outputs

All outputs are strings.

| Output | Value |
| --- | --- |
| `status` | `complete`, `running`, `rate_limited`, `blocked` or `failed`. |
| `grade` | Letter grade returned by Rootscan. Empty unless complete. |
| `score` | Score out of 100. Empty unless complete. |
| `findings-count` | Number of findings returned, including `info`. Empty unless complete. |
| `report-url` | Link to the free scan for this site on Rootscan. |
| `pentest-url` | Link to Rootscan's paid pentest pricing. |

## Failure behavior

- By default (`fail-on: none`) the Action never fails your job because of findings, and an incomplete scan (rate-limited, busy, refused, paused, unreachable, still running, or a network error) only adds a warning that says no result is available.
- If you set a severity threshold, the step fails when a finding meets it, and also when no result is available, because the workflow asked to gate on the result.
- Invalid configuration always fails the step.
- The Action never retries through another endpoint or another host.

## Permissions

`contents: read` is enough. Add `pull-requests: write` only for pull request comments.

## Rate limits

Rootscan's free scan applies shared rate limits per client IP and per target site. GitHub-hosted runners share IP addresses, so some runs can be rate-limited. Prefer `workflow_dispatch`, a schedule, or a successful deployment trigger rather than every push. Rootscan may return a recent result for a site instead of running a new check.

## Privacy

The Action sends only the normalized host to Rootscan, with a `rootscan-scan-action/<version>` User-Agent. It sends no repository name, credentials, cookies or GitHub token, and it sends no analytics events from CI. It never contacts the scanned site itself.

## Pinning

You can pin the Action to a full commit SHA instead of a tag, for example `uses: saahilgoel/rootscan-scan-action@<commit-sha>`.

## Paid testing

Need active testing? [See paid pentests](https://rootscan.ai/pricing/?utm_source=github-action&utm_medium=readme&utm_campaign=free_scan_action&utm_content=pentest). Starts at $49. Typical custom apps around $149. Exact price shown before you pay.

## Contact

- Help: hello@rootscan.ai
- Security reports: security@rootscan.ai

## License

MIT. See [LICENSE](LICENSE).
