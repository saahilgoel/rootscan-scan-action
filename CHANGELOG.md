# Changelog

## 1.0.0-rc.2

- Correct the repository references to saahilgoel/rootscan-scan-action.
- Render untrusted finding text literally in the job summary and pull request comment.
- Map HTTP 429, 400 and 503 responses during MCP polling the same way as initial requests.

## 1.0.0-rc.1 (unreleased)

- First release candidate of the Rootscan free scan Action.
- Starts the scan through the free-scan JSON API and polls a running scan with MCP `get_scan_result`.
- `fail-on` defaults to `none`: the job is never failed by findings or by an incomplete scan unless a severity threshold is set.
- Job summary and optional pull request comment, with links tagged `utm_source=github-action`.
- Runs on Node 24. No SARIF output and no custom endpoint, depth or stack inputs.
