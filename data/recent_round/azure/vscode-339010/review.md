# VS Code #339010 remains unverified

The PR titled `chore: npm audit fix` changed 19 npm lockfiles. Its root lockfile patch includes, among other updates, transitive brace-expansion under @eslint/config-array from 5.0.9 to 5.0.12 and undici from 7.29.0 to 7.29.1. No success or failure label was assigned to this case. [Pull request](https://github.com/microsoft/vscode/pull/339010)

| Revision or job | Public evidence |
| --- | --- |
| Original PR parent `5aadd35c02c383c714053a4e91698f9be3baacc5` | The Linux job checked out that SHA, set up Electron and found the cached node_modules directory. No browser test command appears in its full console. The saved 21 check runs for this SHA contain no Linux / Browser job. [Baseline console](https://github.com/microsoft/vscode/actions/runs/36786016276/job/110127466089) |
| PR head `e5bd40541d4e2ae07b91af27e8d1905a88f4c534` | GitHub attached the green Linux / Browser check to this head. The console pins the checkout and reusable workflow to `refs/pull/339010/merge`, synthetic merge `7a339c86e94c181170605b71cab6eb6085e2d11e`. The Chromium unit command reported 34,198 passing and 148 pending. [PR console](https://github.com/microsoft/vscode/actions/runs/36788887365/job/110455543901) |
| Landed commit `d04893d507790cc1aa567b41fbbad049f5f14fa0` | The separately captured release checks contain both passing jobs and a failed Linux X64 Unit Tests job. They use another revision and workflow. Attribution of this failure to the update is unverified. [Landed commit](https://github.com/microsoft/vscode/commit/d04893d507790cc1aa567b41fbbad049f5f14fa0) |

The PR therefore supplies direct evidence of a passing browser test on a synthetic merge plus a dependency change. Its archived first-parent job performed a different task. The console excerpts retain original line numbers and the SHA-256 of each complete decoded log. The `pr-changed-files` capture records the file count and patches.
