# Rebuild the status-blind follow-up

The public draft can regenerate the final outcome ledger with `python3 -B scripts/report_followup.py` from the project root. Repeating the full offline collection sequence below requires the complete archive. [Archive availability](../../REPRODUCING.md#public-draft)

The [protocol](protocol.json) specifies the repository rule, full list, dates and order. The [selection and labeling rules](frame/eligibility.txt) are covered by its SHA-256 digest. The [sampling receipt](sample_receipt.json) records the digests of the all-PR inventory, reviewed prefix and 30 selected identities. The sample is frozen before inspecting the projects' CI. The saved GitHub API responses, package inputs, console output or hashed excerpts are available under the discovery, eligibility, lineage, CI and independent-review folders. Some public job-log endpoints returned HTTP 410. Captures record these losses.

Run the commands below in the thesis directory. They use local evidence. The repository list and sample must reproduce their original hashes.

```sh
python3 -B scripts/followup_frame.py --offline
python3 -B scripts/followup_enumerate.py --offline
python3 -B scripts/followup_aws_review.py
python3 -B scripts/followup_octokit_fastify.py --adjudicate
python3 -B scripts/followup_npm_lineage.py
python3 -B scripts/followup_npm_review.py verify
python3 -B scripts/followup_sample.py
python3 -B scripts/followup_npm_ci.py --verify
python3 -B scripts/followup_octokit_fastify_ci.py
python3 -B scripts/followup_aws_ci.py
python3 -B scripts/followup_independent.py --review
python3 -B scripts/report_followup.py
```

The [CI inventory script](../../scripts/followup_ci.py) can also rebuild the case indexes. Its `index` stage accepts `--sample data/followup/sample.csv` and `--sha256` followed by the hash in the sample receipt. Fresh network collection requires GitHub read access. The feasibility decision is based only on [these 30 outcomes](outcomes.csv).
