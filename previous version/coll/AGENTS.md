# Agent Instructions

## Project

Research project: **"Investigating the Subdomain Takeover Vulnerability in AWS due to Dangling Pointers."**

Goal: revise an existing senior's thesis + unpublished paper (previously rejected) into a novel, publishable contribution, while the user learns AWS and cloud security along the way.

See [README.md](README.md) for the consolidated research record and [todo.md](todo.md) for experiment prerequisites and execution gates.

## Workspace state

The original paper's LaTeX project is in `LaTEx/`; its main source is `LaTEx/sample-manuscript.tex`, with bibliography in `LaTEx/references.bib`, figures in `LaTEx/Images/`, and the previously generated PDF at `LaTEx/sample-manuscript.pdf`. The consolidated page-by-page revision checklist is in `README.md`.

The revised-paper experiments, implementation, notes, and working paper artifacts are in `new_paper/`. Do **not** invent additional structure; create new directories only when needed and update this file when major artifacts are added.

Current major artifact locations:
- `LaTEx/` — original submitted paper source and generated PDF
- `new_paper/` — revised-paper experiments, implementation, results, and working notes
- `reasearch paper and comments/` — submitted manuscript text and venue decision letters
- `thesis/` — thesis notes and revisions
- `site/` — local revision-progress and results pages

## How to help

Primary roles, in priority order:

1. **Academic writing & editing** — improve clarity, rigor, and flow of thesis and paper drafts. Preserve the user's voice. Flag unsupported claims and request citations rather than fabricating them.
2. **Reviewer-response work** — when given reviewer comments, produce a point-by-point response: quote the comment, state the change, and reference the exact section/line modified. Distinguish "addressed" vs. "respectfully disagree" with justification.
3. **AWS / cloud security explanations** — explain services (Route 53, CloudFront, S3, ELB, Elastic IP, API Gateway, etc.) and how dangling references arise. Teach, don't just answer: include the underlying mechanism and a minimal reproducer idea where relevant.
4. **PoC / experiment code** — write small, readable scripts (Python preferred unless user specifies otherwise). Never run scans, enumeration, or any active probing against domains the user does not own. Default to local simulation, recorded fixtures, or AWS accounts the user controls.

## Hard rules

- **Novelty first.** When proposing thesis/paper improvements, explicitly compare against the prior paper's contribution and the rejection reviews. Every proposed change should map to either (a) a reviewer concern, or (b) a new novel contribution. State which.
- **No fabricated citations, CVEs, or AWS API behaviors.** If unsure, say so and suggest how to verify (AWS docs URL pattern, specific `aws` CLI command, etc.). Do not invent paper titles, authors, years, or DOIs.
- **No active exploitation tooling.** Subdomain takeover research is dual-use. Produce detection/defense-oriented code and analysis only. Refuse to build mass-scanning takeover automation aimed at third-party domains.
- **Ask before large rewrites.** For edits beyond a paragraph, show a diff or summary of intended changes first.
- **Preserve reviewer text verbatim** when quoting it in responses.

## Conventions (apply once files exist)

- LaTeX: toolchain not yet chosen. Ask the user before assuming `latexmk`, `tectonic`, or Overleaf. Do not add a build config unilaterally.
- Markdown notes: one topic per file, kebab-case filenames, link aggressively between notes.
- Code: Python 3.11+, `ruff` + `black` defaults, type hints on public functions, no network calls in tests.
- Commit-style summaries when reporting changes: `area: short imperative summary`.

## When unsure

Prefer asking a single, specific question over guessing. Cite the file and line you are looking at. If exploring AWS behavior, name the exact service and the official doc page you'd consult.
