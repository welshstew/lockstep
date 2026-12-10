# Issue tracker: Gitea

Issues and specs for this repo are Gitea issues on the private development repo, the one `origin` points at.
GitHub (the public mirror) is not used for issues.

## Access

`set -a; . ./.env; set +a`, then call the Gitea API with
`-H "Authorization: token $GITEA_TOKEN"` against `$GITEA_API` (the repo's API base, ending in
`/repos/<owner>/<repo>`). There's no CLI: use curl, and build JSON bodies with python3 so quoting is safe.
Never print the token, and never write the server's address into a committed file.

## Operations

- **Create:** `POST $GITEA_API/issues` with `title`, `body` and `labels` (label ids: `GET $GITEA_API/labels`).
- **Read:** `GET $GITEA_API/issues/<n>` and `GET $GITEA_API/issues/<n>/comments`.
- **Comment:** `POST $GITEA_API/issues/<n>/comments` with `body`.
- **Labels:** `POST` or `PUT $GITEA_API/issues/<n>/labels` with `{"labels": [ids]}`; remove one with `DELETE …/labels/<id>`.
- **Close:** `PATCH $GITEA_API/issues/<n>` with `{"state": "closed"}`.
- **A spec** is an issue whose body is the spec. Its implementation tickets are separate issues that
  reference it (`Part of #<spec>`).
- **Blocking:** a `Blocked by: #12, #14` line at the top of the body. Gitea's dependency feature is
  not relied on.

## Wayfinding (`/wayfinder`)

- **Map:** one issue titled `Map: <effort>`, holding Notes / Decisions so far / Fog.
- **Child tickets:** issues with `Part of #<map>`, a `Type:` line (research / prototype / grilling / task) and
  `Blocked by:` where needed.
- **Claim:** comment `claimed` before starting. **Resolve:** comment the answer under `## Answer`, close the issue,
  then add the gist and link to the map's Decisions so far.

## Pull requests

Work lands only through Gitea pull requests from a branch; the user merges them. PRs aren't part of triage.
