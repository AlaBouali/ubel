# integrations/minerva

Minerva is the console for UBEL. It is optional: every UBEL scanner works the same without it, and nothing is sent anywhere unless you join a console.

To connect a machine, use the invitation link the console gives you:

```
ubel-console join <url>
```

The machine's id and the name of the user who joins are sent to the console, which answers with the organization (id, name, slug). The credentials are saved in `$HOME/.ubel/console/<org_id>/credentials.json` (with the organization's id, name and slug), and that organization becomes the current one: the reports are sent to its console.

```
ubel-console list              # the joined organizations; the current one is marked "(current)"
ubel-console switch <org_id>   # make another joined organization the current one
ubel-console leave <org_id>    # leave an organization: its credentials are deleted from this machine
```

`leave` only forgets the credentials on this machine; the machine's API key is not revoked, so revoke it in the console (Settings > Access Tokens) to cut the machine off for good. If the organization was the current one, none is current afterwards and no report is sent until you `switch` or `join`.

To update a watchlist without a full scan:

```
ubel-console sync asset                    # in a repository: its dependencies, to the asset of the folder
ubel-console sync asset --asset-id <id>    # the same dependencies, to another repository asset
ubel-console sync machine                  # this machine as an asset (its asset id is the machine id)
```

UBEL makes a report id and the console issues a key for it (`POST /api/v1/refresh_watchlist`, with the machine's API key, the asset id, the machine id, the report id and the scan type). The key carries the organization's watchlist domain, and the packages go there. Nothing is sent when it names none.

- `sync asset` is for repositories / code bases only, not mobile, binary, MCP or other scans. It collects the dependencies of the current folder as `ubel-npm health` does (every ecosystem, no OS packages, so they must be installed), with no vulnerability lookup and no report, and fills the asset's `sca` list.
- `sync machine` collects the OS packages of this machine (Windows, Linux), with no vulnerability lookup and no report, so no earlier scan is needed. It replaces the list the machine's scans already fill: `os_sca`, or `sca` when the only saved report is `sca` (as `ubel-apt` / `-dnf` / `-yum` write). On macOS it sends the packages of the latest saved scan.

If the console is unreachable or refuses a report, the scanner prints a warning and carries on: reports are always saved locally and the exit code does not change.
