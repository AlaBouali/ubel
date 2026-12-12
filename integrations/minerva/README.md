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

If the console is unreachable or refuses a report, the scanner prints a warning and carries on: reports are always saved locally and the exit code does not change.
