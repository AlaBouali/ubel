# integrations/minerva

Minerva is the console for UBEL. It is optional: every UBEL scanner works the same without it, and nothing is sent anywhere unless you join a console.

To connect a machine, use the invitation link the console gives you:

```
ubel-console join <url>
```

If the console is unreachable or refuses a report, the scanner prints a warning and carries on: reports are always saved locally and the exit code does not change.
