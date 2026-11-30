# Secure Coach for Jira (Atlassian Forge)

By Forrest Jones, for Codegeist 2026 (Apps for Software Teams, plus the Best Rovo Agents bonus).

Security bugs sit in Jira backlogs because the person assigned often hasn't fixed that
class of bug before. Secure Coach reads the issue, names the likely vulnerability class
with its OWASP Top 10 category and CWE, gives a concrete fix checklist, and links free,
legal hands-on labs (PortSwigger Web Security Academy, OverTheWire, picoCTF, OWASP Juice
Shop) so the developer can practice the fix first. The checklist can be posted to the issue
as a comment in one click.

## What's in the app

- **Rovo agent "Secure Coach"** (`rovo:agent`) with three actions:
  - `get-security-context`: reads the issue (summary, description, labels) and classifies it
  - `recommend-labs`: returns practice labs for a vulnerability class
  - `add-security-checklist`: posts the checklist and labs as an issue comment
- **Issue panel** (`jira:issuePanel`, UI Kit): shows the class, severity hint, evidence,
  checklist and labs, with an "Add checklist as a comment" button.
- `src/triage.js`: the classification and checklist logic, pure JS with Node tests.

The severity is a keyword hint, not a CVSS score, and the agent says so. The agent never
gives working exploit payloads for real systems.

## Run it

```shell
npm install
npm test                      # triage logic tests (6 pass)
npm install -g @forge/cli
forge login                   # Atlassian account + API token
forge register                # replaces app.id in manifest.yml
forge deploy
forge install                 # pick your free Atlassian developer site, product Jira
```

Free developer site: https://go.atlassian.com/cloud-dev

## License

MIT
