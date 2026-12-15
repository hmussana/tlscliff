# Contributing

## Commit identity

All commits in this repository must be authored and committed as:

- **Name:** Hassan Mussana  
- **Email:** me@hmussana.com  

Do not use Cursor, Copilot, or other tooling identities as `GIT_AUTHOR` / `GIT_COMMITTER`.

```bash
git config user.name "Hassan Mussana"
git config user.email "me@hmussana.com"
```

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```
