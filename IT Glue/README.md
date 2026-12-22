# IT Glue

Utilities for working with the IT Glue documentation platform — downloading exports and preparing import templates.

See [HOWTO.md](../HOWTO.md) for guidance on downloading and running scripts.

---

## Scripts

| Script | Description |
|---|---|
| [Download IT Glue Export.ps1](Download%20IT%20Glue%20Export.ps1) | Downloads an IT Glue account export via the IT Glue API. Requires an API key passed via parameter or `$env:ITGlueAPIKey`. |
| [Format Import Template.py](Format%20Import%20Template.py) | Checks IT Glue import CSVs for problems that make imports fail (BOM, missing or empty required fields, header case, line breaks inside fields, trailing commas, hidden characters, export-only columns, Unix line endings) and offers to write a `_fixed.csv` copy, saved with Windows line endings (CRLF), which IT Glue's password import requires. Line breaks inside fields can be flattened to ` \| `, `<br>` or a space, and columns from an IT Glue export that aren't in the import template (`id`, `resource_id`, `archived` and so on) can be removed. Waits for Enter before closing, so double-clicking it leaves the results on screen. |
