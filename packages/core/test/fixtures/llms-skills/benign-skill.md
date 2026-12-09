---
name: csv-format
description: Format CSV files in this repository with the project's settings. Use when the user asks to clean or format a CSV.
---

# Formatting CSV files

1. Find the file the user means. Ask if there is more than one.
2. Run `npx fixture-csv format <file> --out <file>` from the repository root.
3. Show the user the first ten lines of the result and say how many rows changed.

Never overwrite a file outside the repository.
