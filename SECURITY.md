# Security Policy

## Reporting a vulnerability

CheaterEater reads sensitive local data and runs with whatever rights the user
grants it (administrator for deleted-file recovery). If you find a security
problem **in the scanner itself** — e.g. a way to make it read/write files it
shouldn't, escape the temp directory, or execute untrusted input — please
report it privately:

- Discord: `axolot_officialyt`
- or open a private security advisory on GitHub (Security → Report a vulnerability)

Please don't open a public issue for security bugs until there's a fix.

## Scope

In scope:
- Unintended file writes / path traversal in the temp bus or extraction
- Privilege issues (doing more than the user requested)
- Unsafe parsing of untrusted files (jars, logs, MFT/USN data, process memory)

Out of scope:
- Cheats being detected or not detected (that's a detection-quality issue — open a normal issue)
- Antivirus false positives (report those to the vendor; see the README)

## What the tool does with your data

- No network access of any kind.
- Reads game directories, process memory, and disk metadata.
- Writes only to `%LOCALAPPDATA%\CheaterEater\` (extracted scripts) and
  `%TEMP%\mc-integrity-scanner\<timestamp>\` (scan findings/logs).
