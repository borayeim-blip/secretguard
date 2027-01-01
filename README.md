# SecretGuard

**Review explicitly selected project files for likely accidentally committed credentials.**
A small defensive, offline scanner with redacted findings. Python 3.10+; no
runtime dependencies.

## Install

```sh
python -m pip install git+https://github.com/borayeim-blip/secretguard.git
secretguard --version
```

From a local checkout: `python -m pip install .`.

## Usage

Run from a project directory and explicitly name files you own or are authorized
to inspect:

```sh
secretguard examples/clean.cfg
secretguard examples/findings.cfg
secretguard --json examples/clean.cfg examples/findings.cfg
```

The examples contain synthetic placeholders and fake values only. Example output
for the findings fixture:

```text
Input 1, line 2: password-assignment
Input 1, line 3: secret-assignment
1 scanned; 2 potential finding(s).
```

Input numbers correspond to file argument order (starting at 1). Findings contain
only input number, line number and finding class. Neither values, keys, file
paths nor raw matched lines are output or persisted. The scanner reads file
contents into memory to evaluate the patterns; it does not extract or retain
a separate collection of suspected values.

## What it checks

- Simple line-start dotenv/YAML/JSON-style key/value assignments with recognized
  credential-related key suffixes, e.g. password, token, api_key,
  client_secret, private_key (case insensitive, with underscore, dot or hyphen).
- Common private-key PEM header markers, without extracting key contents.
- Some obvious empty values, environment references and placeholder strings
  are skipped to reduce noise.

This is deliberately **not** a comprehensive secrets detector, credential
validator or proof of a clean repository. It can produce false positives and
miss secrets in arbitrary text, camelCase keys, multiline values, compact
one-line JSON, encoded content, unusual names, unsupported syntax or files not
explicitly specified. No network requests, provider lookups, validity checks,
environment-variable enumeration, Git history scans, directory recursion or
automatic system-path searches are performed. It does not edit files.

## Scope

Only explicitly named relative, slash-delimited paths beneath the current
project directory are accepted. Absolute paths, traversal, symlinks, reparse
points, duplicate paths and nonregular files are rejected. The supported
portable filename subset is ASCII letters, digits, dots, underscores, hyphens
and internal spaces. Run in a trusted, stable checkout; portable filesystem
checks cannot defeat concurrent directory replacement races or hard links.
Maximum 50 files, 1 MiB UTF-8 per file (optional BOM), no NUL bytes, and 1,000
returned findings; the total count is retained. Avoid choosing system files or
any files not needed for this review.

## When you find a real secret

Review the indicated line privately. If it is a real credential, revoke/rotate
it promptly through the issuing service, investigate possible exposure, remove
the value from the source, and switch to a secret manager or local environment
configuration. Removing a value from a new commit does not remove it from
existing Git history. Do not paste the credential into logs, issues or chats.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | All selected files read, no findings |
| 1 | Potential findings (manual review needed) |
| 2 | Invalid arguments or one or more inputs could not be safely inspected |

## Development

```sh
python -m pip install .
python -m unittest discover -s tests -v
```

MIT © YEIM BORA.
