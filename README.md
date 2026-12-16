# Fastest Log Secret Redactor — Mask PII & Keys

Entry for the make.fun bounty "Fastest Log Secret Redactor: Mask PII & Keys".

## Spec
- Entrypoint `main.ts` at the repo root, Node.js 22, standard library
  only, no network.
- Reads raw log text from `/input/<id>.in` and writes the redacted text
  to `/output/<id>.out` (same id, `.out` extension), preserving all
  other bytes, line breaks and order. Every `.in` file present is
  processed and `/output` is created when needed.
- Replacements, applied in this order:
  1. keys `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`
  2. emails `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`
  3. card-like runs `/\b(?:\d[ -]?){13,19}\b/g` → `[CARD]`, only when
     the digits alone number 13–19 and pass the Luhn check; other
     digit runs are left untouched.
- Exact-match correctness first, then speed on hidden logs up to ~2 MB.

## Run
```sh
node main.ts            # /input/*.in -> /output/*.out
# local test with other directories:
INPUT_DIR=/tmp/in OUTPUT_DIR=/tmp/out node main.ts
```

## Method
- Files are read and written as **latin1**, so every byte `0x00`–`0xFF`
  round-trips unchanged (CRLF, missing trailing newline and non-ASCII
  bytes included) while only the ASCII patterns above can match.
- Three native regex passes in the specified order, so order
  interactions (a key inside an email-shaped token, card digits inside
  an email, …) resolve exactly as specified. Cheap substring guards
  (`sk_`/`pk_`/`mfk_`, `@`) skip a pass entirely when it cannot match.
- The card pass checks Luhn in the replace callback, scanning the
  candidate's digits in place with no allocations. A separator the
  card pattern absorbs after the final digit (e.g. the space before
  the next word) is preserved, and a candidate immediately followed by
  another digit — the head of a longer than 19-digit spaced/dashed
  run — is left untouched, as are 12-digit and 20-digit runs and
  Luhn-invalid numbers.
- `main.ts` uses plain JS-compatible syntax (no TypeScript-only
  constructs), so Node 22 type-stripping runs it as-is.

## License
MIT — see `LICENSE`.

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/rinu2347-max/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/rinu2347-max/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
