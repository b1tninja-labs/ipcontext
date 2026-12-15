# Security policy

## What this project treats as a security property

- **Every download is untrusted.** Parsers skip what they cannot read; a failed or empty load keeps the previous data.
- **Feed URLs are written by strangers.** Only https is fetched, only hosts that resolve to public addresses, checked again on redirects and at connect time, with size and time limits.
- **Text from DNS, RDAP and feeds is data.** It is printed, never executed or followed.
- **Lookups are offline by default.** `--rdns` and `--rdap` send the address to third parties.

## Reporting

Open a private security advisory on the repository rather than a public issue. Security support is for the main branch.
