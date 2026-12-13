# ntfy — Email header injection via `{message}` placeholder in message title

**Severity:** Medium 4.3 — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N
(5.3 with PR:N on an open server without an auth file)
**CWE:** CWE-113 / CWE-93 (CRLF injection)
**Affected:** ntfy <= 2.38.3 · **Fixed in:** v2.38.4
**Tested on:** ntfy 2.38.3 (commit f2a23b1)
**Reported:** 1 December 2026 · **Fixed and credited** in the v2.38.4 release
notes, reporter @setiabudhi21

## Summary

Notification email templates were substituted sequentially with
`strings.ReplaceAll`: `{subject}` was replaced before `{message}`. If a
message title was the literal string `{message}`, that value was then
replaced by the raw message body, which may contain CRLF. The `Subject:` line
split, and the following lines became real email headers — including a
spoofed `From:`.

## Impact

Arbitrary header injection into the raw bytes of notification emails sent by
the ntfy server, captured as real headers in the message as sent. With the
default `smtp-sender-verify: false`, a publisher could direct email to any
address, so the server became a vehicle for sending mail whose raw bytes
carry a spoofed `From:` header.

Stated honestly: the envelope recipient is unchanged, so this is not an open
relay, and whether a mail client displays the spoofed sender was not tested
and is not claimed.

## Proof of concept (summary)

Tested on a local sandbox instance with an auth file and a local SMTP sink
capturing raw email bytes. Publishing a CRLF-bearing message with title
exactly `{message}` produced an email where `X-Injected-Header: pwned` and
`From: spoofed@example.com` appeared as real headers after the split
`Subject:` line. The control (normal title, same message) did not inject.

## Disclosure

Found during independent security research and reported privately to the
ntfy maintainer by email. Fixed in v2.38.4 with reporter credit in the
release notes. Thanks to Philipp for the fast fix.
