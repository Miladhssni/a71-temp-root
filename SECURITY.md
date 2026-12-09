# Security policy

## The kernel bug is not the subject

This repository exists *because* of a bug: `remove_waiter()` in Samsung's 4.14
kernel clears `current->pi_blocked_on` instead of `waiter->task->pi_blocked_on`.
If you are here to report that, it is already known — upstream fixed it in
`3bfdc63936dd`, and the vendor build shipped here predates the fix. Report
vendor-side issues to Samsung.

## Problems in the port

If this code does something worse than the README says, that is a real issue and
worth reporting privately. The ones that matter:

- it writes to flash, or survives a reboot when it should not
- it corrupts user data rather than panicking
- it reaches a state that cannot be cleared by rebooting
- a binary in this repository does not match its source

Use a private advisory:
<https://github.com/Miladhssni/a71-temp-root/security/advisories/new>

For anything else — a wrong instruction, a driver that hangs, a firmware that
does not match — a normal issue is fine: the port falling over at the wrong
moment is a usability problem, not a disclosure.

## What this project will never do

- Ask for, store, or log your serial number, accounts, or keys.
- Ship a binary you cannot rebuild from the sources here.

Verify what you downloaded before you run it:

```sh
sha256sum -c SHA256SUMS
```

or build it yourself with `sh build.sh`. If the checked-in binary and the build
disagree, that is the most serious bug this project can have — report it.
