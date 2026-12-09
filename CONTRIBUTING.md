# Contributing

Useful things you can do here, roughly in order of how much they would help:

- **Port it to another A71 firmware.** This is the big one. One build works
  today; every other build needs its own offsets. Start from
  [docs/OFFSETS.md](docs/OFFSETS.md) for what has to be re-measured, then open a
  [firmware port request](https://github.com/Miladhssni/a71-temp-root/issues/new?template=firmware_port_request.md)
  with the image and the `getprop` values. Do not send guessed constants.
- **Write a POSIX driver.** `rootshell.cmd` is batch because that is what the
  author uses. A `rootshell.sh` that does the same steps — push, derive slide,
  stage the server, wait for `/data/.l11/ready`, connect with `nc` — would open
  the project to Linux and macOS. Test it before you send it.
- **Fix a doc.** If a step did not work as written, that is a bug worth
  reporting, and a better sentence is worth a PR.

Things that need care:

- **Do not change a constant without measuring it.** Offsets, the waiter index
  and the frame alignment are the difference between a root shell and a kernel
  panic. A PR that "looks about right" will be asked for the measurement.
- **No PowerShell, no extra dependencies.** The whole point of the current
  driver is that every failure is visible.
- **C sources stay C99, static, no PIE.** They run as uid 2000 and uid 0 on
  bionic with no loader to help them.

## Reporting a problem

Open an issue at <https://github.com/Miladhssni/a71-temp-root/issues> and include:

- the output of `adb shell uname -r`
- the output of `adb shell getprop ro.bootloader`
- the last 20 lines the driver printed, including which stage it stopped at

Please cut your serial number out of the paste. It identifies your device.

## Sending a change

1. Branch from `main`, one topic per branch.
2. Build with `sh build.sh` and confirm it is clean.
3. Run the change on a real A71 and say in the PR what you ran and what you saw.
4. Open the PR. Small and specific is much easier to review than a rewrite.

Commit messages: a short imperative subject line, and a body that says why. If
you fixed a failure, describe the symptom — that is the part nobody can
rediscover later.

By contributing you agree your work is licensed under the MIT license in
[LICENSE](LICENSE), and you agree to the
[Code of Conduct](CODE_OF_CONDUCT.md).
