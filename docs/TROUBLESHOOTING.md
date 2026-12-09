# Troubleshooting

Symptom first, cause second. Everything here comes from an observed failure, not
a guess.

## Driver-side messages

| Message | Cause | What to do |
|---|---|---|
| `rootshell: adb is not on PATH` | adb missing | install platform-tools, or add it to `PATH` |
| `rootshell: l11 is missing from <dir>` | partial clone / no binaries | `sh build.sh`, or re-clone with binaries |
| `rootshell: no device attached` | cable, authorisation, or USB debugging | `adb devices`, accept the key prompt on the phone |
| `rootshell: could not confirm the KASLR slide from perf (8 samples)` | phone too busy, or another process is competing for perf | let the screen settle, close heavy apps, retry |
| `rootshell: no usable perf sample after 8 tries` | same, with the scorer refusing every sample | as above; check `perfleak` and `slide` by hand ([KASLR.md](KASLR.md)) |
| `rootshell: rsh push failed - /data/.l11 is:` | the staging inode carries a stale label | the driver already uses a fresh random name; check the `ls -lZ` output it prints. A reboot clears it |
| `rootshell: rsh landed as N bytes, expected M` | truncated push | retry; check free space on `/data` |
| `rootshell: the exploit never reached the root script; last lines:` | `l11` failed before the helper | read `/data/local/tmp/l11.out`; see the table below |
| `attempt N: PARKED` repeated | the exploit is holding but the helper never ran | reboot, then retry; do not kill the parked process |
| `attempt N: <other>` | `l11` printed something unexpected | the last line printed after it is the useful part |

## Phone-side files

| Path | Written by | Contains |
|---|---|---|
| `/data/local/tmp/l11.out` | `l11` (detached) | progress log; the useful part is always the last few lines |
| `/data/.l11/root-id` | `root.sh` | the receipt: `id`, SELinux context, `enforce` value |
| `/data/.l11/mnt.err` | `root.sh` | why the bind mount failed, if it did |
| `/data/.l11/ready` | `root.sh` | health check the driver polls |

## The phone rebooted on its own

Wrong KASLR slide. The first address-dependent write landed on live kernel data
and took the kernel down. This is the documented destructive failure mode:

- no data is lost beyond unsaved work;
- `pstore` is empty on this ROM, so there is no crash log to read;
- `/data/.l11/root-id` will still hold the **previous** boot's receipt, which is
  a useful tell that the run never reached the helper.

Recovery: none needed, the phone boots normally. Do not "fix" it by passing
`-slide` unless you measured that slide independently.

## The shell connects but commands return nothing

`adb shell` drops local stdin at EOF, and toybox `nc` hangs up the moment *its*
stdin hits EOF. That is why one-shots go through `nc-run.sh`, which keeps the
pipe open for a beat after the last line and ends the input file with `exit`.

If you are driving `nc` yourself, do not pipe into `adb shell`:

```sh
# wrong - returns nothing
echo 'id' | adb shell "nc 127.0.0.1 27183"

# right - the file protocol the driver uses
adb push commands.txt /data/local/tmp/rin.txt
adb shell "sh /data/local/tmp/nc-run.sh 27183 /data/local/tmp/rin.txt /data/local/tmp/rout.txt"
adb shell "cat /data/local/tmp/rout.txt"
```

## "server nc pid=… (pipe)" instead of a pty

The bind mount failed, and `root.sh` fell back to `nc -L` around `/system/bin/sh`.
You still have a root shell, but without a tty: no line editing, no `clear`, and
some commands behave differently. `/data/.l11/mnt.err` says why. Usually the
target `/system/bin/logcat` was already busy.

## SELinux is still permissive after the run

Default behaviour: the driver leaves it permissive so the root channel keeps
working for the rest of the boot. Use `-e` to have `l11` restore enforcing as
soon as the helper has started. Either way, rebooting returns to normal.

## What not to do

- Do not kill the parked `l11` process. Reboot.
- Do not run a second full exploit in the same boot; `-r` reattaches to the
  existing server instead.
- Do not pass `-slide` from a previous boot.
- Do not raise `-p` and then connect to the old port; the server binds once.
- Do not assume `uname -r` matching means the firmware matches — check
  `ro.build.display.id` and `ro.bootloader` too.
