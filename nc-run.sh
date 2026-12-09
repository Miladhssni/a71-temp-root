#!/system/bin/sh
# One-shot client for the root pty server (started by tools/a71/root.sh).
#
#   nc-run.sh PORT IN OUT
#
# Reads shell commands from IN and writes the whole session (prompts, command
# echoes and output) to OUT.
#
# Two phone behaviours shaped this:
#   * `adb shell` tears the connection down the moment local stdin hits EOF,
#     which swallowed every piped one-shot, so the commands travel as a file.
#   * toybox nc closes the socket as soon as its stdin reaches EOF.  With
#     `nc < in.txt` that happens before the shell can answer (empty reply), so
#     the input is fed through a pipe that stays open for a moment after the
#     last line.  The IN file ends with `exit`, so the remote shell hangs up.
# `stty -echo` first: the pty is 80 columns wide and echoes every byte, so a
# long command line came back wrapped with backspace garbage.  mksh has its own
# line editor on top of the tty echo, so `set +o emacs` in the same session is
# needed too.  It has to be a separate beat - toybox stty uses TCSAFLUSH, which
# throws away anything already queued behind it, so the commands are only fed in
# after a pause.
P="$1"
IN="$2"
OUT="$3"
: > "$OUT"
( echo 'stty -echo 2>/dev/null; set +o emacs 2>/dev/null'; sleep 1; cat "$IN"; sleep 1 ) \
    | /system/bin/nc -w 5 127.0.0.1 "$P" > "$OUT" 2>&1
echo "[nc rc=$?]" >> "$OUT"
