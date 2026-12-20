# USB-free persistent boot — Muse.M / Tizen 5

`tools/build_persistent.py` turns the USB bootstrap into a USB-free boot path.
It does not add a new exploit or write firmware: the first boot still uses the
USB stick to get root, and the persistent path reuses the same exFAT trigger,
cave ROP chain, UEP neutraliser and stage1 bootstrap on subsequent boots.

This is the loop-mounted trigger variant of persistent boot. It follows the
same problem statement as issue #3 and uses the `do_exit` standby fix from
issue #7.

## How it works

On the tested Tizen 5 Muse.M firmware, `/var/lib/xkb` resolves to the
persistent `/opt/var/lib/xkb`. The signed `/usr/bin/keymap_update.sh` script
loads `/var/lib/xkb/cache_version.txt` and `eval`s it into a shell variable.
The generated `cache_version.txt` is a one-line payload that breaks out of the
assignment, waits for boot, and then:

1. exits immediately if `/proc/partitions` contains an `sda` device, so an
   inserted USB recovery stick continues to take the normal USB path;
2. atomically claims `/tmp/.tv-root-triggered` so the trigger runs at most once
   per boot;
3. loads the shipped signed `exfat_core.ko` and `exfat_fs.ko` modules directly
   (Samsung's `/etc/modprobe.d` redirects `exfat_fs` to a failing VDLinux path);
4. attaches `$P2/trigger.img` to a free loop device and mounts it read-only;
5. runs `/bin/ls /run/tv-trigger`, which fires the same `ffsReadDir` stack
   overflow used by the USB stick.

The compact kernel stage is 108 bytes. The first 8 bytes are the UEP return
stub (`mov r0, #2; bx lr`). The stage patches the UEP verifier at
`0xc01d49b8` with a branch to that stub, flushes the range, restores SP inside
the genuine 8 KiB task stack, runs signed `/bin/sh -c '. /opt/tv-root/s'`
through `call_usermodehelper`, and calls `do_exit(0)` on the trigger thread.

Calling `do_exit(0)` instead of parking the thread with
`schedule_timeout_uninterruptible` avoids leaving the media scanner's readdir
thread in `D` state holding the trigger mount, which can block standby on
Tizen 5 (issue #7). `mov r0, #0` is encoded as `mov r0, #1; sub r0, r0, #1`
because the exFAT name fragments cannot contain a `0x0000` halfword.

The cave builder is given `--stage-entry-delta 8`, which changes the ROP
stage-0 jump from `mov pc, r4` to `add pc, r4, #8`. The flush still starts at
`0xc0008470`, so both the UEP stub and the stage body are flushed; the exploit
enters at `0xc0008478` and never executes the stub as its entry point.

The 108-byte stage produces a 260-byte cave blob at payload offset 1420,
`num_ext=57`, 56 name entries, and a worst-case write of 1682 bytes from
`uniname`. That leaves 34 bytes of margin before the 8 KiB stack top
(`uniname + 1716`).

## Requirements and scope

- Start from a TV already rooted with the USB stick; the USB payload installs
  `/opt/bin/dropbearmulti` and `/opt/etc/dropbear/` under persistent `/opt`.
- The addresses are the existing `tv` profile for the T-MSM (2019 Muse.M)
  family. The persistent path was verified on `QN65Q70RAFXZA` /
  `T-MSMAKUC-1500.5`; issue #7 verified the same `do_exit` address on
  `T-MSMAKUC-1510.0`. Do not use this on another platform without porting and
  validating the constants.
- Verify that `/var/lib/xkb` is persistent on your set:

  ```sh
  readlink -f /var/lib/xkb
  ```

  On the tested firmware it is `/opt/var/lib/xkb`, which survives reboot.
  The cache file is a boot hook only because of this mount layout.
- The trigger image and stage are byte-sensitive. Do not pad, recompress, or
  hand-edit the generated artifacts.
- This is device modification: it patches UEP in kernel memory and changes
  boot behavior. Use it only on hardware you own or are explicitly authorized
  to test, and keep the official firmware recovery image available. See
  `SECURITY.md`.
- The builder references addresses and paths from the user's own firmware. It
  does not bundle or redistribute Samsung firmware, modules, certificates, or
  keys.

## Build

Inside `nix develop` (or with equivalent `arm-none-eabi-as`,
`arm-none-eabi-ld`, `arm-none-eabi-objcopy` and Python 3):

```sh
python3 tools/build_persistent.py --out-dir out/persistent --force
```

Useful options:

```sh
python3 tools/build_persistent.py \
  --root-dir /opt/tv-root \
  --dropbear-bind 127.0.0.1 \
  --out-dir out/persistent --force
```

`--root-dir` is the persistent payload directory on the TV and must be short
enough to keep the compact stage within 108 bytes (the default `/opt/tv-root`
fits exactly). `--dropbear-bind` defaults to `0.0.0.0`; set it to an interface
address when SSH should listen only there.

The build writes:

```text
out/persistent/trigger.img       8 MiB exFAT trigger
out/persistent/stage1.sh         idempotent persistent boot stage
out/persistent/s                 short-name copy of stage1.sh
out/persistent/cache_version.txt boot hook for /var/lib/xkb/cache_version.txt
out/persistent/kernel-stage.bin  108-byte kernel stage
out/persistent/cave-blob.bin     cave blob with the stage at offset 152
out/persistent/manifest.json     sizes, hashes, sizing and layout checks
```

The build verifies every relevant instruction word, rejects zero halfwords,
checks that argv[3] remains the zero terminator at the cave boundary, checks
the exFAT boot checksum and crafted name entries, and compares the injected
cave bytes against the payload.

The trigger geometry can also be checked without hardware using the existing
research simulator:

```sh
python3 research/lab-lanes/exfat/r2/simloop.py out/persistent/trigger.img --slot 6
```

For the default build this reports 56 iterations, 1680 bytes spanned, and the
expected register puts including `+528 saved r6 = 0xc00083d8` and
`+556 saved pc = 0xc053107c`.

## Prepare the payload directory

The USB bootstrap leaves the executable and keys under `/opt`:

```sh
mkdir -p /opt/tv-root
chmod 700 /opt/tv-root
cp /opt/bin/dropbearmulti /opt/tv-root/
cp /opt/etc/dropbear/authorized_keys \
   /opt/etc/dropbear/dropbear_host_ed25519 \
   /opt/etc/dropbear/dropbear_host_rsa \
   /opt/tv-root/
```

The persistent stage copies these files to `/opt/bin` and `/opt/etc/dropbear`
only when their hashes change, so later updates are idempotent and existing
server host keys are preserved.

## Install

Back up the original keymap cache and any earlier persistent artifacts first:

```sh
ssh root@TV 'if [ -e /var/lib/xkb/cache_version.txt ] && \
  [ ! -e /opt/tv-root/cache_version.txt.orig ]; then \
  cp -p /var/lib/xkb/cache_version.txt /opt/tv-root/cache_version.txt.orig; fi'
```

Copy the generated files atomically. The TV's Dropbear image has no
`sftp-server`, so pipe files over SSH rather than relying on `scp`:

```sh
for f in trigger.img stage1.sh s; do
  ssh root@TV "cat > /opt/tv-root/$f.new" < "out/persistent/$f"
done
ssh root@TV 'mv -f /opt/tv-root/trigger.img.new /opt/tv-root/trigger.img;
  mv -f /opt/tv-root/stage1.sh.new /opt/tv-root/stage1.sh;
  mv -f /opt/tv-root/s.new /opt/tv-root/s;
  sync'

ssh root@TV 'cat > /var/lib/xkb/cache_version.txt.new' < out/persistent/cache_version.txt
ssh root@TV 'mv -f /var/lib/xkb/cache_version.txt.new /var/lib/xkb/cache_version.txt; sync'
```

Verify the installed hashes against `out/persistent/manifest.json`, then reboot
with the USB stick physically removed.

## Expected result

After a USB-free reboot:

- `/tmp/.samsung-tv-rooted` and `/tmp/.tv-root-triggered` exist;
- `/proc/mounts` shows the trigger mounted at `/run/tv-trigger`;
- `/opt/bin/dropbearmulti` is listening on the configured address and
  `dropbear-root.service` is active;
- no `/bin/ls /run/tv-trigger` process remains in `D` state (the trigger
  thread calls `do_exit(0)`);
- standby and wake work without the old parked-thread hang.

Useful checks:

```sh
cat /proc/uptime
ls -ld /tmp/.samsung-tv-rooted /tmp/.tv-root-triggered
grep tv-trigger /proc/mounts
systemctl is-active dropbear-root.service
netstat -lntp | grep ':22 '
```

To check for a parked trigger thread:

```sh
for p in /proc/[0-9]*; do
  s=$(cat "$p/stat" 2>/dev/null) || continue
  case "$s" in *" (ls) D "*) echo "$p $s" ;; esac
done
```

## USB recovery behavior

The boot hook sleeps 25 seconds before arming the persistent trigger. If a USB
stick is attached, `/proc/partitions` contains `sda`, and the hook exits
without mounting `trigger.img` or starting another exploit. The USB stick
therefore remains the recovery path: insert it and reboot to use the normal
one-plug bootstrap.

If USB enumeration is slower than 25 seconds on a particular set, the delay is
`USB_GUARD_SECONDS` in `tools/build_persistent.py`. Rebuild and reinstall the
hook after changing it.

## Optional post-boot hook

After systemd is ready and Dropbear is confirmed active, the persistent stage
runs:

```sh
[ -r "$P2/post-boot.sh" ] && /bin/bash -s < "$P2/post-boot.sh" || true
```

Place an optional shell script at `/opt/tv-root/post-boot.sh` (or
`$P2/post-boot.sh` for a custom `--root-dir`). It is sourced over stdin with
`bash -s` because UEP blocks direct execution of unsigned scripts; the same
rule is why stage1 itself is read as data rather than executed. The hook runs
only when stage1 reaches its final step, and a missing file is ignored.

## Rollback

Restore the original keymap cache and remove the persistent artifacts:

```sh
ssh root@TV '
  if [ -e /opt/tv-root/cache_version.txt.orig ]; then
    cp -p /opt/tv-root/cache_version.txt.orig /var/lib/xkb/cache_version.txt
  else
    rm -f /var/lib/xkb/cache_version.txt
  fi
  rm -f /opt/tv-root/trigger.img /opt/tv-root/stage1.sh /opt/tv-root/s
  rm -f /opt/tv-root/post-boot.sh
  sync
'
```

The kernel UEP patch is not persistent; reboot applies it again only through
the trigger. The USB stick remains usable for a full recovery boot.

## Notes and limitations

- This path uses the existing `tv` trigger and cave addresses. It does not
  support the 2017/2018 Kant-M profiles without a separate port.
- `do_exit` is called while the exFAT readdir call may still hold locks. It
  released the USB device and allowed standby/wake on the tested firmware;
  watch `fuser` and standby behavior on other models.
- The generated `cache_version.txt` is an `eval`-injected shell payload. Keep
  it a single line, keep exactly one single quote, and do not edit it on the
  TV.
