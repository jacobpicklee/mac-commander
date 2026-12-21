#!/bin/sh
# Fake launchctl for the ops tests. State lives in ./loaded/<target with / as _> next to this
# script; each file holds the `launchctl print` body. Every call is appended to ./launchctl.log.
d=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$d/loaded"
printf '%s\n' "$*" >> "$d/launchctl.log"
key() { printf '%s' "$1" | tr '/' '_'; }
case "$1" in
print)
	f="$d/loaded/$(key "$2")"
	if [ -f "$f" ]; then
		printf '%s = {\n' "$2"
		cat "$f"
		printf '}\n'
		exit 0
	fi
	echo "Could not find service \"$2\" in domain" >&2
	exit 113
	;;
bootout)
	f="$d/loaded/$(key "$2")"
	if [ -f "$f" ]; then rm -f "$f"; exit 0; fi
	echo "Boot-out failed: 3: No such process" >&2
	exit 3
	;;
bootstrap)
	label=$(basename "$3" .plist)
	printf '\tpath = %s\n\tstate = running\n\tprogram = /bin/echo\n' "$3" > "$d/loaded/$(key "$2/$label")"
	exit 0
	;;
enable)
	exit 0
	;;
esac
echo "unknown subcommand" >&2
exit 1
