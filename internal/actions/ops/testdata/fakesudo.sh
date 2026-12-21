#!/bin/sh
# Fake sudo for the ops tests. Never real sudo. Usage mirrors what ops runs:
#   sudo -k
#   sudo -n -k -- <argv...>          (the no-password probe; stdin is /dev/null)
#   sudo -k -S -p '' -- <argv...>
# It reads the password line from stdin, compares it with ./password next to this script,
# and on a match runs argv as the current user (paths are sandboxed by the test's Options).
# ./mode changes behaviour: ok (default) | notadmin | hang | slow | echo | nopasswd.
# nopasswd acts like a NOPASSWD sudoers rule: no password is read, argv just runs, and
# whatever was on stdin is left for argv (recorded in ./stdin.out).
d=$(cd "$(dirname "$0")" && pwd)
printf '%s\n' "$*" >> "$d/sudo.log"
if [ "$#" -eq 1 ] && [ "$1" = "-k" ]; then exit 0; fi
mode=ok
[ -f "$d/mode" ] && mode=$(cat "$d/mode")
if [ "$1" = "-n" ]; then
	if [ "$2" != "-k" ] || [ "$3" != "--" ]; then
		echo "sudo: unexpected usage" >&2
		exit 2
	fi
	shift 3
	env > "$d/env.probe"
	cat > "$d/stdin.probe"
	if [ "$mode" = "nopasswd" ]; then exec "$@"; fi
	echo "sudo: a password is required" >&2
	exit 1
fi
if [ "$1" != "-k" ] || [ "$2" != "-S" ] || [ "$3" != "-p" ] || [ "$4" != "" ] || [ "$5" != "--" ]; then
	echo "sudo: unexpected usage" >&2
	exit 2
fi
shift 5
env > "$d/env.out"
case "$mode" in
nopasswd)
	cat > "$d/stdin.out"
	exec "$@" </dev/null
	;;
hang)
	trap '' TERM
	while :; do sleep 0.05; done
	;;
slow)
	exec sleep 30
	;;
esac
IFS= read -r pw || pw=""
case "$mode" in
notadmin)
	echo "tester is not in the sudoers file." >&2
	exit 1
	;;
echo)
	echo "sudo: echo $pw" >&2
	exit 1
	;;
esac
if [ "$pw" != "$(cat "$d/password")" ]; then
	echo "Sorry, try again." >&2
	echo "sudo: 1 incorrect password attempt" >&2
	exit 1
fi
exec "$@"
