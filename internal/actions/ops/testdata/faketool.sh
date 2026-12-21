#!/bin/sh
# Fake cache tool / tmutil / sfltool for the ops tests: logs its name and argv to ./tool.log.
# As tmutil it serves ./snapshots for listlocalsnapshots and removes lines on delete.
d=$(cd "$(dirname "$0")" && pwd)
n=$(basename "$0")
printf '%s %s\n' "$n" "$*" >> "$d/tool.log"
case "$n:$1" in
tmutil:listlocalsnapshots)
	echo "Snapshots for disk /:"
	cat "$d/snapshots" 2>/dev/null
	;;
tmutil:deletelocalsnapshots)
	grep -v "$2" "$d/snapshots" > "$d/snapshots.new"; mv "$d/snapshots.new" "$d/snapshots"
	echo "Deleted local snapshot '$2'"
	;;
sfltool:dumpbtm)
	printf '#1:\n UUID: a\n#2:\n UUID: b\n'
	;;
esac
exit 0
