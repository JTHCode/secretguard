#!/bin/sh
# Runs guard.py with whichever Python 3 is installed; stdin and arguments pass straight through.
d=$(dirname "$0")
for py in python3 python "py -3"; do
  if command -v "${py%% *}" >/dev/null 2>&1 && $py -c 'import sys; sys.exit(sys.version_info < (3,))' 2>/dev/null; then
    exec $py "$d/guard.py" "$@"
  fi
done
echo "secretguard: Python 3 not found, so the guard is NOT active. Install Python 3 to protect this session." >&2
exit 1
