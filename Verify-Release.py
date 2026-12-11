from release_tools import verify_release
import sys
try:
    verify_release()
except (ValueError, OSError) as exc:
    print('FAIL:', exc, file=sys.stderr)
    sys.exit(1)
