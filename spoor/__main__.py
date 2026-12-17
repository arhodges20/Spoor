"""``python -m spoor doctor <host>``: the same as the ``spoor`` command."""

import sys

from .cli import main

sys.exit(main())
