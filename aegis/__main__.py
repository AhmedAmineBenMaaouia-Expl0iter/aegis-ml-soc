"""Allow ``python -m aegis ...``."""
import sys

from aegis.cli import main

sys.exit(main())
