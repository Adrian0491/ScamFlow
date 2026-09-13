"""Package-level convenience entry point — delegates to the scamflow CLI at the repo root."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scamflow import main

if __name__ == "__main__":
    main()
