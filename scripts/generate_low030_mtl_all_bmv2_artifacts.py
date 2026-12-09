#!/usr/bin/env python3
"""Legacy filename retained; generate the current shared-153-bit all-task baseline."""
import sys
from generate_top030_bmv2_artifacts import main

if __name__ == "__main__":
    if "--program" not in sys.argv:
        sys.argv.extend(["--program", "low030_mtl_all"])
    main()
