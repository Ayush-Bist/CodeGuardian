"""Evaluate CodeGuardian AI on the seeded repository (recall >= 80 %, false positives <= 20 %).

Usage:  python evaluation/evaluate.py [--json]
Exit code is non-zero when a target is missed, so CI can gate on it."""

import sys

from codeguardian.cli import main

if __name__ == "__main__":
    sys.exit(main(["evaluate", *sys.argv[1:]]))
