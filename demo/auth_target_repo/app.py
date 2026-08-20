#!/usr/bin/env python3
"""Main Entry point for Target Application."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "server"))
from server.app import main

if __name__ == "__main__":
    main()
