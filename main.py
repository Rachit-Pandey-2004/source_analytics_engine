#!/usr/bin/env python3
"""
Source Analytics Engine — Main Entry Point

Analyzes an entire GitHub repository and generates a code quality report.

Usage:
  python main.py <owner/repo> [--branch <branch>]
"""
import argparse
import sys
from pathlib import Path

# Ensure the root directory is on the path so modules import correctly
sys.path.insert(0, str(Path(__file__).resolve().parent))

from GitEye.main import cmd_analyze


def main():
    parser = argparse.ArgumentParser(
        description="Source Analytics Engine: Generate a full code quality report for a repository."
    )
    parser.add_argument("repo", help="GitHub repository in owner/repo format (e.g., 'torvalds/linux')")
    parser.add_argument("--branch", default=None, help="Branch to analyze (defaults to repo default)")
    parser.add_argument("--lazy", action="store_true", help="Only analyze cached files (do not fetch from GitHub)")
    parser.add_argument("--features", nargs="+", default=["all"], help="List of analyses to perform (e.g., code complexity). Default: all")

    args = parser.parse_args()
    
    # Map feature selection dynamically
    if "all" in args.features:
        args.feature_list = ["code", "complexity", "deps", "security"]
    else:
        args.feature_list = args.features

    # We want to eagerly fetch all files by default for a complete repo report
    args.fetch = not args.lazy

    try:
        cmd_analyze(args)
    except KeyboardInterrupt:
        print("\nAnalysis cancelled by user.")
        sys.exit(1)
    except Exception as e:
        print(f"\n[error] {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
