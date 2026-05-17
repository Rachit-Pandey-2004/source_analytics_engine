#!/usr/bin/env python3
"""
Start the Source Analytics Engine API gateway.

Usage:
  python server.py                   # dev mode (auto-reload)
  python server.py --host 0.0.0.0 --port 8080
"""
import sys
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def main():
    parser = argparse.ArgumentParser(description="SAE API Gateway")
    parser.add_argument("--host",   default="0.0.0.0",  help="Bind host")
    parser.add_argument("--port",   default=8000, type=int, help="Bind port")
    parser.add_argument("--reload", action="store_true", default=True,
                        help="Auto-reload on code changes (dev)")
    parser.add_argument("--workers", default=1, type=int,
                        help="Number of uvicorn workers (set >1 for production)")
    args = parser.parse_args()

    import uvicorn
    uvicorn.run(
        "api.app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        workers=1 if args.reload else args.workers,
        log_level="info",
    )


if __name__ == "__main__":
    main()
