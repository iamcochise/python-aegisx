import importlib.metadata
import sys

from typer import Typer


app = Typer()


def main():
    entry_points = importlib.metadata.entry_points(group='aegisx.cli')
    for ep in entry_points:
        func = ep.load()
        func(app)
    try:
        app()
    except RuntimeError:
        print("No command specified.", file=sys.stderr)
        raise SystemExit()