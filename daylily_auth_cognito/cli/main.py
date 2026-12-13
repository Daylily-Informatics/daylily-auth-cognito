"""Installed daycog entry point. Import optional dependencies only on invocation."""


def main() -> int:
    try:
        from cli_core_yo.app import run

        from .spec import spec
    except ModuleNotFoundError as exc:
        if exc.name not in {"cli_core_yo", "typer", "yaml", "boto3", "rich"}:
            raise
        raise SystemExit("Install daylily-auth-cognito[cli] to run daycog") from None
    return run(spec)


if __name__ == "__main__":
    raise SystemExit(main())
