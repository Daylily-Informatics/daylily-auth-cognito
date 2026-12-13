"""daycog registration for cli-core-yo 3."""

from __future__ import annotations

from cli_core_yo.spec import CliSpec, ConfigSpec, PluginSpec, XdgSpec

from .config import display_config, validate_config_text


spec = CliSpec(
    prog_name="daycog",
    app_display_name="Daycog CLI",
    dist_name="daylily-auth-cognito",
    root_help="Cognito authentication management commands",
    xdg=XdgSpec(app_dir_name="daycog"),
    config=ConfigSpec(
        xdg_relative_path="config.yaml",
        template_bytes=(
            b'COGNITO_REGION: ""\n'
            b'COGNITO_USER_POOL_ID: ""\n'
            b'COGNITO_APP_CLIENT_ID: ""\n'
            b'COGNITO_CLIENT_NAME: ""\n'
            b'COGNITO_CALLBACK_URL: ""\n'
            b'COGNITO_LOGOUT_URL: ""\n'
            b'GOOGLE_CLIENT_ID: ""\n'
            b'GOOGLE_CLIENT_SECRET: ""\n'
            b'COGNITO_DOMAIN: ""\n'
            b'AWS_PROFILE: ""\n'
            b'AWS_REGION: ""\n'
        ),
        validator=validate_config_text,
        display=display_config,
    ),
    plugins=PluginSpec(explicit=("daylily_auth_cognito.cli.plugins.register",)),
)
