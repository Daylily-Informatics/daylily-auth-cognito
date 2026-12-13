# Working with daylily-auth-cognito

Use `daycog` for normal Cognito operations. Start a development shell with `source ./activate`. It installs the editable distribution with its development, web and CLI dependencies. Do not bypass the intended CLI with direct AWS calls, scripts or hand-edited configuration.

See [administrator guidance](docs/operators.md) for the active configuration, explicit credential delivery and JSON contracts. Use `daycog config path` to identify the selected file. Keep secret files, client credentials and passwords out of examples and transcripts.

Keep destructive operations behind the operator’s approval and confirmation requirements. Do not bypass a failed command or confirmation. Report the owning operation’s failure.

Keep web, SDK and CLI imports out of the core. Update the relevant [guides](docs/README.md) and contract fixtures when replacing public interfaces.
