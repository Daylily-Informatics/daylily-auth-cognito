import daylily_auth_cognito as package


def test_public_root_exports_only_the_installed_version():
    assert package.__all__ == ["__version__"]
    assert package.__version__
