"""WSGI entry point for running TrustVault locally or via Flask CLI."""

from vault_app import create_nandini_vault_app

app = create_nandini_vault_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=app.config.get("DEBUG", False))
