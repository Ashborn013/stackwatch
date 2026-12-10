from __future__ import annotations

from pathlib import Path

from flask import Flask

from stackwatch import db
from stackwatch.config import AppConfig
from stackwatch.routes import bp


def create_app(config: AppConfig | None = None) -> Flask:
    cfg = config or AppConfig()
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["CVE_APP_CONFIG"] = cfg
    app.config["CVE_DB_PATH"] = Path(cfg.db_path)

    db.init_db(Path(cfg.db_path))
    app.register_blueprint(bp)
    return app
