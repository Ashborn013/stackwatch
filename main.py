from __future__ import annotations

from stackwatch import create_app
from stackwatch.config import AppConfig


def main() -> None:
    cfg = AppConfig()
    app = create_app(cfg)
    print(f"Starting StackWatch server on http://127.0.0.1:{cfg.port} (binding {cfg.host}:{cfg.port})")
    app.run(host=cfg.host, port=cfg.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
