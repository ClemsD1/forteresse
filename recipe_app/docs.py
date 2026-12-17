from pathlib import Path

from flask import Blueprint, render_template, send_file
from flask_swagger_ui import get_swaggerui_blueprint

docs_bp = Blueprint("docs", __name__)
swagger_assets_bp = get_swaggerui_blueprint(
    "/swagger-assets",
    "/openapi.json",
    config={"app_name": "L'Atelier — API"},
)


@docs_bp.get("/docs/")
def swagger_docs():
    return render_template("swagger.html")


@docs_bp.get("/openapi.json")
def openapi_spec():
    spec_path = Path(__file__).with_name("openapi.json")
    return send_file(spec_path, mimetype="application/json")
