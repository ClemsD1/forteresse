from flask import Blueprint, abort, render_template, request
from recipe_app.recipe_services import find_recipes

main_bp = Blueprint("main", __name__)


@main_bp.get("/", endpoint="index")
def homepage():
    term = request.args.get("q", "").strip()[:80]
    category = request.args.get("category", "")
    recipes = find_recipes(term, category, 24)
    if recipes is None:
        abort(400, description="Catégorie inconnue.")
    return render_template(
        "main/index.html", recipes=recipes, search_term=term, selected_category=category
    )


@main_bp.get("/conseils")
def tips():
    return render_template("main/tips.html")


@main_bp.get("/a-propos")
def about():
    return render_template("main/about.html")


@main_bp.get("/confidentialite")
def privacy():
    return render_template("main/privacy.html")
