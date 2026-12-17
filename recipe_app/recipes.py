from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from recipe_app import db
from recipe_app.models import Comment, Recipe
from recipe_app.recipe_services import find_recipes, recipe_from_form

recipes_bp = Blueprint("recipes", __name__)


def _serialize_recipe(recipe):
    return {
        "id": recipe.id,
        "title": recipe.title,
        "description": recipe.description,
        "ingredients": recipe.ingredients.splitlines(),
        "instructions": recipe.instructions.splitlines(),
        "category": recipe.category,
        "prep_minutes": recipe.prep_minutes,
        "servings": recipe.servings,
        "author": recipe.author.username,
        "created_at": recipe.created_at.isoformat(),
        "url": url_for("recipes.detail", recipe_id=recipe.id, _external=False),
    }


def _recipe_for_mutation(recipe_id):
    recipe = db.session.get(Recipe, recipe_id)
    if recipe is None:
        abort(404)
    if recipe.user_id != current_user.id and current_user.role != "admin":
        abort(403)
    return recipe


@recipes_bp.route("/nouvelle", methods=["GET", "POST"], endpoint="create")
@login_required
def create_recipe():
    if request.method == "POST":
        recipe, errors = recipe_from_form(request.form, current_user.id)
        if errors:
            for error in errors:
                flash(error, "error")
            return render_template("recipes/form.html", recipe=None), 400
        db.session.add(recipe)
        db.session.commit()
        flash("Votre recette est maintenant partagée avec la communauté.", "success")
        return redirect(url_for("recipes.detail", recipe_id=recipe.id))
    return render_template("recipes/form.html", recipe=None)


@recipes_bp.get("/<int:recipe_id>", endpoint="detail")
def show_recipe(recipe_id):
    recipe = db.session.get(Recipe, recipe_id)
    if recipe is None:
        abort(404)
    return render_template("recipes/detail.html", recipe=recipe)


@recipes_bp.route("/<int:recipe_id>/modifier", methods=["GET", "POST"], endpoint="edit")
@login_required
def edit_recipe(recipe_id):
    recipe = _recipe_for_mutation(recipe_id)
    if request.method == "POST":
        _, errors = recipe_from_form(request.form, current_user.id, recipe)
        if errors:
            for error in errors:
                flash(error, "error")
            return render_template("recipes/form.html", recipe=recipe), 400
        db.session.commit()
        flash("Votre recette a été mise à jour.", "success")
        return redirect(url_for("recipes.detail", recipe_id=recipe.id))
    return render_template("recipes/form.html", recipe=recipe)


@recipes_bp.post("/<int:recipe_id>/supprimer", endpoint="delete")
@login_required
def delete_recipe(recipe_id):
    recipe = _recipe_for_mutation(recipe_id)
    db.session.delete(recipe)
    db.session.commit()
    flash("La recette a été supprimée.", "success")
    return redirect(url_for("main.index"))


@recipes_bp.post("/<int:recipe_id>/commentaires", endpoint="comment")
@login_required
def add_recipe_comment(recipe_id):
    recipe = db.session.get(Recipe, recipe_id)
    if recipe is None:
        abort(404)
    body = request.form.get("body", "").strip()
    if not body or len(body) > 1000:
        flash("Un commentaire doit contenir entre 1 et 1 000 caractères.", "error")
        return redirect(url_for("recipes.detail", recipe_id=recipe_id)), 400
    db.session.add(Comment(body=body, user_id=current_user.id, recipe_id=recipe.id))
    db.session.commit()
    flash("Votre mot doux a été publié.", "success")
    return redirect(url_for("recipes.detail", recipe_id=recipe_id) + "#discussion")


@recipes_bp.get("/api/recipes", endpoint="api_recipes")
def list_recipes_api():
    term = request.args.get("q", "").strip()[:80]
    category = request.args.get("category", "")
    recipes = find_recipes(term, category, 50)
    if recipes is None:
        return jsonify(error="invalid_category", message="Catégorie inconnue."), 400
    return jsonify(data=[_serialize_recipe(recipe) for recipe in recipes], count=len(recipes))


@recipes_bp.get("/api/recipes/<int:recipe_id>", endpoint="api_recipe")
def get_recipe_api(recipe_id):
    recipe = db.session.get(Recipe, recipe_id)
    if recipe is None:
        return jsonify(error="not_found", message="Recette introuvable."), 404
    return jsonify(data=_serialize_recipe(recipe))
