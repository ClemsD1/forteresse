from sqlalchemy import or_

from recipe_app.models import Recipe, RECIPE_CATEGORIES


def find_recipes(search_term, category, limit):
    if category and category not in RECIPE_CATEGORIES:
        return None
    query = Recipe.query
    if search_term:
        pattern = f"%{search_term}%"
        query = query.filter(
            or_(Recipe.title.ilike(pattern), Recipe.description.ilike(pattern))
        )
    if category:
        query = query.filter_by(category=category)
    return query.order_by(Recipe.created_at.desc()).limit(limit).all()


def recipe_from_form(form, owner_id, recipe=None):
    values = {
        "title": form.get("title", "").strip(),
        "description": form.get("description", "").strip(),
        "ingredients": form.get("ingredients", "").strip(),
        "instructions": form.get("instructions", "").strip(),
        "category": form.get("category", ""),
    }
    errors = []
    if not 3 <= len(values["title"]) <= 100:
        errors.append("Le titre doit contenir entre 3 et 100 caractères.")
    if not 10 <= len(values["description"]) <= 300:
        errors.append("La description doit contenir entre 10 et 300 caractères.")
    if not 5 <= len(values["ingredients"]) <= 5000:
        errors.append("Les ingrédients doivent contenir entre 5 et 5 000 caractères.")
    if not 10 <= len(values["instructions"]) <= 10000:
        errors.append("Les étapes doivent contenir entre 10 et 10 000 caractères.")
    if values["category"] not in RECIPE_CATEGORIES:
        errors.append("Choisissez une catégorie valide.")
    try:
        prep_minutes = int(form.get("prep_minutes", ""))
        servings = int(form.get("servings", ""))
        if not 1 <= prep_minutes <= 1440:
            raise ValueError
        if not 1 <= servings <= 100:
            raise ValueError
    except ValueError:
        errors.append(
            "Le temps doit être entre 1 et 1 440 minutes et les portions entre 1 et 100."
        )
        prep_minutes = servings = 1
    if errors:
        return None, errors
    data = {**values, "prep_minutes": prep_minutes, "servings": servings}
    if recipe:
        for key, value in data.items():
            setattr(recipe, key, value)
        return recipe, []
    return Recipe(**data, user_id=owner_id), []
