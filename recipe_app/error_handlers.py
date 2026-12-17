from flask import jsonify, render_template, request
from flask_wtf.csrf import CSRFError


def register_error_handlers(app):
    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="csrf_invalid", message="Jeton CSRF invalide ou expiré."), 400
        return render_template(
            "error.html", title="Formulaire expiré", message=error.description
        ), 400

    @app.errorhandler(400)
    def handle_bad_request(error):
        message = getattr(error, "description", "La requête ne peut pas être traitée.")
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="bad_request", message=message), 400
        return render_template("error.html", title="Requête invalide", message=message), 400

    @app.errorhandler(403)
    def handle_forbidden(_error):
        return render_template("403.html"), 403

    @app.errorhandler(413)
    def handle_payload_too_large(_error):
        message = "Le fichier est trop volumineux. La limite est de 4 Mo."
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="file_too_large", message=message), 413
        return render_template("error.html", title="Fichier trop volumineux", message=message), 413

    @app.errorhandler(404)
    def handle_not_found(_error):
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="not_found", message="Ressource introuvable."), 404
        return render_template(
            "error.html", title="Page introuvable", message="Cette page n'existe pas (ou plus)."
        ), 404

    @app.errorhandler(500)
    def handle_internal_server_error(_error):
        message = "Un problème inattendu est survenu. Veuillez réessayer plus tard."
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="internal_server_error", message=message), 500
        return render_template("error.html", title="Erreur interne", message=message), 500

    @app.errorhandler(429)
    def handle_too_many_requests(_error):
        message = "Trop de tentatives de connexion. Réessayez dans une minute."
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="too_many_requests", message=message), 429
        return render_template("error.html", title="Trop de tentatives", message=message), 429
