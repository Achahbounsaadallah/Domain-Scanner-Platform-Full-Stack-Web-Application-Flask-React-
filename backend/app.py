import random
import string
from sqlalchemy import or_
from flask import Flask, request, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
import datetime
import sys
import os
from flask_mail import Mail, Message
import logging


# Ajout du dossier scripts_collect dans sys.path
scripts_dir = os.path.join(os.path.abspath(os.path.dirname(__file__)), 'scripts_collect')
if scripts_dir not in sys.path:
    sys.path.append(scripts_dir)

# Import depuis scripts_collect
from scripts_collect.collect_domains import main, get_whois_data, upsert_domain
from scripts_collect.db import db, Domain, init_db,User, EmailAnalysis, WebAnalysis, TechInfo, RiskReputation
from scripts_collect.collect import main as collect_all


# Création de l'app Flask
app = Flask(__name__)
CORS(app, origins=["http://localhost:3000"], supports_credentials=True)

# Configuration base de données PostgreSQL
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://postgres:saad123@localhost:5432/ems_db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Configuration JWT
app.config['JWT_SECRET_KEY'] = 'your_jwt_secret'  # idéalement charger depuis .env
jwt = JWTManager(app)

# Initialisation de SQLAlchemy avec Flask app
init_db(app)


app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'sdoon3334@gmail.com'  # ton email
app.config['MAIL_PASSWORD'] = 'bptv qtls moep lpsv '     # mot de passe ou token d'application

mail = Mail(app)


with app.app_context():
    domains = db.session.query(Domain.domain_name).filter(
        or_(
            Domain.creation_date.is_(None),
            Domain.domain_age_years.is_(None),
            Domain.registrar.is_(None),
            Domain.registrant_name.is_(None),
            Domain.current_dns.is_(None),
            Domain.expiration_date.is_(None)
        )
    ).all()



@app.route('/register-admin', methods=['POST'])
def register_admin():
    data = request.get_json()

    name = data.get('name')
    email = data.get('email')
    password = data.get('password')

    if not all([name, email, password]):
        return jsonify({'error': 'Tous les champs sont requis'}), 400

    # Vérifier si l'utilisateur existe déjà
    if User.query.filter_by(email=email).first():
        return jsonify({'error': 'Email déjà utilisé'}), 400

    # Hachage du mot de passe
    hashed_password = generate_password_hash(password)

    # Création de l'utilisateur avec admin = True
    new_admin = User(
        name=name,
        email=email,
        password=hashed_password,
        admin=True
    )

    try:
        db.session.add(new_admin)
        db.session.commit()
        return jsonify({'msg': 'Administrateur enregistré avec succès !'}), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Erreur lors de l\'enregistrement'}), 500
    

@app.route('/login-admin', methods=['POST'])
def login_admin():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')

    if not all([email, password]):
        return jsonify({'msg': 'Champs requis manquants'}), 400

    user = User.query.filter_by(email=email, admin=True).first()
    if not user:
        return jsonify({'msg': 'Admin introuvable'}), 404

    if not check_password_hash(user.password, password):
        return jsonify({'msg': 'Mot de passe incorrect'}), 401

    # Générer un token JWT
    access_token = create_access_token(identity={'id': user.id, 'email': user.email, 'admin': True})
    return jsonify({'access_token': access_token}), 200




@app.route('/get-users', methods=['GET'])
def get_users():
    users = User.query.filter_by(admin=False).all()
    result = [{
        "id": u.id,
        "name": u.name,
        "email": u.email
    } for u in users]

    return jsonify(result), 200


@app.route('/delete-user/<int:user_id>', methods=['DELETE'])
def delete_user(user_id):
    user = User.query.filter_by(id=user_id, admin=False).first()

    if not user:
        return jsonify({"msg": "Utilisateur non trouvé ou c'est un admin."}), 404

    try:
        db.session.delete(user)
        db.session.commit()
        return jsonify({"msg": "Utilisateur supprimé avec succès."}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({"msg": "Erreur lors de la suppression.", "error": str(e)}), 500

@app.route('/register', methods=['POST'])
def register_user():
    data = request.get_json()

    # Vérifier présence des champs essentiels
    if not data or not data.get('name') or not data.get('email') or not data.get('password'):
        return jsonify({"msg": "Nom, email et mot de passe sont requis."}), 400

    # Vérifier si email déjà utilisé
    if User.query.filter_by(email=data['email']).first():
        return jsonify({"msg": "Email déjà utilisé."}), 409

    try:
        hashed_password = generate_password_hash(data['password'])
        new_user = User(
            name=data['name'],
            email=data['email'],
            password=hashed_password,
            admin=False  # Utilisateur simple
        )
        db.session.add(new_user)
        db.session.commit()
        return jsonify({"msg": "Utilisateur enregistré avec succès."}), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({"msg": "Erreur serveur lors de l'inscription.", "error": str(e)}), 500
    

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()

    if not data or not data.get('email') or not data.get('password'):
        return jsonify({"msg": "Email et mot de passe requis."}), 400

    user = User.query.filter_by(email=data['email']).first()
    if not user:
        return jsonify({"msg": "Utilisateur non trouvé."}), 404

    # Empêcher un admin de se connecter par cette route
    if user.admin:
        return jsonify({"msg": "Connexion refusée pour un compte administrateur."}), 403

    if not check_password_hash(user.password, data['password']):
        return jsonify({"msg": "Mot de passe incorrect."}), 401

    # Créer un token avec une durée d'expiration (ex: 1h)
    access_token = create_access_token(
        identity={"id": user.id, "email": user.email, "admin": user.admin},
        expires_delta=datetime.timedelta(hours=1)
    )

    return jsonify(access_token=access_token), 200

def generate_code(length=6):
    return ''.join(random.choices(string.digits, k=length))


def send_email(to_email, code):
    msg = Message(subject="Code de réinitialisation",
                  sender=app.config['MAIL_USERNAME'],
                  recipients=[to_email])
    msg.body = f"Votre code de réinitialisation est : {code}"
    mail.send(msg)

@app.route('/forgot-password', methods=['POST'])
def forgot_password():
    data = request.json
    email = data.get('email')
    is_admin = data.get('isAdmin', False)

    user = User.query.filter_by(email=email, admin=is_admin).first()
    if not user:
        return jsonify({'msg': "Email non trouvé"}), 404

    if is_admin:
        # Générer un code à 6 chiffres
        code = generate_code()
        user.reset_code = code
        db.session.commit()
        # Ici, il faut envoyer l'email avec le code (fonction à implémenter)
        send_email(user.email, code)
        return jsonify({'msg': "Code de réinitialisation envoyé par email."})

    else:
        # Pour utilisateur classique, tu peux envoyer un lien de reset par email
        # ou une autre méthode. Ici on simule juste un message.
        return jsonify({'msg': "Un lien de réinitialisation a été envoyé à votre email."})

@app.route('/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json()
    email = data.get('email')
    code = data.get('code')
    new_password = data.get('new_password')

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"error": "Utilisateur introuvable"}), 404

    if user.reset_code != code:
        return jsonify({"error": "Code invalide"}), 400

    # Réinitialiser le mot de passe
    user.set_password(new_password)
    user.reset_code = None
    db.session.commit()

    return jsonify({"message": "Mot de passe réinitialisé avec succès"})


@app.route('/logout', methods=['POST'])
def logout():
    # Code pour supprimer le token / déconnecter
    return jsonify({"message": "Déconnecté avec succès"}), 200



@app.route('/api/whois/collect', methods=['POST'])
def collect_whois():
    """Endpoint pour lancer la collecte sur des domaines donnés."""
    try:
        payload = request.get_json()
        submitted_domains = payload.get("submitted_domains", [])  # ✅ Fix

        if not submitted_domains:
            return jsonify({"status": "error", "message": "Aucun domaine fourni"}), 400

        logging.info(f"🚀 Lancement de la collecte pour {len(submitted_domains)} domaine(s) via API...")

        # ✅ Passe bien les domaines soumis à la collecte
        collect_all(submitted_domains=submitted_domains)

        return jsonify({
            "status": "success",
            "message": f"Collecte terminée pour {len(submitted_domains)} domaine(s)."
        }), 200

    except Exception as e:  # <-- obligatoire
        db.session.rollback()
        logging.error(f"Erreur lors de la collecte : {str(e)}", exc_info=True)
        return jsonify({"status": "error", "message": str(e)}), 500





@app.route('/api/domains/pending', methods=['GET'])
def get_pending_domains():
    try:
        pending_domains = Domain.query.filter(
            (Domain.whois_status == None) | (Domain.whois_status == '')
        ).all()
        result = [{"domain_name": d.domain_name} for d in pending_domains]

        return jsonify({
            "status": "success",
            "count": len(result),
            "domains": result
        }), 200

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/domains/add-names', methods=['POST'])
def add_domains_simple():
    try:
        domains = request.get_json()
        if not domains:
            return jsonify({"status": "error", "message": "Liste vide reçue"}), 400

        added = []
        updated = []

        for d in domains:
            domain_name = d.get("domain_name")
            if not domain_name:
                continue

            # Vérifier si le domaine existe déjà
            existing = db.session.query(Domain).filter_by(domain_name=domain_name).first()
            if existing:
                # ✅ Marquer pour ré-analyse
                existing.is_new = True
                updated.append(domain_name)
            else:
                # ✅ Nouveau domaine
                new_domain = Domain(domain_name=domain_name, is_new=True)
                db.session.add(new_domain)
                added.append(domain_name)

        db.session.commit()

        return jsonify({
            "status": "success",
            "message": f"{len(added)} nouveaux domaines ajoutés, {len(updated)} domaines mis à jour pour ré-analyse",
            "new_domains": added,
            "updated_domains": updated
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({"status": "error", "message": str(e)}), 500

from sqlalchemy.orm import joinedload

@app.route('/api/domains/filter-by-names', methods=['POST'])
def get_domains_by_names():
    try:
        data = request.get_json()
        domain_names = data.get('domain_names', [])
        if not domain_names:
            return jsonify({"status": "error", "message": "Liste de domaines vide"}), 400

        domains = Domain.query.options(
            joinedload(Domain.web_analysis),
            joinedload(Domain.email_analysis),
            joinedload(Domain.risk_reputation),
            joinedload(Domain.tech_info)
        ).filter(Domain.domain_name.in_(domain_names)).all()

        result = []
        for d in domains:
            domain_dict = {
                "domain_id": d.domain_id,
                "domain_name": d.domain_name,
                "creation_date": d.creation_date.isoformat() if d.creation_date else None,
                "domain_age_years": d.domain_age_years,
                "registrar": d.registrar,
                "registrant_name": d.registrant_name,
                "whois_status": d.whois_status,
                "current_dns": d.current_dns,
                "expiration_date": d.expiration_date.isoformat() if d.expiration_date else None,
                "icann_status": d.icann_status,
                "updated_at": d.updated_at.isoformat() if d.updated_at else None,
            }

            # WebAnalysis
            if d.web_analysis:
                wa = d.web_analysis[0]
                domain_dict.update({
                    "detected_tech": wa.detected_tech,
                    "ssl_active": wa.ssl_active,
                    "ssl_score": wa.ssl_score,
                    "redirects": wa.redirects,
                    "seo_status": wa.seo_status,
                    "archive_snapshots": wa.archive_snapshots,
                    "pages_indexed": wa.pages_indexed,
                    "traffic_est": wa.traffic_est,
                    "traffic_geo": wa.traffic_geo,
                })

            # EmailAnalysis
            if d.email_analysis:
                ea = d.email_analysis[0]
                domain_dict.update({
                    "mx_records": ea.mx_records,
                    "spf_record": ea.spf_record,
                    "dkim_record": ea.dkim_record,
                    "dmarc_record": ea.dmarc_record,
                    "smtp_open": ea.smtp_open,
                    "email_blacklist": ea.email_blacklist,
                    "send_history": ea.send_history,
                    "deliverability": ea.deliverability,
                })

            # RiskReputation
            if d.risk_reputation:
                rr = d.risk_reputation[0]
                domain_dict.update({
                    "da": rr.da,
                    "pa": rr.pa,
                    "ss": rr.ss,
                    "inbound_links": rr.inbound_links,
                    "dnsbl_listed": rr.dnsbl_listed,
                    "spamhaus_score": rr.spamhaus_score,
                    "safe_browsing": rr.safe_browsing,
                    "malware_status": rr.malware_status,
                })

            # TechInfo
            if d.tech_info:
                ti = d.tech_info[0]
                domain_dict.update({
                    "full_zone": ti.full_zone,
                    "hosting_provider": ti.hosting_provider,
                    "ip_address": ti.ip_address,
                    "ip_geo": ti.ip_geo,
                    "open_ports": ti.open_ports,
                    "avg_response_ms": ti.avg_response_ms,
                })

            result.append(domain_dict)

        return jsonify({"status": "success", "domains": result}), 200

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500










if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
