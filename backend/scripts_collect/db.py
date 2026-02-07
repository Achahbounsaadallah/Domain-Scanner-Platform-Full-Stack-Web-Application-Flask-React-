from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy.orm import relationship
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import logging


db = SQLAlchemy()

DB_HOST = "localhost"
DB_PORT = "5432"
DB_NAME = "domains_scrape"
DB_USER = "admin"
DB_PASSWORD = "ems123"

SQLALCHEMY_DATABASE_URL = f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
engine = create_engine(SQLALCHEMY_DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100))
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    admin = db.Column(db.Boolean, default=False)
    reset_code = db.Column(db.String(10), nullable=True)

    def set_password(self, password):
        self.password = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password, password)

class Domain(db.Model):
    __tablename__ = "domains"

    domain_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    domain_name = db.Column(db.String(255), unique=True, nullable=False)
    creation_date = db.Column(db.DateTime)
    domain_age_years = db.Column(db.Integer)
    registrar = db.Column(db.String(255))
    registrant_name = db.Column(db.String(255))
    whois_status = db.Column(db.String(50))
    current_dns = db.Column(db.String(255))
    expiration_date = db.Column(db.DateTime)
    icann_status = db.Column(db.String(50))
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    is_new = db.Column(db.Boolean, default=True)


    web_analysis = db.relationship("WebAnalysis", back_populates="domain", cascade="all, delete-orphan")
    email_analysis = db.relationship("EmailAnalysis", back_populates="domain", cascade="all, delete-orphan")
    risk_reputation = db.relationship("RiskReputation", back_populates="domain", cascade="all, delete-orphan")
    tech_info = db.relationship("TechInfo", back_populates="domain", cascade="all, delete-orphan")

class WebAnalysis(db.Model):
    __tablename__ = "web_analysis"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    domain_id = db.Column(db.Integer, db.ForeignKey('domains.domain_id'), nullable=False)
    detected_tech = db.Column(db.Text)
    ssl_active = db.Column(db.Integer)
    ssl_score = db.Column(db.String(10))
    redirects = db.Column(db.Integer)
    seo_status = db.Column(db.String(50))
    archive_snapshots = db.Column(db.Text)
    pages_indexed = db.Column(db.Integer)
    traffic_est = db.Column(db.Integer)
    traffic_geo = db.Column(db.Text)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    domain = db.relationship("Domain", back_populates="web_analysis")

class EmailAnalysis(db.Model):
    __tablename__ = "email_analysis"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    domain_id = db.Column(db.Integer, db.ForeignKey('domains.domain_id'), nullable=False)
    mx_records = db.Column(db.Text)
    spf_record = db.Column(db.Text)
    dkim_record = db.Column(db.Text)
    dmarc_record = db.Column(db.Text)
    smtp_open = db.Column(db.Integer)
    email_blacklist = db.Column(db.Text)
    send_history = db.Column(db.String(50))
    deliverability = db.Column(db.String(50))
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    domain = db.relationship("Domain", back_populates="email_analysis")

class RiskReputation(db.Model):
    __tablename__ = "risk_reputation"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    domain_id = db.Column(db.Integer, db.ForeignKey('domains.domain_id'), nullable=False)
    da = db.Column(db.Integer, nullable=True) 
    pa = db.Column(db.Integer, nullable=True)
    ss = db.Column(db.Integer, nullable=True)
    inbound_links = db.Column(db.BigInteger, nullable=True)
    dnsbl_listed = db.Column(db.Text)
    spamhaus_score = db.Column(db.Float, nullable=True)
    safe_browsing = db.Column(db.String(50))
    malware_status = db.Column(db.String(50))
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    domain = db.relationship("Domain", back_populates="risk_reputation")


class TechInfo(db.Model):
    __tablename__ = "tech_info"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    domain_id = db.Column(db.Integer, db.ForeignKey('domains.domain_id'), nullable=False)
    full_zone = db.Column(db.Text)
    hosting_provider = db.Column(db.String(255))
    ip_address = db.Column(db.String(45))
    ip_geo = db.Column(db.String(255))
    open_ports = db.Column(db.String(255))
    avg_response_ms = db.Column(db.Integer)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    domain = db.relationship("Domain", back_populates="tech_info")

def init_db(app):
    app.config['SQLALCHEMY_DATABASE_URI'] = SQLALCHEMY_DATABASE_URL
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
        'pool_size': 10,
        'max_overflow': 20,
        'pool_timeout': 30,
        'pool_pre_ping': True,
    }
    db.init_app(app)
    with app.app_context():
        db.create_all()

def mark_domain_as_processed(domain_id):
    session = db.session
    try:
        domain = session.query(Domain).filter_by(domain_id=domain_id).first()
        if domain:
            domain.is_new = False
            session.commit()
    except Exception as e:
        logging.error(f"Error marking domain {domain_id} as processed: {e}")
        session.rollback()

def fetch_domains_from_db(submitted_domains=None):
    """
    Fetch domains from the database.

    If submitted_domains is provided, fetch only those domains.
    Otherwise, fetch all NEW domains (is_new=True).
    """
    session = db.session
    try:
        query = session.query(Domain.domain_name)
        
        if submitted_domains:  # fetch only domains submitted from frontend
            query = query.filter(Domain.domain_name.in_(submitted_domains))
        else:  # fallback: fetch all new domains
            query = query.filter(Domain.is_new == True)
        
        domains = query.all()
        return [d[0] for d in domains]
    except Exception as e:
        logging.error(f"Error fetching domains from DB: {e}")
        return []