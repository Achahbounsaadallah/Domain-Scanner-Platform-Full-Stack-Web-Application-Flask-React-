from flask import Flask
from db import init_db, db

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = "postgresql://admin:ems123@localhost:5432/domains_scrape"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

init_db(app)  # pass the Flask app here

print("Tables created successfully")

