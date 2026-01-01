from flask import Flask, request
from flask_restful import Resource, Api 
from flask_sqlalchemy import SQLAlchemy 
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    jwt_required,
    get_jwt_identity
)
from flask_bcrypt import Bcrypt
from werkzeug.exceptions import BadRequest, Unauthorized

app = Flask(__name__)


app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///test.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["JWT_SECRET_KEY"] = "super-secret-key"  

db = SQLAlchemy(app)
api = Api(app)
jwt = JWTManager(app)
bcrypt = Bcrypt(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)

    def to_dict(self):
        return {"id": self.id, "username": self.username}


class Register(Resource):
    def post(self):
        data = request.get_json()

        if not data or "username" not in data or "password" not in data:
            raise BadRequest("Username and password required")

        if User.query.filter_by(username=data["username"]).first():
            raise BadRequest("User already exists")

        password_hash = bcrypt.generate_password_hash(
            data["password"]
        ).decode("utf-8")

        user = User(
            username=data["username"],
            password_hash=password_hash
        )

        db.session.add(user)
        db.session.commit()

        return {"message": "User registered successfully"}, 201


class Login(Resource):
    def post(self):
        data = request.get_json()

        if not data or "username" not in data or "password" not in data:
            raise BadRequest("Username and password required")

        user = User.query.filter_by(username=data["username"]).first()

        if not user or not bcrypt.check_password_hash(
            user.password_hash, data["password"]
        ):
            raise Unauthorized("Invalid credentials")

        access_token = create_access_token(identity=str(user.id))
        return {"access_token": access_token}, 200


class ProtectedResource(Resource):
    @jwt_required()
    def get(self):
        user_id = int(get_jwt_identity())
        return {
            "message": "Access granted",
            "user_id": user_id
        }, 200



api.add_resource(Register, "/auth/register")
api.add_resource(Login, "/auth/login")
api.add_resource(ProtectedResource, "/protected")



if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True, host='0.0.0.0', port=8000)
