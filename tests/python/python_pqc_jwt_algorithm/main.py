import jwt
from authlib.jose import jwt as authlib_jwt
from jose import jwe
from jose import jwt as jose_jwt
from jwt import PyJWKClient


def issue(claims, private_key):
    # bearer:expected python_pqc_jwt_algorithm
    return jwt.encode(claims, private_key, algorithm="RS256")


def check(token, public_key):
    # bearer:expected python_pqc_jwt_algorithm
    return jwt.decode(token, public_key, algorithms=["RS256", "ES256"], audience="api")


def python_jose(claims, private_key):
    # bearer:expected python_pqc_jwt_algorithm
    return jose_jwt.encode(claims, private_key, algorithm="ES384")


def authlib(claims, private_key):
    # bearer:expected python_pqc_jwt_algorithm
    header = {"alg": "PS256", "typ": "JWT"}
    return authlib_jwt.encode(header, claims, private_key)


def from_jwks(token, issuer):
    # bearer:expected python_pqc_jwt_algorithm
    client = PyJWKClient(f"{issuer}/.well-known/jwks.json")
    signing_key = client.get_signing_key_from_jwt(token)
    # bearer:expected python_pqc_jwt_algorithm
    return jwt.decode(token, signing_key.key, algorithms=["EdDSA"])


def configure(app):
    # bearer:expected python_pqc_jwt_algorithm
    app.config["JWT_ALGORITHM"] = "RS256"


# bearer:expected python_pqc_jwt_algorithm
SIMPLE_JWT = {
    "ALGORITHM": "RS512",
    "ROTATE_REFRESH_TOKENS": True,
}


def encrypted(plaintext, recipient_key, shared_key):
    # bearer:expected python_pqc_jwt_algorithm
    first = jwe.encrypt(plaintext, recipient_key, algorithm="RSA-OAEP-256", encryption="A256GCM")
    second = jwe.encrypt(plaintext, shared_key, algorithm="dir", encryption="A256GCM")
    return first, second


def not_reported(claims, secret, token, settings, app, model):
    first = jwt.encode(claims, secret, algorithm="HS256")
    second = jwt.decode(token, secret, algorithms=["HS256", "HS512"])
    third = jwt.encode(claims, secret, algorithm=settings.JWT_SIGNING_ALGORITHM)
    fourth = jwt.decode(token, secret, algorithms=settings.JWT_ACCEPTED_ALGORITHMS)
    app.config["JWT_ALGORITHM"] = "HS256"
    header = {"alg": "ML-DSA-65"}
    fit = model.fit(algorithm="SAMME")
    return first, second, third, fourth, header, fit
