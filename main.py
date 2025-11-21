from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import jwt, datetime, bcrypt
from users_db import register_user, find_user
from dotenv import load_dotenv
import os

load_dotenv()

app = FastAPI()
SECRET_KEY = 'clave_secreta_fastapi'
security = HTTPBearer()

# Registro de usuario
@app.post("/register")
def register(data: dict):
    if find_user(data['email']):
        raise HTTPException(status_code=400, detail="Usuario ya existe")
    register_user(data['email'], data['password'])
    return {"message": "Usuario registrado exitosamente"}

# Login
@app.post("/login")
def login(data: dict):
    user = find_user(data['email'])
    if not user or not bcrypt.checkpw(data['password'].encode('utf-8'), user['password']):
        raise HTTPException(status_code=401, detail="Credenciales inválidas")

    payload = {
        "email": data['email'],
        "exp": datetime.datetime.utcnow() + datetime.timedelta(seconds=10)
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    return {"token": token}

# Ruta protegida
@app.get("/protected")
def protected(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return {"message": f"Bienvenido, {decoded['email']}"}
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expirado")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token inválido")
    
@app.post('/refresh')
def refresh(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        decoded = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=['HS256'])

        new_token = jwt.encode({
            'email': decoded['email'],
            'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=30)
        }, SECRET_KEY)

        return {'token': new_token}
    except:
        raise HTTPException(401, 'Token inválido')
