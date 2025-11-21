import bcrypt

users = []

def register_user(email, password):
    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    users.append({"email": email, "password": hashed})

def find_user(email):
    return next((u for u in users if u['email'] == email), None)
