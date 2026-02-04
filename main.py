from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from jose import jwt, JWTError
from datetime import datetime, timedelta

app = FastAPI()

SECRET_KEY = "super-secret-key"   # change in real apps
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 1

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


fake_db={}
password_hash = PasswordHash(hashers=[Argon2Hasher()])

class User(BaseModel):
    username: str
    email: str
    password: str

class Login(BaseModel):
    email:str
    password:str


def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return email
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_password_hash(password: str) -> str:
    return password_hash.hash(password)


def get_password_verify(plain_pass:str,hash_password: str) :
    return password_hash.verify(plain_pass,hash_password)


@app.post("/create")
def create_user(user: User):
    if user.email  in fake_db:
        raise HTTPException(status_code=400,detail="User email already exits")

    hashed_password = get_password_hash(user.password)

     
    fake_db[user.email]= {
            "username": user.username,
            "email": user.email,
            "hashed_password": hashed_password
        }
    return{"Message Create user Successfull"}


@app.post("/login")
def login(data:Login):
    if data.email not in fake_db:
        raise HTTPException(status_code=401,detail="incorrect Email")
    
    ver_pass=get_password_verify(data.password,fake_db[data.email]["hashed_password"])
    
    if not ver_pass:
         raise HTTPException(status_code=401,detail="incorrect incorrect password")
    
    token = create_access_token({"sub": data.email})

    return {
        "access_token": token,
        "token_type": "bearer"
    }

@app.get("/secure")
def secure(token:str):
    tok=get_current_user(token)
    return{
        "Message":f"This is Secure {tok}"
    }


@app.get("/show")
def show():
    return{
        "View All Data":fake_db
    }