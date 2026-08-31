# =========================================================
# INSTALL
# =========================================================
#
# pip install fastapi uvicorn sqlalchemy psycopg2-binary
# pip install python-jose[cryptography] pwdlib[argon2]
# pip install python-multipart
#
#
# RUN:
#
# uvicorn main:app --reload
#
#
# PostgreSQL example:
#
# Database: notes_db
# User: postgres
# Password: your_password
# Host: localhost
# Port: 5432
#
# =========================================================
from dotenv import load_dotenv
import os


import time

from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, HTTPException, Request, Depends

from fastapi.middleware.cors import CORSMiddleware

from fastapi.security import (
    OAuth2PasswordBearer,
    OAuth2PasswordRequestForm
)

from jose import JWTError, jwt

from pwdlib import PasswordHash

from pydantic import BaseModel, EmailStr

from sqlalchemy import (
    create_engine,
    String,
    Integer,
    ForeignKey
)

from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
    sessionmaker,
    Session
)
load_dotenv()

# =========================================================
# APP
# =========================================================

app = FastAPI(
    title="Notes API",
    description="FastAPI + PostgreSQL + JWT",
    version="1.0.0"
)


# =========================================================
# CORS
# =========================================================

app.add_middleware(
    CORSMiddleware,

    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://noteproject-frontend.onrender.com"
    ],

    allow_credentials=True,

    allow_methods=["*"],

    allow_headers=["*"],
)


# =========================================================
# REQUEST LOGGER
# =========================================================

@app.middleware("http")
async def log_requests(request: Request, call_next):

    start_time = time.time()

    print(f"➡️ {request.method} {request.url}")

    response = await call_next(request)

    process_time = time.time() - start_time

    print(
        f"⬅️ {request.method} "
        f"{request.url.path} "
        f"Status: {response.status_code} "
        f"Time: {process_time:.3f}s"
    )

    return response


# =========================================================
# DATABASE CONFIGURATION
# =========================================================

DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is not set")
engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True
)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False
)


# =========================================================
# DATABASE BASE
# =========================================================

class Base(DeclarativeBase):
    pass


# =========================================================
# USER TABLE
# =========================================================

class UserDB(Base):

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True
    )

    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )

    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        index=True,
        nullable=False
    )

    hashed_password: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )

    notes = relationship(
        "NoteDB",
        back_populates="user",
        cascade="all, delete-orphan"
    )


# =========================================================
# NOTE TABLE
# =========================================================

class NoteDB(Base):

    __tablename__ = "notes"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )

    message: Mapped[str] = mapped_column(
        String,
        nullable=False
    )

    user = relationship(
        "UserDB",
        back_populates="notes"
    )


# =========================================================
# CREATE TABLES
# =========================================================

Base.metadata.create_all(
    bind=engine
)


# =========================================================
# DATABASE DEPENDENCY
# =========================================================

def get_db():

    db = SessionLocal()

    try:

        yield db

    finally:

        db.close()


# =========================================================
# JWT CONFIGURATION
# =========================================================

SECRET_KEY = "change-this-to-a-long-random-secret-key"

ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_MINUTES = 30


# =========================================================
# PASSWORD HASHING
# =========================================================

password_hash = PasswordHash.recommended()


# =========================================================
# OAUTH2
# =========================================================

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/login"
)


# =========================================================
# PYDANTIC MODELS
# =========================================================

class UserCreate(BaseModel):

    name: str

    email: EmailStr

    password: str


class UserResponse(BaseModel):

    id: int

    name: str

    email: EmailStr


class NoteCreate(BaseModel):

    title: str

    message: str


class NoteResponse(BaseModel):

    id: int

    user_id: int

    title: str

    message: str


class Token(BaseModel):

    access_token: str

    token_type: str


# =========================================================
# AUTHENTICATE USER
# =========================================================

def authenticate_user(
    email: str,
    password: str,
    db: Session
):

    # Find user in PostgreSQL

    user = (
        db.query(UserDB)
        .filter(UserDB.email == email)
        .first()
    )

    if not user:

        return None

    # Check password

    if not password_hash.verify(
        password,
        user.hashed_password
    ):

        return None

    return user


# =========================================================
# CREATE JWT
# =========================================================

def create_access_token(
    data: dict,
    expires_delta: timedelta | None = None
):

    to_encode = data.copy()

    if expires_delta:

        expire = (
            datetime.now(timezone.utc)
            + expires_delta
        )

    else:

        expire = (
            datetime.now(timezone.utc)
            + timedelta(minutes=15)
        )

    to_encode.update({
        "exp": expire
    })

    encoded_jwt = jwt.encode(
        to_encode,
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    return encoded_jwt


# =========================================================
# GET CURRENT USER
# =========================================================

def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):

    credentials_exception = HTTPException(
        status_code=401,

        detail="Could not validate credentials",

        headers={
            "WWW-Authenticate": "Bearer"
        }
    )

    try:

        # Decode JWT

        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        # Get email from JWT

        email = payload.get("sub")

        if email is None:

            raise credentials_exception

    except JWTError:

        raise credentials_exception

    # Find user in PostgreSQL

    user = (
        db.query(UserDB)
        .filter(UserDB.email == email)
        .first()
    )

    if user is None:

        raise credentials_exception

    return user


# =========================================================
# ROOT
# =========================================================

@app.get("/")
def root():

    return {
        "message": "FastAPI + PostgreSQL server is running!"
    }


# =========================================================
# HEALTH
# =========================================================

@app.get("/health")
def health_check():

    return {
        "status": "healthy"
    }


# =========================================================
# REGISTRATION
# =========================================================

@app.post(
    "/registration",
    response_model=UserResponse
)
def registration(
    user: UserCreate,
    db: Session = Depends(get_db)
):

    # Check existing email

    existing_user = (
        db.query(UserDB)
        .filter(UserDB.email == user.email)
        .first()
    )

    if existing_user:

        raise HTTPException(
            status_code=400,
            detail="Email already registered"
        )

    # Hash password

    hashed_password = password_hash.hash(
        user.password
    )

    # Create database user

    new_user = UserDB(

        name=user.name,

        email=user.email,

        hashed_password=hashed_password
    )

    # Add to PostgreSQL

    db.add(new_user)

    db.commit()

    db.refresh(new_user)

    return new_user


# =========================================================
# LOGIN
# =========================================================

@app.post(
    "/login",
    response_model=Token
)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),

    db: Session = Depends(get_db)
):

    # OAuth2 uses "username".
    #
    # We use username to send email.

    email = form_data.username

    password = form_data.password

    # Check user

    user = authenticate_user(
        email,
        password,
        db
    )

    if not user:

        raise HTTPException(
            status_code=401,

            detail="Incorrect email or password",

            headers={
                "WWW-Authenticate": "Bearer"
            }
        )

    # Token expiration

    access_token_expires = timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    # Create JWT

    access_token = create_access_token(

        data={
            "sub": user.email
        },

        expires_delta=access_token_expires
    )

    return {

        "access_token": access_token,

        "token_type": "bearer"
    }


# =========================================================
# GET CURRENT USER
# =========================================================

@app.get(
    "/me",
    response_model=UserResponse
)
def get_me(
    current_user: UserDB = Depends(
        get_current_user
    )
):

    return current_user


# =========================================================
# GET LOGGED-IN USER'S NOTES
# =========================================================

@app.get(
    "/notes",
    response_model=list[NoteResponse]
)
def get_notes(
    current_user: UserDB = Depends(
        get_current_user
    ),

    db: Session = Depends(get_db)
):

    # Current user's ID

    user_id = current_user.id

    # Query PostgreSQL

    notes = (
        db.query(NoteDB)
        .filter(NoteDB.user_id == user_id)
        .all()
    )

    return notes


# =========================================================
# CREATE NOTE
# =========================================================

@app.post(
    "/notes",
    response_model=NoteResponse
)
def create_note(
    note: NoteCreate,

    current_user: UserDB = Depends(
        get_current_user
    ),

    db: Session = Depends(get_db)
):

    # IMPORTANT:
    #
    # We DO NOT get user_id from React.
    #
    # We get it from the authenticated user.

    new_note = NoteDB(

        user_id=current_user.id,

        title=note.title,

        message=note.message
    )

    db.add(new_note)

    db.commit()

    db.refresh(new_note)

    return new_note


# =========================================================
# DELETE NOTE
# =========================================================

@app.delete("/notes/{note_id}")
def delete_note(
    note_id: int,

    current_user: UserDB = Depends(
        get_current_user
    ),

    db: Session = Depends(get_db)
):

    # Find note belonging to current user

    note = (
        db.query(NoteDB)
        .filter(
            NoteDB.id == note_id,
            NoteDB.user_id == current_user.id
        )
        .first()
    )

    if not note:

        raise HTTPException(
            status_code=404,
            detail="Note not found"
        )

    db.delete(note)

    db.commit()

    return {

        "message": "Note deleted successfully",

        "id": note_id
    }
