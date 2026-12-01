from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field
from pwdlib import PasswordHash

app = FastAPI()
password_hasher = PasswordHash.recommended()

users_db: dict[str, dict] = {}


class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    first_name: str = Field(..., min_length=3)
    other_names: str = Field(..., min_length=3)
    password: str = Field(..., min_length=8)
    age: int | None = Field(default=None, ge=0)
    profile_ref: str | None = None


class UserResponseDTO(BaseModel):
    username: str
    first_name: str
    other_names: str
    age: int | None = None
    profile_ref: str | None = None


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=8)


class LoginResponse(BaseModel):
    message: str
    username: str


def hash_password(plain_password: str) -> str:
    return password_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return password_hasher.verify(plain_password, hashed_password)


def to_user_dto(record: dict) -> UserResponseDTO:
    return UserResponseDTO(
        username=record["username"],
        first_name=record["first_name"],
        other_names=record["other_names"],
        age=record["age"],
        profile_ref=record["profile_ref"],
    )


@app.get("/")
def root():
    return {"message": "This is my first day in FastAPI"}


@app.post("/users", response_model=UserResponseDTO, status_code=status.HTTP_201_CREATED)
def create_user(user: UserCreate):
    if user.username in users_db:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )

    record = {
        "username": user.username,
        "first_name": user.first_name,
        "other_names": user.other_names,
        "age": user.age,
        "profile_ref": user.profile_ref,
        "password_hash": hash_password(user.password),
    }
    users_db[user.username] = record
    return to_user_dto(record)


@app.get("/users", response_model=list[UserResponseDTO], status_code=status.HTTP_200_OK)
def get_users():
    return [to_user_dto(record) for record in users_db.values()]


@app.post("/login", response_model=LoginResponse, status_code=status.HTTP_200_OK)
def login(credentials: LoginRequest):
    record = users_db.get(credentials.username)
    if not record or not verify_password(credentials.password, record["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    return LoginResponse(message="Login successful", username=record["username"])