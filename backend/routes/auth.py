import boto3
from sqlalchemy.orm import Session
from fastapi import APIRouter, Depends, HTTPException
from pydantic_models.auth_models import SignupRequest

from db.db import get_db
from db.models.user import User
from secret_keys import SecretKeys
from helpers.auth_helper import get_secret_hash

router = APIRouter()
secret_keys = SecretKeys()

REGION = secret_keys.REGION
COGNITO_CLIENT_ID = secret_keys.COGNITO_CLIENT_ID
COGNITO_CLIENT_SECRET = secret_keys.COGNITO_CLIENT_SECRET

cognito_client = boto3.client("cognito-idp", region_name=REGION)


@router.post("/signup")
def signup_user(data: SignupRequest, db: Session = Depends(get_db)):
    try:
        secret_hash = get_secret_hash(
            client_id=COGNITO_CLIENT_ID,
            client_secret=COGNITO_CLIENT_SECRET,
            username=data.email,
        )

        cognito_resp = cognito_client.sign_up(
            ClientId=COGNITO_CLIENT_ID,
            Username=data.email,
            Password=data.password,
            SecretHash=secret_hash,
            UserAttributes=[
                {"Name": "email", "Value": data.email},
                {"Name": "name", "Value": data.name},
            ],
        )

        cognito_sub = cognito_resp.get("UserSub")

        if not cognito_sub:
            raise HTTPException(400, "Cognito didn't return a valid Sub.")

        new_user = User(
            username=data.name,
            email=data.email,
            cognito_sub=cognito_sub,
        )

        db.add(new_user)
        db.commit()
        db.refresh(new_user)

    except Exception as e:
        raise HTTPException(400, f"Cognito signup exception {e}")

    return {"message": "Signedup! Check your email."}
