import boto3
from sqlalchemy.orm import Session
from fastapi import APIRouter, Cookie, Depends, HTTPException, Response

from pydantic_models.auth_models import (
	ConfirmSignupRequest,
	LoginRequest,
	SignupRequest,
)
from db.db import get_db
from db.models.user import User
from secret_keys import SecretKeys
from helpers.auth_helper import get_secret_hash
from db.middleware.auth_middleware import get_current_user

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


@router.post("/login")
def login_user(data: LoginRequest, response: Response):
	try:
		secret_hash = get_secret_hash(
			client_id=COGNITO_CLIENT_ID,
			client_secret=COGNITO_CLIENT_SECRET,
			username=data.email,
		)

		cognito_resp = cognito_client.initiate_auth(
			ClientId=COGNITO_CLIENT_ID,
			AuthFlow="USER_PASSWORD_AUTH",
			AuthParameters={
				"USERNAME": data.email,
				"PASSWORD": data.password,
				"SECRET_HASH": secret_hash,
			},
		)

		auth_result = cognito_resp.get("AuthenticationResult")

		if not auth_result:
			raise HTTPException(400, "Incorrect Auth Result.")

		access_token = auth_result.get("AccessToken")
		refresh_token = auth_result.get("RefreshToken")

		response.set_cookie(
			key="access_token",
			value=access_token,
			httponly=True,
			secure=True,
		)

		response.set_cookie(
			key="refresh_token",
			value=refresh_token,
			httponly=True,
			secure=True,
		)

	except Exception as e:
		raise HTTPException(400, f"Cognito login exception {e}")

	return {
		"message": "Login Successful!",
		"response": cognito_resp,
	}


@router.post("/confirm-signup")
def confirm_signup(data: ConfirmSignupRequest):
	try:
		secret_hash = get_secret_hash(
			client_id=COGNITO_CLIENT_ID,
			client_secret=COGNITO_CLIENT_SECRET,
			username=data.email,
		)

		cognito_resp = cognito_client.confirm_sign_up(
			ClientId=COGNITO_CLIENT_ID,
			Username=data.email,
			ConfirmationCode=data.otp,
			SecretHash=secret_hash,
		)

	except Exception as e:
		raise HTTPException(400, f"Cognito login exception {e}")

	return {
		"message": "User Confirmed Successful!",
		"response": cognito_resp,
	}

@router.post("/refresh")
def refresh(
	refresh_token = Cookie(None),
	user_cognito_sub = Cookie(None),
	response: Response = None,
):
	try:
		secret_hash = get_secret_hash(
			client_id=COGNITO_CLIENT_ID,
			client_secret=COGNITO_CLIENT_SECRET,
			username=user_cognito_sub,
		)

		cognito_resp = cognito_client.initiate_auth(
			ClientId=COGNITO_CLIENT_ID,
			AuthFlow = "REFRESH_TOKEN_AUTH",
			AuthParameters = {
				"REFRESH_TOKEN": refresh_token,
				"SECRET_HASH": secret_hash,
			}
		)

		auth_result = cognito_resp.get("AuthenticationResult")

		if not auth_result:
			raise HTTPException(400, "Incorrect Auth Result.")

		access_token = auth_result.get("AccessToken")

		response.set_cookie(
			key="access_token",
			value=access_token,
			httponly=True,
			secure=True,
		)

		response.set_cookie(
			key="refresh_token",
			value=refresh_token,
			httponly=True,
			secure=True,
		)

	except Exception as e:
		raise HTTPException(400, f"Cognito login exception {e}")

	return {
		"message": "Refresh Token Successful!",
		"response": cognito_resp,
	}

@router.get("/secret")
def protected_route(user=Depends(get_current_user)):
	return {
		"message": "Welcome to my secret space!",
		"user": user,
	}