from dotenv import load_dotenv
from pydantic_settings import BaseSettings

load_dotenv()


class SecretKeys(BaseSettings):
    REGION: str = ""
    COGNITO_CLIENT_ID: str = ""
    COGNITO_CLIENT_SECRET: str = ""
    POSTGRES_DB_URL: str = ""
