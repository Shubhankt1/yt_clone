from db.base import Base

from sqlalchemy import TEXT, Column, Integer

class User(Base):
	__tablename__ = 'users'

	id = Column(Integer, primary_key=True, index=True)
	username = Column(TEXT, nullable=False)
	email = Column(TEXT, nullable=False, unique=True, index=True)
	cognito_sub = Column(TEXT, unique=True, nullable=False, index=True)