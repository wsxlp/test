# 风格：命名抽象化 | 布局：分段日志 | 命名：profile_key + shaped_user | 逻辑：接口与返回保持不变
from fastapi import APIRouter, HTTPException, status, Depends
from models import UserCreate, LoginRequest, Token, UserResponse
from auth import (
    get_password_hash,
    verify_password,
    create_access_token,
    get_current_user_id,
)
from database import cosmos_db
from datetime import datetime
import uuid
import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=Token, status_code=status.HTTP_200_OK)
async def register(user_data: UserCreate):
    """
    Register a new user account
    """
    try:
        audit_hint = f"Registration attempt for email: {user_data.email}"
        logger.info(audit_hint)

        existing_record = cosmos_db.get_user_by_email(user_data.email)
        if existing_record:
            logger.warning(f"Registration failed: Email already exists {user_data.email}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="User with this email already exists",
            )

        profile_key = str(uuid.uuid4())
        profile_doc = {
            "id": profile_key,
            "username": user_data.username,
            "email": user_data.email,
            "hashed_password": get_password_hash(user_data.password),
            "created_at": datetime.utcnow().isoformat(),
        }

        created_profile = cosmos_db.create_user(profile_doc)
        logger.info(f"User created successfully: {user_data.email}")

        session_token = create_access_token(
            data={"sub": profile_key, "email": user_data.email}
        )

        shaped_user = UserResponse(
            id=created_profile["id"],
            username=created_profile["username"],
            email=created_profile["email"],
            createdAt=created_profile["created_at"],
        )

        return Token(token=session_token, user=shaped_user)

    except HTTPException:
        raise
    except ValueError as e:
        logger.error(f"Registration validation error: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(e)
        )
    except Exception as e:
        logger.error(f"Registration error: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to register user: {str(e)}",
        )


@router.post("/login", response_model=Token, status_code=status.HTTP_200_OK)
async def login(login_data: LoginRequest):
    """
    Authenticate user and receive access token
    """
    try:
        logger.info(f"Login attempt for email: {login_data.email}")
        located_profile = cosmos_db.get_user_by_email(login_data.email)
        if not located_profile:
            logger.warning(f"Login failed: User not found for email {login_data.email}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password",
            )

        if not verify_password(login_data.password, located_profile["hashed_password"]):
            logger.warning(f"Login failed: Invalid password for email {login_data.email}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password",
            )

        session_token = create_access_token(
            data={"sub": located_profile["id"], "email": located_profile["email"]}
        )

        shaped_user = UserResponse(
          id=located_profile["id"],
          username=located_profile["username"],
          email=located_profile["email"],
          createdAt=located_profile["created_at"],
        )

        logger.info(f"Login successful for user: {located_profile['email']}")
        return Token(token=session_token, user=shaped_user)

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Login error: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to login: {str(e)}",
        )
