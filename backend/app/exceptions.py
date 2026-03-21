from fastapi import Request
from fastapi.responses import JSONResponse
from loguru import logger

class AppError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        self.message = message
        self.status_code = status_code
        super().__init__(self.message)

async def app_error_handler(request: Request, exc: AppError):
    logger.error(f"AppError: {exc.message} at {request.url}")
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.message},
    )

async def global_exception_handler(request: Request, exc: Exception):
    logger.exception(f"Unhandled Exception: {str(exc)} at {request.url}")
    return JSONResponse(
        status_code=500,
        content={"error": "Internal Server Error"},
    )
