from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(  # expect: check
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
)

CORS_ALLOW_ALL_ORIGINS = True  # expect: check
CORS_ALLOW_CREDENTIALS = True  # expect: check
