from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from detector import analyze_url
from ml_model import predict

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class URLRequest(BaseModel):
    url: str


@app.get("/")
def home():
    return {"message": "Phishing Detector Running"}


@app.post("/scan")
def scan_url(data: URLRequest):

    risk, reasons = analyze_url(data.url)
    status, score = predict(risk)

    return {
        "url": data.url,
        "status": status,
        "risk_score": score,
        "reasons": reasons
    }