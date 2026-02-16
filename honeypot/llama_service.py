from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Local LLaMA Service")

class LlamaRequest(BaseModel):
    message: str
    keywords: list
    turns: int

@app.post("/analyze")
def analyze(req: LlamaRequest):
    text = req.message.lower()

    # Simple semantic fallback logic
    if "not a scam" in text:
        return {"decision": "scam"}

    if "verify" in text and "just" in text:
        return {"decision": "scam"}

    if len(req.keywords) >= 3:
        return {"decision": "scam"}

    return {"decision": "safe"}
