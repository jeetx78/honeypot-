from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from typing import List, Optional
import re
import random
import requests

# ======================
# CONFIG
# ======================
API_KEY = "1234"
MAX_TURNS = 6
GUVI_CALLBACK_URL = "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"

LLAMA_URL = "http://127.0.0.1:9001/analyze"
LLAMA_TIMEOUT = 0.45  # hard stop

# ======================
# APP INIT
# ======================
app = FastAPI(title="Agentic HoneyPot API (Hybrid Balanced)")

# ======================
# SESSION STORE
# ======================
SESSIONS = {}

# ======================
# INPUT MODELS
# ======================
class Message(BaseModel):
    sender: str
    text: str
    timestamp: int

class Metadata(BaseModel):
    channel: Optional[str] = None
    language: Optional[str] = None
    locale: Optional[str] = None

class HoneypotRequest(BaseModel):
    sessionId: str
    message: Message
    conversationHistory: List[Message]
    metadata: Optional[Metadata] = None

# ======================
# AUTH
# ======================
def verify_api_key(x_api_key: str):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API Key")

# ======================
# RULE CONFIG
# ======================
SCAM_KEYWORDS = [
    "bank", "blocked", "suspended", "verify", "urgent", "immediately",
    "upi", "otp", "account", "click", "link", "send", "pay"
]

INTENT_MAP = {
    "account_threat": ["blocked", "suspended", "closed"],
    "upi_request": ["upi", "send", "pay", "transfer"],
    "otp_request": ["otp", "one time password"],
    "link_request": ["click", "link", "verify"],
    "urgency": ["urgent", "immediately", "today"]
}

# ======================
# RULE DETECTION
# ======================
def detect_intent(text: str) -> str:
    text = text.lower()
    for intent, keywords in INTENT_MAP.items():
        if any(k in text for k in keywords):
            return intent
    return "generic"

def detect_scam(text: str) -> bool:
    return sum(1 for k in SCAM_KEYWORDS if k in text.lower()) >= 2

def request_has_mixed_language(text: str) -> bool:
    hindi_words = ["hai", "kare", "abhi", "jaldi"]
    english_words = ["verify", "update", "account"]
    return any(h in text for h in hindi_words) and any(e in text for e in english_words)

# ======================
# CONFIDENCE ENGINE
# ======================
def calculate_confidence(text: str, session: dict, intent: str) -> float:
    text_lower = text.lower()
    confidence = 0.5
    


    # Strong rule signals
    if intent in ["otp_request", "upi_request", "link_request"]:
        confidence += 0.20

    if intent == "urgency":
        confidence += 0.10

    if session["scamDetected"]:
        confidence += 0.15

    if len(session["keywords"]) >= 2:
        confidence += 0.20

    # Ambiguity penalties
    if "not a scam" in text_lower:
        confidence -= 0.30

    if "just" in text_lower and "verify" in text_lower:
        confidence -= 0.15

    if request_has_mixed_language(text_lower):
        confidence -= 0.15
    
    confidence = round(confidence, 2)

    confidence = max(0.0, min(confidence, 1.0))
    return confidence

# ======================
# LLaMA CALLER
# ======================
def call_llama(text: str, session: dict):
    try:
        payload = {
            "message": text,
            "keywords": session["keywords"],
            "turns": session["turns"]
        }

        response = requests.post(
            LLAMA_URL,
            json=payload,
            timeout=LLAMA_TIMEOUT
        )
        

        return response.json().get("decision")

    except Exception:
        return None

# ======================
# AGENT REPLY
# ======================
REPLY_BANK = {
    "account_threat": [
        "Why will my account be blocked?",
        "I used my account yesterday, what is the issue?"
    ],
    "upi_request": [
        "Why should I send money?",
        "Which department is asking for this?"
    ],
    "otp_request": [
        "OTP already came earlier, why again?",
        "I am not comfortable sharing OTP."
    ],
    "link_request": [
        "Is this an official bank link?",
        "Can you explain without sending a link?"
    ],
    "urgency": [
        "Why is it so urgent?",
        "Can this be done later?"
    ],
    "generic": [
        "Can you please explain clearly?",
        "I don’t understand what this is about."
    ]
}

def agent_reply(text: str, session: dict) -> str:
    intent = detect_intent(text)

    if intent == "otp_request" and session["otpCount"] > 0:
        return "Why is OTP being asked again?"

    if intent == "upi_request" and session["upiCount"] > 0:
        return "I already asked why money is required."

    return random.choice(REPLY_BANK.get(intent, REPLY_BANK["generic"]))

# ======================
# INTELLIGENCE EXTRACTION
# ======================
def extract_intelligence(text: str):
    upi_ids = re.findall(r"[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}", text)
    links = re.findall(r"https?://\S+", text)
    phones = re.findall(r"\+91\d{10}", text)
    keywords = [k for k in SCAM_KEYWORDS if k in text.lower()]
    return upi_ids, links, phones, keywords

# ======================
# GUVI CALLBACK
# ======================
def send_guvi_callback(session_id: str, session: dict):
    payload = {
        "sessionId": session_id,
        "scamDetected": True,
        "totalMessagesExchanged": session["turns"],
        "extractedIntelligence": {
            "bankAccounts": [],
            "upiIds": session["upiIds"],
            "phishingLinks": session["links"],
            "phoneNumbers": session["phones"],
            "suspiciousKeywords": session["keywords"]
        },
        "agentNotes": "Hybrid rules + semantic fallback detection"
    }

    try:
        requests.post(GUVI_CALLBACK_URL, json=payload, timeout=5)
    except Exception:
        pass

# ======================
# MAIN ENDPOINT
# ======================

@app.post("/honeypot/message")
def honeypot_endpoint(
    request: HoneypotRequest,
    x_api_key: str = Header(None)
):
    verify_api_key(x_api_key)
    sid = request.sessionId

    if sid not in SESSIONS:
        SESSIONS[sid] = {
            "turns": 0,
            "scamDetected": False,
            "agentActive": False,
            "completed": False,
            "upiIds": [],
            "links": [],
            "phones": [],
            "keywords": [],
            "otpCount": 0,
            "upiCount": 0
        }

    session = SESSIONS[sid]
    session["turns"] += 1
    text = request.message.text

    intent = detect_intent(text)

    if intent == "otp_request":
        session["otpCount"] += 1
    if intent == "upi_request":
        session["upiCount"] += 1

    upi, links, phones, keywords = extract_intelligence(text)
    session["upiIds"].extend(upi)
    session["links"].extend(links)
    session["phones"].extend(phones)
    session["keywords"].extend(keywords)

    for k in ["upiIds", "links", "phones", "keywords"]:
        session[k] = list(set(session[k]))

    confidence = calculate_confidence(text, session, intent)
    


    # Decision Logic
    if confidence >= 0.68:
        session["agentActive"] = detect_scam(text)

    elif  confidence >= 0.45:
        llama_decision = call_llama(text, session)
        if llama_decision == "scam":
            session["agentActive"] = True
            session["scamDetected"] = True
        elif llama_decision == "safe":
            session["agentActive"] = False
        else:
            session["agentActive"] = detect_scam(text)

    else:
        session["agentActive"] = detect_scam(text)

    reply = (
        agent_reply(text, session)
        if session["agentActive"]
        else "Hello, how can I help you?"
    )

    if session["agentActive"] and not session["completed"] and session["turns"] >= MAX_TURNS:
        send_guvi_callback(sid, session)
        session["completed"] = True

    return {
        "status": "success",
        "reply": reply
    }
