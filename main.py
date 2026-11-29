
from typing import Literal

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from firewall import inspect_prompt

app = FastAPI(
    title="AI Firewall Universal Gateway",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class PromptRequest(BaseModel):
    prompt: str


class ResponseRequest(BaseModel):
    response: str


class GatewayRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=10000)
    provider: Literal["demo"] = "demo"


def demo_ai_provider(prompt: str) -> str:
    return (
        "Demo AI Provider received your protected request. "
        "This is a simulated AI response. "
        "Your request passed through the AI Firewall Gateway."
    )


@app.get("/")
def root():
    return {
        "message": "AI Firewall Universal Gateway is running",
        "version": "2.0.0"
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/gateway/providers")
def available_providers():
    return {
        "providers": [
            {
                "id": "demo",
                "name": "Demo AI",
                "status": "available"
            }
        ]
    }


@app.post("/scan")
def scan(request: PromptRequest):
    return inspect_prompt(request.prompt)


@app.post("/scan-response")
def scan_response(request: ResponseRequest):
    result = inspect_prompt(request.response)

    return {
        "original_response": request.response,
        "protected_response": result["sanitized_prompt"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "action": result["action"],
        "findings": result["findings"],
    }


@app.post("/gateway/chat")
def gateway_chat(request: GatewayRequest):
    prompt_result = inspect_prompt(request.prompt)

    if prompt_result["action"] == "BLOCK":
        return {
            "gateway_status": "BLOCKED",
            "provider": request.provider,
            "message": "Request blocked by AI Firewall.",
            "prompt_security": prompt_result,
            "ai_response": None,
            "response_security": None
        }

    if prompt_result["action"] == "SANITIZE":
        forwarded_prompt = prompt_result["sanitized_prompt"]
    else:
        forwarded_prompt = request.prompt

    ai_response = demo_ai_provider(forwarded_prompt)

    response_result = inspect_prompt(ai_response)

    if response_result["action"] == "BLOCK":
        return {
            "gateway_status": "RESPONSE_BLOCKED",
            "provider": request.provider,
            "prompt_security": prompt_result,
            "ai_response": None,
            "response_security": response_result
        }

    return {
        "gateway_status": "COMPLETED",
        "provider": request.provider,
        "prompt_security": prompt_result,
        "forwarded_prompt": forwarded_prompt,
        "ai_response": response_result["sanitized_prompt"],
        "response_security": response_result
    }
