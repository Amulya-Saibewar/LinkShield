from pydantic import BaseModel
from dotenv import load_dotenv
import os


load_dotenv()


class Settings(BaseModel):
    host: str = os.getenv("PG_HOST", "0.0.0.0")
    port: int = int(os.getenv("PG_PORT", 8000))
    log_level: str = os.getenv("PG_LOG_LEVEL", "info")


    max_redirects: int = int(os.getenv("PG_MAX_REDIRECTS", 5))
    connect_timeout: float = float(os.getenv("PG_CONNECT_TIMEOUT", 3))
    read_timeout: float = float(os.getenv("PG_READ_TIMEOUT", 5))
    max_bytes: int = int(os.getenv("PG_MAX_BYTES", 2_000_000))
    user_agent: str = os.getenv("PG_USER_AGENT", "PhishGuard/1.0 (+https://local)")
    block_private_ips: bool = os.getenv("PG_BLOCK_PRIVATE_IPS", "true").lower() == "true"


    salt: str = os.getenv("PG_SALT", "change‑me")
    retention_days: int = int(os.getenv("PG_RETENTION_DAYS", 60))


    rdap_endpoint: str = os.getenv("PG_RDAP_ENDPOINT", "https://rdap.org/domain/")
    rdap_timeout: float = float(os.getenv("PG_RDAP_TIMEOUT", 3))


    ratelimit_per_min: int = int(os.getenv("PG_RATELIMIT_PER_MIN", 30))
    breaker_fails: int = int(os.getenv("PG_BREAKER_FAILS", 4))
    breaker_cooldown_sec: int = int(os.getenv("PG_BREAKER_COOLDOWN_SEC", 900))

    model_path: str = os.getenv("PG_MODEL_PATH", "models/xgboost.pkl")
    scaler_path: str = os.getenv("PG_SCALER_PATH", "models/scaler.pkl")


    abstain_low: float = float(os.getenv("PG_ABSTAIN_LOW", 0.45))
    abstain_high: float = float(os.getenv("PG_ABSTAIN_HIGH", 0.55))

    explain_shap: bool = os.getenv("PG_EXPLAIN_SHAP", "false").lower() == "true"

settings = Settings()