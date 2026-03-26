"""
Snapx — przykład integracji klienta z serwerem licencyjnym.

Użycie:
    1. Wygeneruj klucz licencyjny w panelu admina.
    2. Podaj HWID (unikalny identyfikator urządzenia) — np. hash MAC adresu.
    3. Wywołaj verify_license() przy starcie programu.
    4. Wywołaj heartbeat() co ~60 sekund w tle.
"""

import hashlib
import uuid
import threading
import time

import requests

# --- Konfiguracja ---
SERVER_URL = "https://vx-relay-core.onrender.com"  # Zmień na swój URL po deploymencie
LICENSE_KEY = "TWOJ-KLUCZ-LICENCYJNY"
APP_VERSION = "1.0.0"


def get_hwid() -> str:
    """Generuje unikalny identyfikator urządzenia (HWID)."""
    try:
        import platform
        raw = platform.node() + str(uuid.getnode())
        return hashlib.sha256(raw.encode()).hexdigest()[:32].upper()
    except Exception:
        return "UNKNOWN-HWID"


def verify_license(key: str, hwid: str) -> dict:
    """
    Weryfikuje licencję przy starcie aplikacji.
    Zwraca słownik z 'valid' (bool) i 'message' (str).
    """
    try:
        resp = requests.post(
            f"{SERVER_URL}/api/v1/verify",
            json={"key": key, "hwid": hwid, "app_version": APP_VERSION},
            timeout=10,
        )
        return resp.json()
    except requests.RequestException as e:
        return {"valid": False, "message": f"Brak połączenia z serwerem: {e}"}


def send_heartbeat(key: str, hwid: str, session_id: str | None = None) -> bool:
    """
    Wysyła heartbeat do serwera. Wywołuj co ~60 sekund.
    Zwraca True jeśli OK.
    """
    try:
        payload = {"key": key, "hwid": hwid, "app_version": APP_VERSION}
        if session_id:
            payload["session_id"] = session_id
        resp = requests.post(
            f"{SERVER_URL}/api/v1/heartbeat",
            json=payload,
            timeout=10,
        )
        data = resp.json()
        return data.get("ok", False)
    except requests.RequestException:
        return False


def start_heartbeat_thread(key: str, hwid: str, session_id: str | None = None, interval: int = 60):
    """Uruchamia wątek heartbeat w tle."""
    def _loop():
        while True:
            time.sleep(interval)
            ok = send_heartbeat(key, hwid, session_id)
            if not ok:
                print("[Snapx] Heartbeat nieudany — sprawdź połączenie lub status licencji.")

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return t


# --- Przykład użycia ---
if __name__ == "__main__":
    hwid = get_hwid()
    print(f"[Snapx] HWID: {hwid}")

    result = verify_license(LICENSE_KEY, hwid)

    if not result.get("valid"):
        print(f"[Snapx] Licencja nieprawidłowa: {result.get('message')}")
        exit(1)

    session_id = result.get("session_id")
    print(f"[Snapx] Licencja OK. Wygasa: {result.get('expires') or 'LIFETIME'}")

    # Uruchom heartbeat co 60 sekund w tle
    start_heartbeat_thread(LICENSE_KEY, hwid, session_id, interval=60)

    # Twój kod aplikacji tutaj...
    print("[Snapx] Aplikacja uruchomiona.")
    while True:
        time.sleep(1)
