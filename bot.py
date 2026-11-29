import os
import secrets
import string
import logging
import requests

from flask import Flask, request, jsonify

# ==========================================
# GHOST KEY CONFIGURATION
# ==========================================

BOT_TOKEN = os.getenv("BOT_TOKEN")
PUBLIC_URL = os.getenv("PUBLIC_URL", "").rstrip("/")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET")

TELEGRAM_API = (
    f"https://api.telegram.org/bot{BOT_TOKEN}"
    if BOT_TOKEN else None
)

app = Flask(__name__)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("GhostKey")


# ==========================================
# IPHONE-STYLE PASSWORD GENERATOR
# ==========================================

def generate_password():
    """
    Apple-inspired password structure:
    16 lowercase letters
    1 uppercase letter
    1 digit
    2 hyphens

    Total: 20 characters.
    """

    characters = [
        secrets.choice(string.ascii_lowercase)
        for _ in range(16)
    ]

    characters.append(
        secrets.choice(string.ascii_uppercase)
    )

    characters.append(
        secrets.choice(string.digits)
    )

    secrets.SystemRandom().shuffle(characters)

    return (
        "".join(characters[:6])
        + "-"
        + "".join(characters[6:12])
        + "-"
        + "".join(characters[12:])
    )


# ==========================================
# TELEGRAM API
# ==========================================

def telegram_request(method, data):

    if not TELEGRAM_API:
        logger.error("BOT_TOKEN is missing.")
        return None

    try:
        response = requests.post(
            f"{TELEGRAM_API}/{method}",
            json=data,
            timeout=20
        )

        response.raise_for_status()

        result = response.json()

        if not result.get("ok"):
            logger.error("Telegram API request failed.")

        return result

    except requests.RequestException:
        logger.exception("Telegram API error.")
        return None


def send_message(chat_id, text, keyboard=None):

    data = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML"
    }

    if keyboard:
        data["reply_markup"] = keyboard

    return telegram_request("sendMessage", data)


def answer_callback(callback_id):

    if callback_id:
        telegram_request(
            "answerCallbackQuery",
            {"callback_query_id": callback_id}
        )


# ==========================================
# TELEGRAM KEYBOARD
# ==========================================

def main_keyboard():

    return {
        "inline_keyboard": [
            [
                {
                    "text": "🔐 Generate Password",
                    "callback_data": "generate"
                }
            ]
        ]
    }


def password_keyboard():

    return {
        "inline_keyboard": [
            [
                {
                    "text": "🔄 Generate Again",
                    "callback_data": "generate"
                }
            ],
            [
                {
                    "text": "🏠 Main Menu",
                    "callback_data": "menu"
                }
            ]
        ]
    }


# ==========================================
# BOT HANDLERS
# ==========================================

def show_menu(chat_id):

    send_message(
        chat_id,
        "<b>👻 Welcome to Ghost Key</b>\n\n"
        "Generate a strong iPhone-style password "
        "with one tap.\n\n"
        "🔒 20 characters\n"
        "🔡 Lowercase and uppercase letters\n"
        "🔢 Numbers\n"
        "➖ Hyphen-separated format\n\n"
        "Choose below to generate your password.",
        main_keyboard()
    )


def generate_and_send(chat_id):

    password = generate_password()

    send_message(
        chat_id,
        "<b>🔐 Your Password</b>\n\n"
        f"<code>{password}</code>\n\n"
        "Tap the password to copy it.\n\n"
        "🔒 Generated using secure randomness.\n"
        "Ghost Key does not save generated passwords.",
        password_keyboard()
    )


def handle_update(update):

    message = update.get("message")

    if message:

        chat_id = message.get("chat", {}).get("id")
        text = message.get("text", "").strip()

        if not chat_id:
            return

        if text.startswith("/start") or text.startswith("/help"):
            show_menu(chat_id)
        else:
            show_menu(chat_id)

        return

    callback = update.get("callback_query")

    if callback:

        answer_callback(callback.get("id"))

        message = callback.get("message")

        if not message:
            return

        chat_id = message.get("chat", {}).get("id")
        action = callback.get("data")

        if not chat_id:
            return

        if action == "menu":
            show_menu(chat_id)

        elif action == "generate":
            generate_and_send(chat_id)


# ==========================================
# FLASK ROUTES
# ==========================================

@app.route("/", methods=["GET"])
def home():

    return "Ghost Key is running!", 200


@app.route("/health", methods=["GET"])
def health():

    return jsonify({
        "status": "online",
        "bot": "Ghost Key"
    }), 200


@app.route("/webhook", methods=["POST"])
def webhook():

    if not WEBHOOK_SECRET:
        return "Webhook not configured", 503

    received_secret = request.headers.get(
        "X-Telegram-Bot-Api-Secret-Token", ""
    )

    if not secrets.compare_digest(
        received_secret,
        WEBHOOK_SECRET
    ):
        return "Unauthorized", 403

    update = request.get_json(silent=True)

    if not isinstance(update, dict):
        return "Invalid update", 400

    try:
        handle_update(update)

    except Exception:
        logger.exception("Webhook processing error.")

    return "OK", 200


# ==========================================
# REGISTER TELEGRAM WEBHOOK
# ==========================================

def register_webhook():

    if not BOT_TOKEN:
        logger.warning("BOT_TOKEN is missing.")
        return

    if not PUBLIC_URL:
        logger.warning("PUBLIC_URL is missing.")
        return

    if not WEBHOOK_SECRET:
        logger.warning("WEBHOOK_SECRET is missing.")
        return

    result = telegram_request(
        "setWebhook",
        {
            "url": PUBLIC_URL + "/webhook",
            "secret_token": WEBHOOK_SECRET,
            "allowed_updates": [
                "message",
                "callback_query"
            ]
        }
    )

    if result and result.get("ok"):
        logger.info("Ghost Key webhook registered.")
    else:
        logger.error("Webhook registration failed.")


register_webhook()
