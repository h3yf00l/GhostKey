
import os
import secrets
import string
import html
import logging
import requests

from flask import Flask, request, jsonify

# -----------------------------
# GHOST KEY CONFIGURATION
# -----------------------------

app = Flask(__name__)

BOT_TOKEN = os.environ["BOT_TOKEN"]
PUBLIC_URL = os.environ["PUBLIC_URL"].rstrip("/")
WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"]

API = f"https://api.telegram.org/bot{BOT_TOKEN}"

logging.basicConfig(level=logging.WARNING)
logging.getLogger("werkzeug").setLevel(logging.ERROR)


# -----------------------------
# DICTIONARY WORDS
# -----------------------------

WORDS = [
    "Tiger", "Apple", "River", "Cloud", "Forest",
    "Ocean", "Rocket", "Eagle", "Maple", "Silver",
    "Shadow", "Thunder", "Winter", "Falcon", "Crystal",
    "Planet", "Sunset", "Velvet", "Dragon", "Galaxy",
    "Willow", "Meadow", "Candle", "Castle", "Harbor",
    "Jungle", "Marble", "Phoenix", "Coral", "Breeze",
    "Lemon", "Clover", "Copper", "Comet", "Garden",
    "Lantern", "Mountain", "Pearl", "Sapphire", "Storm",
    "Autumn", "Butterfly", "Canyon", "Dolphin", "Emerald",
    "Flamingo", "Glacier", "Horizon", "Island", "Lavender",
    "Midnight", "Nebula", "Orchid", "Panda", "Quartz",
    "Rainbow", "Seagull", "Tulip", "Universe", "Violet",
    "Waterfall", "Yellow", "Anchor", "Bamboo", "Cactus",
    "Diamond", "Echo", "Feather", "Ginger", "Honey",
    "Ivory", "Jasmine", "Kingdom", "Lotus", "Mango",
    "Nectar", "Olive", "Parrot", "Quest", "Robin",
    "Sandalwood", "Topaz", "Umbrella", "Whisper", "Zebra"
]


# -----------------------------
# PASSWORD GENERATOR
# -----------------------------

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+?"


def random_password(length=16):

    # Guarantee all four character categories
    chars = [
        secrets.choice(LOWER),
        secrets.choice(UPPER),
        secrets.choice(DIGITS),
        secrets.choice(SYMBOLS)
    ]

    pool = LOWER + UPPER + DIGITS + SYMBOLS

    for _ in range(length - 4):
        chars.append(secrets.choice(pool))

    secrets.SystemRandom().shuffle(chars)

    return "".join(chars)


def dictionary_password():

    word = secrets.choice(WORDS)
    random_part = random_password(16)

    return word + "-" + random_part


# -----------------------------
# TELEGRAM API
# -----------------------------

def telegram(method, data):

    try:
        response = requests.post(
            f"{API}/{method}",
            json=data,
            timeout=15
        )

        response.raise_for_status()

        return response.json().get("ok", False)

    except requests.RequestException:
        logging.warning("Telegram API request failed")
        return False


# -----------------------------
# KEYBOARDS
# -----------------------------

def main_keyboard():

    return {
        "inline_keyboard": [
            [
                {
                    "text": "🎲 Random Password",
                    "callback_data": "generate_random"
                }
            ],
            [
                {
                    "text": "📖 Dictionary Password",
                    "callback_data": "generate_dictionary"
                }
            ]
        ]
    }


def result_keyboard(mode):

    return {
        "inline_keyboard": [
            [
                {
                    "text": "🔄 Generate Again",
                    "callback_data": "again_" + mode
                }
            ],
            [
                {
                    "text": "🏠 Main Menu",
                    "callback_data": "main_menu"
                }
            ]
        ]
    }


# -----------------------------
# BOT MESSAGES
# -----------------------------

def send_welcome(chat_id):

    text = (
        "👻 <b>Welcome to Ghost Key</b>\n\n"
        "Generate strong and secure passwords instantly.\n\n"
        "Choose your password type:"
    )

    telegram("sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "reply_markup": main_keyboard()
    })


def generate_and_send(chat_id, mode):

    if mode == "random":

        password = random_password(16)

        title = "🎲 Random Password"

        description = "16 completely random characters"

    elif mode == "dictionary":

        password = dictionary_password()

        title = "📖 Dictionary Password"

        description = "1 random word + 16 random characters"

    else:
        return

    safe_password = html.escape(password)

    text = (
        f"<b>{title}</b>\n\n"
        f"<code>{safe_password}</code>\n\n"
        f"📏 {description}\n"
        "🔐 Generated using secure randomness.\n\n"
        "Tap the password to copy it."
    )

    telegram("sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "reply_markup": result_keyboard(mode)
    })


# -----------------------------
# FLASK ROUTES
# -----------------------------

@app.get("/")
def home():

    return "👻 Ghost Key is running!", 200


@app.get("/health")
def health():

    return jsonify({"status": "ok"}), 200


@app.post("/webhook")
def webhook():

    supplied_secret = request.headers.get(
        "X-Telegram-Bot-Api-Secret-Token", ""
    )

    if not secrets.compare_digest(
        supplied_secret, WEBHOOK_SECRET
    ):

        return jsonify({"error": "Unauthorized"}), 403

    update = request.get_json(silent=True) or {}

    # Handle messages
    message = update.get("message")

    if message:

        chat_id = message["chat"]["id"]

        text = message.get("text", "")

        if text.startswith("/start"):

            send_welcome(chat_id)

        elif text.startswith("/help"):

            send_welcome(chat_id)

        else:

            telegram("sendMessage", {
                "chat_id": chat_id,
                "text": "Please choose a password type below.",
                "reply_markup": main_keyboard()
            })

    # Handle inline buttons
    callback = update.get("callback_query")

    if callback:

        callback_id = callback["id"]

        data = callback.get("data", "")

        chat_id = callback["message"]["chat"]["id"]

        telegram("answerCallbackQuery", {
            "callback_query_id": callback_id
        })

        if data == "main_menu":

            send_welcome(chat_id)

        elif data in ("generate_random", "again_random"):

            generate_and_send(chat_id, "random")

        elif data in (
            "generate_dictionary",
            "again_dictionary"
        ):

            generate_and_send(chat_id, "dictionary")

    return jsonify({"ok": True}), 200


# -----------------------------
# REGISTER TELEGRAM WEBHOOK
# -----------------------------

def register_webhook():

    result = telegram("setWebhook", {
        "url": PUBLIC_URL + "/webhook",
        "secret_token": WEBHOOK_SECRET,
        "allowed_updates": [
            "message",
            "callback_query"
        ]
    })

    if result:
        logging.warning("Ghost Key webhook registered")
    else:
        logging.error("Ghost Key webhook registration failed")


register_webhook()
      
