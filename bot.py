import os
import io
import csv
import json
import html
import secrets
import string
import logging
import re
import threading
import requests

from flask import Flask, request, jsonify


# ==========================================
# CONFIGURATION
# ==========================================

BOT_TOKEN = os.getenv("BOT_TOKEN")
PUBLIC_URL = os.getenv("PUBLIC_URL", "").rstrip("/")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")

OWNER_ID = os.getenv("OWNER_ID", "").strip()
ADMIN_IDS = os.getenv("ADMIN_IDS", "").strip()

AIRTABLE_TOKEN = os.getenv("AIRTABLE_TOKEN")
AIRTABLE_BASE_ID = os.getenv("AIRTABLE_BASE_ID")
AIRTABLE_TABLE_ID = os.getenv("AIRTABLE_TABLE_ID")

TELEGRAM_API = (
    f"https://api.telegram.org/bot{BOT_TOKEN}"
    if BOT_TOKEN else None
)

AIRTABLE_URL = (
    f"https://api.airtable.com/v0/"
    f"{AIRTABLE_BASE_ID}/{AIRTABLE_TABLE_ID}"
    if AIRTABLE_BASE_ID and AIRTABLE_TABLE_ID else None
)


# ==========================================
# FLASK APP
# ==========================================

app = Flask(__name__)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("GhostKey")

pending = {}
save_lock = threading.Lock()


# ==========================================
# ADMIN ACCESS
# ==========================================

def get_admin_ids():

    ids = set()

    if OWNER_ID.isdigit():
        ids.add(int(OWNER_ID))

    for value in ADMIN_IDS.split(","):
        value = value.strip()

        if value.isdigit():
            ids.add(int(value))

    return ids


def is_admin(user_id):
    return user_id in get_admin_ids()


def is_owner(user_id):
    return OWNER_ID.isdigit() and user_id == int(OWNER_ID)


def access_denied(chat_id):

    send_message(
        chat_id,
        "⛔ <b>Access Denied</b>\n\n"
        "You are not authorized to use Ghost Key."
    )


# ==========================================
# PASSWORD GENERATOR
# ==========================================

def generate_password():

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
# FORWARDED RECORD PARSER
# ==========================================

def parse_forwarded_record(text):
    """Extract Email, User Code and Password from a labeled message."""

    if not text:
        return None, False

    labels_present = bool(re.search(
        r"(?im)^\s*(?:Email|User\s*Code|Password)\s*:", text
    ))

    values = {}
    patterns = {
        "email": r"(?im)^\s*Email\s*:\s*(.*?)\s*$",
        "user_code": r"(?im)^\s*User\s*Code\s*:\s*(.*?)\s*$",
        "password": r"(?im)^\s*Password\s*:\s*(.*?)\s*$",
    }

    for key, pattern in patterns.items():
        match = re.search(pattern, text)
        if match:
            values[key] = match.group(1).strip()

    if not labels_present:
        return None, False

    if not all(values.get(key) for key in ("email", "user_code", "password")):
        return None, True

    email = values["email"]
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        return None, True

    if len(values["user_code"]) > 100 or len(values["password"]) > 500:
        return None, True

    return values, True


def show_record_review(chat_id, user_id, data):
    """Show the confirmation screen for either a new or forwarded record."""

    send_message(
        chat_id,
        "<b>👻 GHOST KEY — REVIEW RECORD</b>\n\n"
        "🔐 <b>Password</b>\n"
        f"<code>{html.escape(data['password'])}</code>\n\n"
        "📧 <b>Email:</b>\n"
        f"<code>{html.escape(data['email'])}</code>\n\n"
        "📝 <b>User Code:</b>\n"
        f"<code>{html.escape(data['user_code'])}</code>\n\n"
        "Tap Save to Airtable to store this record.",
        {
            "inline_keyboard": [
                [{"text": "💾 Save to Airtable", "callback_data": "confirm_save"}],
                [{"text": "❌ Cancel", "callback_data": "cancel_save"}],
            ]
        }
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
            timeout=30
        )

        response.raise_for_status()

        result = response.json()

        if not result.get("ok"):
            logger.error("Telegram API returned an error.")

        return result

    except requests.RequestException:

        logger.exception("Telegram API request failed.")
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


def send_document(chat_id, filename, content, caption):

    if not TELEGRAM_API:
        return False

    try:

        response = requests.post(
            f"{TELEGRAM_API}/sendDocument",
            data={
                "chat_id": chat_id,
                "caption": caption
            },
            files={
                "document": (
                    filename,
                    content,
                    "application/octet-stream"
                )
            },
            timeout=60
        )

        response.raise_for_status()

        return bool(response.json().get("ok"))

    except requests.RequestException:

        logger.exception("Document sending failed.")
        return False


# ==========================================
# AIRTABLE CONFIGURATION
# ==========================================

def check_airtable_config():

    return all([
        AIRTABLE_TOKEN,
        AIRTABLE_BASE_ID,
        AIRTABLE_TABLE_ID
    ])


def airtable_headers():

    return {
        "Authorization": f"Bearer {AIRTABLE_TOKEN}",
        "Content-Type": "application/json"
    }


# ==========================================
# GET ALL AIRTABLE RECORDS
# ==========================================

def airtable_get_all():

    if not check_airtable_config():
        raise RuntimeError("Airtable configuration is incomplete.")

    records = []
    offset = None

    while True:

        params = {"pageSize": 100}

        if offset:
            params["offset"] = offset

        response = requests.get(
            AIRTABLE_URL,
            headers=airtable_headers(),
            params=params,
            timeout=30
        )

        if not response.ok:

            logger.error(
                "AIRTABLE READ ERROR %s: %s",
                response.status_code,
                response.text
            )

            response.raise_for_status()

        result = response.json()

        records.extend(result.get("records", []))

        offset = result.get("offset")

        if not offset:
            break

    return records


# ==========================================
# CREATE AIRTABLE RECORD
# ==========================================

def airtable_create_record(fields):

    if not check_airtable_config():
        raise RuntimeError("Airtable configuration is incomplete.")

    response = requests.post(
        AIRTABLE_URL,
        headers=airtable_headers(),
        json={"fields": fields},
        timeout=30
    )

    if not response.ok:

        logger.error(
            "AIRTABLE WRITE ERROR %s: %s",
            response.status_code,
            response.text
        )

        raise RuntimeError(
            f"Airtable error {response.status_code}: "
            f"{response.text[:1500]}"
        )

    return response.json()


# ==========================================
# RECORD NUMBER AND BATCH
# ==========================================

def get_next_record_info():

    records = airtable_get_all()

    next_number = len(records) + 1

    batch_number = ((next_number - 1) // 100) + 1

    return next_number, batch_number


# ==========================================
# CSV BACKUP
# ==========================================

def make_csv(records):

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "Record ID",
        "User code",
        "Email",
        "Password",
        "Created",
        "Batch"
    ])

    for record in records:

        fields = record.get("fields", {})

        writer.writerow([
            fields.get("Record ID", ""),
            fields.get("User code", ""),
            fields.get("Email", ""),
            fields.get("Password", ""),
            fields.get("Created", ""),
            fields.get("Batch", "")
        ])

    return output.getvalue().encode("utf-8-sig")


# ==========================================
# JSON BACKUP
# ==========================================

def make_json(records):

    output = []

    for record in records:

        fields = record.get("fields", {})

        output.append({
            "record_id": fields.get("Record ID", ""),
            "user_code": fields.get("User code", ""),
            "email": fields.get("Email", ""),
            "password": fields.get("Password", ""),
            "created": fields.get("Created", ""),
            "batch": fields.get("Batch", "")
        })

    return json.dumps(
        output,
        ensure_ascii=False,
        indent=2
    ).encode("utf-8")


# ==========================================
# AUTOMATIC BACKUPS
# ==========================================

def deliver_exports(records, batch_label):

    if not records:
        return

    csv_data = make_csv(records)
    json_data = make_json(records)

    for admin_id in get_admin_ids():

        csv_sent = send_document(
            admin_id,
            f"GhostKey_{batch_label}.csv",
            csv_data,
            f"📊 Ghost Key CSV Backup — {batch_label}"
        )

        json_sent = send_document(
            admin_id,
            f"GhostKey_{batch_label}.json",
            json_data,
            f"📦 Ghost Key JSON Backup — {batch_label}"
        )

        if not csv_sent or not json_sent:

            logger.warning(
                "Backup delivery failed for admin %s",
                admin_id
            )


# ==========================================
# MANUAL EXPORT
# ==========================================

def export_records(chat_id, argument=""):

    try:

        records = airtable_get_all()

        if not records:
            send_message(chat_id, "No records found.")
            return

        if argument.lower() == "all":

            selected = records
            label = "All_Records"

        elif argument.isdigit() and int(argument) >= 1:

            batch_number = int(argument)

            selected = [
                record for record in records
                if record.get("fields", {}).get("Batch") == batch_number
            ]

            label = f"Batch_{batch_number:03d}"

        else:

            latest_batch = max(
                int(record.get("fields", {}).get("Batch", 1))
                for record in records
            )

            selected = [
                record for record in records
                if record.get("fields", {}).get("Batch") == latest_batch
            ]

            label = f"Batch_{latest_batch:03d}"

        if not selected:
            send_message(chat_id, "No records found for that export.")
            return

        send_document(
            chat_id,
            f"GhostKey_{label}.csv",
            make_csv(selected),
            f"📊 Ghost Key CSV — {label}"
        )

        send_document(
            chat_id,
            f"GhostKey_{label}.json",
            make_json(selected),
            f"📦 Ghost Key JSON — {label}"
        )

    except Exception:

        logger.exception("Export failed.")

        send_message(
            chat_id,
            "❌ Export failed. Please try again."
        )


# ==========================================
# MAIN KEYBOARD
# ==========================================

def main_keyboard():

    return {
        "inline_keyboard": [
            [
                {
                    "text": "🔐 Generate Password",
                    "callback_data": "generate"
                }
            ],
            [
                {
                    "text": "📊 Export Records",
                    "callback_data": "export"
                }
            ]
        ]
    }


# ==========================================
# MAIN MENU
# ==========================================

def show_menu(chat_id):

    send_message(
        chat_id,
        "<b>👻 GHOST KEY</b>\n\n"
        "🔐 Generate secure passwords\n"
        "💾 Save password records\n"
        "📊 Export CSV and JSON backups\n\n"
        "Select an option below.",
        main_keyboard()
    )


# ==========================================
# EMAIL FIRST
# ==========================================

def generate_and_send(chat_id, user_id):

    pending[user_id] = {
        "step": "email"
    }

    send_message(
        chat_id,
        "📧 <b>Enter Email Address</b>\n\n"
        "Send the email address first.\n\n"
        "Send /cancel to cancel."
    )


# ==========================================
# SAVE RECORD TO AIRTABLE
# ==========================================

def save_record(chat_id, user_id):

    data = pending.get(user_id)

    if not data or data.get("step") != "confirm":

        send_message(
            chat_id,
            "No record is waiting for confirmation."
        )

        return

    try:

        with save_lock:

            record_number, batch_number = get_next_record_info()

            fields = {
                "Record ID": f"GK-{record_number:06d}",
                "User code": data["user_code"],
                "Email": data["email"],
                "Password": data["password"],
                "Batch": batch_number
            }

            airtable_create_record(fields)

            pending.pop(user_id, None)

        send_message(
            chat_id,
            "<b>✅ SAVED TO AIRTABLE</b>\n\n"
            f"🆔 Record ID: <code>GK-{record_number:06d}</code>\n"
            f"📦 Batch: <b>{batch_number:03d}</b>\n\n"
            "Your record has been saved successfully.",
            main_keyboard()
        )

        if record_number % 100 == 0:

            all_records = airtable_get_all()

            batch_records = [
                record for record in all_records
                if record.get("fields", {}).get("Batch") == batch_number
            ]

            deliver_exports(
                batch_records,
                f"Batch_{batch_number:03d}"
            )

            send_message(
                chat_id,
                f"🎉 <b>Batch {batch_number:03d} completed!</b>\n\n"
                "CSV and JSON backups have been sent to authorized admins."
            )

    except Exception:

        logger.exception("Record saving failed.")

        send_message(
            chat_id,
            "❌ <b>Could not save to Airtable.</b>\n\n"
            "Your pending information is still available "
            "while the bot process is running.\n\n"
            "Check Render Logs for the exact Airtable error."
        )


# ==========================================
# TEXT MESSAGE HANDLER
# ==========================================

def handle_text(chat_id, user_id, text):

    if text.startswith("/start") or text.startswith("/help"):

        pending.pop(user_id, None)
        show_menu(chat_id)
        return

    if text.startswith("/cancel"):

        pending.pop(user_id, None)

        send_message(chat_id, "❎ Operation cancelled.")
        return

    if text.startswith("/generate"):

        generate_and_send(chat_id, user_id)
        return

    if text.startswith("/export"):

        argument = text.partition(" ")[2].strip()

        export_records(chat_id, argument)
        return

    if text.startswith("/admins"):

        if not is_owner(user_id):

            send_message(chat_id, "⛔ Owner access only.")
            return

        message = "<b>👑 Ghost Key Administrators</b>\n\n"

        for admin_id in sorted(get_admin_ids()):

            role = (
                "Owner"
                if str(admin_id) == OWNER_ID
                else "Admin"
            )

            message += f"• <code>{admin_id}</code> — {role}\n"

        send_message(chat_id, message)
        return

    state = pending.get(user_id)

    if not state:

        show_menu(chat_id)
        return

    # FIRST: EMAIL

    if state["step"] == "email":

        if len(text) > 254 or "@" not in text:

            send_message(
                chat_id,
                "❌ Please enter a valid email address."
            )

            return

        state["email"] = text.strip()
        state["step"] = "user_code"

        send_message(
            chat_id,
            "📧 Email received successfully.\n\n"
            "📝 <b>Now enter User Code.</b>"
        )

        return

    # SECOND: USER CODE

    if state["step"] == "user_code":

        if len(text) > 100:

            send_message(
                chat_id,
                "❌ User Code is too long. Try again."
            )

            return

        state["user_code"] = text.strip()

        # THIRD: GENERATE PASSWORD

        state["password"] = generate_password()
        state["step"] = "confirm"

        show_record_review(chat_id, user_id, state)

        return

    if state["step"] == "confirm":

        send_message(
            chat_id,
            "Please tap Save to Airtable or Cancel."
        )


# ==========================================
# CALLBACK HANDLER
# ==========================================

def handle_callback(callback, user_id):

    answer_callback(callback.get("id"))

    message = callback.get("message", {})
    chat = message.get("chat", {})
    chat_id = chat.get("id")

    action = callback.get("data")

    if not chat_id:
        return

    if action == "generate":

        generate_and_send(chat_id, user_id)

    elif action == "confirm_save":

        data = pending.get(user_id)

        if not data or data.get("step") != "confirm":

            send_message(
                chat_id,
                "No record is waiting for confirmation."
            )

            return

        save_record(chat_id, user_id)

    elif action == "cancel_save":

        pending.pop(user_id, None)

        send_message(
            chat_id,
            "❎ Record cancelled.",
            main_keyboard()
        )

    elif action == "export":

        export_records(chat_id)


# ==========================================
# TELEGRAM UPDATE HANDLER
# ==========================================

def handle_update(update):

    message = update.get("message")

    if message:

        user_id = message.get("from", {}).get("id")
        chat = message.get("chat", {})
        chat_id = chat.get("id")
        text = message.get("text", "").strip()

        if not user_id or not chat_id:
            return

        if chat.get("type") != "private":
            return

        if not is_admin(user_id):

            access_denied(chat_id)
            return

        # A forwarded or pasted labeled record can be saved with its
        # existing password. It is never regenerated or modified here.
        incoming_text = text or (message.get("caption") or "").strip()
        forwarded_data, has_record_labels = parse_forwarded_record(incoming_text)

        if forwarded_data:
            pending[user_id] = {
                "step": "confirm",
                "email": forwarded_data["email"],
                "user_code": forwarded_data["user_code"],
                "password": forwarded_data["password"],
                "source": "forwarded",
            }
            show_record_review(chat_id, user_id, pending[user_id])
            return

        if has_record_labels:
            send_message(
                chat_id,
                "❌ I couldn't read all three fields. Please forward a message "
                "in this format:\n\n"
                "<code>Email: example@gmail.com\n"
                "User Code: ABC123\n"
                "Password: your-existing-password</code>\n\n"
                "The password will be saved exactly as received."
            )
            return

        handle_text(chat_id, user_id, text)
        return

    callback = update.get("callback_query")

    if callback:

        user_id = callback.get("from", {}).get("id")

        if not user_id:

            answer_callback(callback.get("id"))
            return

        message = callback.get("message", {})
        chat = message.get("chat", {})
        chat_id = chat.get("id")

        if chat.get("type") != "private" or not is_admin(user_id):

            answer_callback(callback.get("id"))

            if chat_id and chat.get("type") == "private":
                access_denied(chat_id)

            return

        handle_callback(callback, user_id)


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
        "bot": "Ghost Key",
        "airtable_configured": check_airtable_config(),
        "owner_configured": OWNER_ID.isdigit()
    }), 200


@app.route("/webhook", methods=["POST"])
def webhook():

    if not WEBHOOK_SECRET:
        return "Webhook not configured", 503

    received_secret = request.headers.get(
        "X-Telegram-Bot-Api-Secret-Token",
        ""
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

    if not all([
        BOT_TOKEN,
        PUBLIC_URL,
        WEBHOOK_SECRET
    ]):

        logger.warning("Webhook configuration is incomplete.")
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
