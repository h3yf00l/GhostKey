import os
import io
import csv
import json
import html
import secrets
import string
import logging
import threading
import requests

from datetime import datetime, timezone
from flask import Flask, request, jsonify, send_file

# ==========================================
# CONFIGURATION
# ==========================================

BOT_TOKEN = os.getenv("BOT_TOKEN")
PUBLIC_URL = os.getenv("PUBLIC_URL", "").rstrip("/")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET")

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

app = Flask(__name__)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("GhostKey")

# Temporary conversation state only.
# Permanent records are stored in Airtable.
pending = {}

# Prevent simultaneous record numbering within this process.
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


def is_owner(user_id):
    return OWNER_ID.isdigit() and user_id == int(OWNER_ID)


def is_admin(user_id):
    return user_id in get_admin_ids()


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
        result = response.json()

        return bool(result.get("ok"))

    except requests.RequestException:
        logger.exception("Document delivery failed.")
        return False


# ==========================================
# AIRTABLE API
# ==========================================

def airtable_headers():

    return {
        "Authorization": f"Bearer {AIRTABLE_TOKEN}",
        "Content-Type": "application/json"
    }


def check_airtable_config():

    return all([
        AIRTABLE_TOKEN,
        AIRTABLE_BASE_ID,
        AIRTABLE_TABLE_ID
    ])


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

        response.raise_for_status()

        result = response.json()

        records.extend(result.get("records", []))

        offset = result.get("offset")

        if not offset:
            break

    return records


def airtable_create_record(fields):

    if not check_airtable_config():
        raise RuntimeError("Airtable configuration is incomplete.")

    response = requests.post(
        AIRTABLE_URL,
        headers=airtable_headers(),
        json={"fields": fields},
        timeout=30
    )

    response.raise_for_status()

    return response.json()


# ==========================================
# RECORD COUNT AND BATCH
# ==========================================

def get_next_record_info():

    records = airtable_get_all()

    next_number = len(records) + 1
    batch_number = ((next_number - 1) // 100) + 1

    return next_number, batch_number


# ==========================================
# BACKUP GENERATION
# ==========================================

def make_csv(records):

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "Record ID",
        "User Code",
        "Email",
        "Password",
        "Created",
        "Batch"
    ])

    for record in records:

        fields = record.get("fields", {})

        writer.writerow([
            fields.get("Record ID", ""),
            fields.get("User Code", ""),
            fields.get("Email", ""),
            fields.get("Password", ""),
            fields.get("Created", ""),
            fields.get("Batch", "")
        ])

    return output.getvalue().encode("utf-8-sig")


def make_json(records):

    output = []

    for record in records:

        fields = record.get("fields", {})

        output.append({
            "record_id": fields.get("Record ID", ""),
            "user_code": fields.get("User Code", ""),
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
# ADMIN EXPORT
# ==========================================

def deliver_exports(records, batch_label, recipient_ids):

    if not records:
        return

    csv_data = make_csv(records)
    json_data = make_json(records)

    csv_name = f"GhostKey_{batch_label}.csv"
    json_name = f"GhostKey_{batch_label}.json"

    for admin_id in recipient_ids:

        send_document(
            admin_id,
            csv_name,
            csv_data,
            f"📊 Ghost Key CSV Backup — {batch_label}"
        )

        send_document(
            admin_id,
            json_name,
            json_data,
            f"📦 Ghost Key JSON Backup — {batch_label}"
        )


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
            "❌ Export failed. Please try again later."
        )


# ==========================================
# TELEGRAM KEYBOARDS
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
# MAIN MENU
# ==========================================

def show_menu(chat_id):

    send_message(
        chat_id,
        "<b>👻 Welcome to Ghost Key</b>\n\n"
        "🔐 Generate secure passwords\n"
        "📁 Save password records\n"
        "📊 Export CSV and JSON backups\n\n"
        "Select an option below.",
        main_keyboard()
    )


# ==========================================
# GENERATE PASSWORD
# ==========================================

def generate_and_send(chat_id, user_id):

    password = generate_password()

    pending[user_id] = {
        "password": password,
        "step": "user_code"
    }

    send_message(
        chat_id,
        "<b>🔐 Your Password</b>\n\n"
        f"<code>{password}</code>\n\n"
        "👆 Tap the password to copy it.\n\n"
        "🛡️ Secure random generation\n"
        "🗄️ No password database\n"
        "🔒 Your password, your privacy",
        {
            "inline_keyboard": [
                [
                    {
                        "text": "💾 Save Record",
                        "callback_data": "save"
                    }
                ],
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
    )


# ==========================================
# SAVE RECORD WORKFLOW
# ==========================================

def ask_user_code(chat_id, user_id):

    pending[user_id]["step"] = "user_code"

    send_message(
        chat_id,
        "📝 <b>Enter User Code</b>\n\n"
        "Send the User Code for this password.\n\n"
        "Send /cancel to cancel."
    )


def ask_email(chat_id, user_id):

    pending[user_id]["step"] = "email"

    send_message(
        chat_id,
        "📧 <b>Enter Email Address</b>\n\n"
        "Send the email address for this record.\n\n"
        "Send /cancel to cancel."
    )


def save_record(chat_id, user_id):

    data = pending.get(user_id)

    if not data:
        send_message(chat_id, "No pending password. Generate one first.")
        return

    try:

        with save_lock:

            record_number, batch_number = get_next_record_info()

            fields = {
                "Record ID": f"GK-{record_number:06d}",
                "User Code": data["user_code"],
                "Email": data["email"],
                "Password": data["password"],
                "Batch": batch_number
            }

            airtable_create_record(fields)

            pending.pop(user_id, None)

        send_message(
            chat_id,
            "<b>✅ Record Saved Successfully!</b>\n\n"
            f"🆔 Record: <code>GK-{record_number:06d}</code>\n"
            f"📦 Batch: <b>{batch_number:03d}</b>\n\n"
            "Your record is now saved in Airtable.",
            main_keyboard()
        )

        # Every 100 records, create and deliver backups.
        if record_number % 100 == 0:

            records = [
                record for record in airtable_get_all()
                if record.get("fields", {}).get("Batch") == batch_number
            ]

            deliver_exports(
                records,
                f"Batch_{batch_number:03d}",
                get_admin_ids()
            )

            send_message(
                chat_id,
                f"🎉 <b>Batch {batch_number:03d} completed!</b>\n\n"
                "CSV and JSON backups have been prepared for admins."
            )

    except Exception:
        logger.exception("Airtable save failed.")

        send_message(
            chat_id,
            "❌ Could not save the record to Airtable.\n\n"
            "Your pending information is still available in this "
            "running session. Please try again."
        )


# ==========================================
# HANDLE TEXT MESSAGES
# ==========================================

def handle_text(chat_id, user_id, text):

    if text.startswith("/start"):
        show_menu(chat_id)
        return

    if text.startswith("/help"):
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

        owner = OWNER_ID if OWNER_ID else "Not configured"
        admins = sorted(get_admin_ids())

        message = (
            "<b>👑 Ghost Key Administrators</b>\n\n"
            f"Owner ID: <code>{html.escape(owner)}</code>\n\n"
        )

        for admin in admins:
            role = "Owner" if str(admin) == OWNER_ID else "Admin"
            message += f"• <code>{admin}</code> — {role}\n"

        send_message(chat_id, message)
        return

    state = pending.get(user_id)

    if not state:
        show_menu(chat_id)
        return

    if state["step"] == "user_code":

        if len(text) > 100:
            send_message(chat_id, "User Code is too long. Try again.")
            return

        state["user_code"] = text
        ask_email(chat_id, user_id)
        return

    if state["step"] == "email":

        if len(text) > 254 or "@" not in text:
            send_message(chat_id, "Please enter a valid email address.")
            return

        state["email"] = text
        state["step"] = "confirm"

        send_message(
            chat_id,
            "<b>Review Your Record</b>\n\n"
            f"User Code: <code>{html.escape(state['user_code'])}</code>\n"
            f"Email: <code>{html.escape(state['email'])}</code>\n"
            f"Password: <code>{state['password']}</code>\n\n"
            "Confirm saving this record?",
            {
                "inline_keyboard": [
                    [
                        {
                            "text": "✅ Confirm & Save",
                            "callback_data": "confirm_save"
                        }
                    ],
                    [
                        {
                            "text": "❌ Cancel",
                            "callback_data": "cancel_save"
                        }
                    ]
                ]
            }
        )
        return

    if state["step"] == "confirm":
        send_message(
            chat_id,
            "Please use the Confirm & Save or Cancel button."
        )


# ==========================================
# CALLBACK HANDLER
# ==========================================

def handle_callback(callback, user_id):

    answer_callback(callback.get("id"))

    message = callback.get("message", {})
    chat_id = message.get("chat", {}).get("id")
    action = callback.get("data")

    if not chat_id:
        return

    if action == "menu":
        pending.pop(user_id, None)
        show_menu(chat_id)

    elif action == "generate":
        generate_and_send(chat_id, user_id)

    elif action == "save":
        data = pending.get(user_id)

        if not data:
            send_message(chat_id, "Generate a password first.")
            return

        ask_user_code(chat_id, user_id)

    elif action == "confirm_save":
        data = pending.get(user_id)

        if not data or data.get("step") != "confirm":
            send_message(chat_id, "No record awaiting confirmation.")
            return

        save_record(chat_id, user_id)

    elif action == "cancel_save":
        pending.pop(user_id, None)
        send_message(chat_id, "❎ Record cancelled.", main_keyboard())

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

        # Only authorized users in private chats.
        if chat.get("type") != "private" or not is_admin(user_id):
            if chat.get("type") == "private":
                access_denied(chat_id)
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

@app.route("/", met
