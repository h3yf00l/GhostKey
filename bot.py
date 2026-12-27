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

BOT_TOKEN = os.getenv("BOT_TOKEN")
PUBLIC_URL = os.getenv("PUBLIC_URL", "").rstrip("/")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")
OWNER_ID = os.getenv("OWNER_ID", "").strip()
ADMIN_IDS = os.getenv("ADMIN_IDS", "").strip()
AIRTABLE_TOKEN = os.getenv("AIRTABLE_TOKEN")
AIRTABLE_BASE_ID = os.getenv("AIRTABLE_BASE_ID")
AIRTABLE_TABLE_ID = os.getenv("AIRTABLE_TABLE_ID")
AIRTABLE_WORKSPACE_ID = os.getenv("AIRTABLE_WORKSPACE_ID", "").strip()
ADMIN_REGISTRY_BASE_ID = os.getenv("AIRTABLE_ADMIN_REGISTRY_BASE_ID", "").strip()
ADMIN_REGISTRY_TABLE_ID = os.getenv("AIRTABLE_ADMIN_REGISTRY_TABLE_ID", "").strip()

TELEGRAM_API = f"https://api.telegram.org/bot{BOT_TOKEN}" if BOT_TOKEN else None
AIRTABLE_URL = (
    f"https://api.airtable.com/v0/{AIRTABLE_BASE_ID}/{AIRTABLE_TABLE_ID}"
    if AIRTABLE_BASE_ID and AIRTABLE_TABLE_ID else None
)

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("GhostKey")
pending = {}
save_lock = threading.Lock()


def get_admin_ids():
    ids = set()
    if OWNER_ID.isdigit():
        ids.add(int(OWNER_ID))
    for value in ADMIN_IDS.split(","):
        value = value.strip()
        if value.isdigit():
            ids.add(int(value))
    try:
        ids.update(int(row["fields"]["Telegram ID"]) for row in registry_records()
                   if str(row.get("fields", {}).get("Status", "active")).lower() == "active"
                   and str(row.get("fields", {}).get("Telegram ID", "")).isdigit())
    except Exception:
        logger.exception("Could not load dynamic admins.")
    return ids


def is_admin(user_id):
    return user_id in get_admin_ids()


def airtable_table_url(base_id, table_id):
    return f"https://api.airtable.com/v0/{base_id}/{table_id}"


def registry_records():
    if not (AIRTABLE_TOKEN and ADMIN_REGISTRY_BASE_ID and ADMIN_REGISTRY_TABLE_ID):
        return []
    response = requests.get(
        airtable_table_url(ADMIN_REGISTRY_BASE_ID, ADMIN_REGISTRY_TABLE_ID),
        headers=airtable_headers(), params={"pageSize": 100}, timeout=30
    )
    response.raise_for_status()
    return response.json().get("records", [])


def admin_storage(user_id):
    if is_owner(user_id):
        return AIRTABLE_BASE_ID, AIRTABLE_TABLE_ID
    for row in registry_records():
        fields = row.get("fields", {})
        if str(fields.get("Telegram ID", "")) == str(user_id) and fields.get("Status", "active") == "active":
            return fields.get("Base ID"), fields.get("Table ID")
    return None, None


def admin_registry_create(user_id, base_id, table_id):
    response = requests.post(
        airtable_table_url(ADMIN_REGISTRY_BASE_ID, ADMIN_REGISTRY_TABLE_ID),
        headers=airtable_headers(),
        json={"fields": {"Telegram ID": str(user_id), "Base ID": base_id,
                         "Table ID": table_id, "Status": "active"}},
        timeout=30
    )
    response.raise_for_status()


def add_admin(user_id):
    if not AIRTABLE_TOKEN or not AIRTABLE_WORKSPACE_ID:
        raise RuntimeError("Set AIRTABLE_WORKSPACE_ID and an Airtable PAT with schema.bases:write.")
    if not (ADMIN_REGISTRY_BASE_ID and ADMIN_REGISTRY_TABLE_ID):
        raise RuntimeError("Set AIRTABLE_ADMIN_REGISTRY_BASE_ID and AIRTABLE_ADMIN_REGISTRY_TABLE_ID first.")
    existing = next((r for r in registry_records()
                     if str(r.get("fields", {}).get("Telegram ID", "")) == str(user_id)), None)
    if existing and existing.get("fields", {}).get("Status", "active") == "active":
        raise RuntimeError("This Telegram user is already an active admin.")
    response = requests.post(
        "https://api.airtable.com/v0/meta/bases",
        headers=airtable_headers(),
        json={"name": f"Ghost Key Admin {user_id}", "workspaceId": AIRTABLE_WORKSPACE_ID,
              "tables": [{"name": "Passwords", "fields": [
                  {"name": "Record ID", "type": "singleLineText"},
                  {"name": "User code", "type": "singleLineText"},
                  {"name": "Email", "type": "email"},
                  {"name": "Password", "type": "singleLineText"},
                  {"name": "Created", "type": "singleLineText"},
                  {"name": "Batch", "type": "number", "options": {"precision": 0}}
              ]}]},
        timeout=30
    )
    response.raise_for_status()
    created = response.json()
    new_base_id = created["id"]
    table = created["tables"][0]
    admin_registry_create(user_id, new_base_id, table["id"])
    return new_base_id


def remove_admin(user_id):
    for row in registry_records():
        fields = row.get("fields", {})
        if str(fields.get("Telegram ID", "")) == str(user_id):
            response = requests.patch(
                airtable_table_url(ADMIN_REGISTRY_BASE_ID, ADMIN_REGISTRY_TABLE_ID) + "/" + row["id"],
                headers=airtable_headers(),
                json={"fields": {"Status": "inactive"}},
                timeout=30
            )
            response.raise_for_status()
            return
    raise RuntimeError("Admin was not found in the dynamic admin registry.")


def is_owner(user_id):
    return OWNER_ID.isdigit() and user_id == int(OWNER_ID)


def access_denied(chat_id):
    send_message(
        chat_id,
        "⛔ <b>Access Denied</b>\n\n"
        "You are not authorized to use Ghost Key."
    )


def generate_password():
    characters = [
        secrets.choice(string.ascii_lowercase)
        for _ in range(16)
    ]
    characters.append(secrets.choice(string.ascii_uppercase))
    characters.append(secrets.choice(string.digits))
    secrets.SystemRandom().shuffle(characters)
    return (
        "".join(characters[:6])
        + "-"
        + "".join(characters[6:12])
        + "-"
        + "".join(characters[12:])
    )


def parse_forwarded_record(text):
    """Extract existing password, email and user code from a forwarded review."""

    if not text:
        return None, False

    lines = [line.strip() for line in text.splitlines() if line.strip()]

    def value_after_label(pattern):
        for index, line in enumerate(lines):
            match = re.search(pattern, line, re.IGNORECASE)
            if not match:
                continue

            value = line[match.end():].strip()
            if value.startswith(":"):
                value = value[1:].strip()
            if value:
                return value
            if index + 1 < len(lines):
                return lines[index + 1].strip()
        return None

    password = value_after_label(
        r"(?:🔐\s*)?(?:Generated\s+)?Password\b"
    )
    email = value_after_label(r"(?:📧\s*)?Email\b")
    user_code = value_after_label(r"(?:📝\s*)?User\s*Code\b")

    labels_present = any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in (
            r"Generated\s+Password",
            r"Email\s*:",
            r"User\s*Code\s*:",
        )
    )

    if not labels_present:
        return None, False

    if not all((password, email, user_code)):
        return None, True

    password = password.strip()
    email = email.strip()
    user_code = user_code.strip()

    if (
        len(email) > 254
        or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)
        or len(user_code) > 100
        or len(password) > 500
    ):
        return None, True

    return {
        "email": email,
        "user_code": user_code,
        "password": password
    }, True


def show_record_review(chat_id, data):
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
                [{"text": "❌ Cancel", "callback_data": "cancel_save"}]
            ]
        }
    )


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
        return telegram_request(
            "answerCallbackQuery",
            {"callback_query_id": callback_id}
        )


def send_document(chat_id, filename, content, caption):
    if not TELEGRAM_API:
        return False
    try:
        response = requests.post(
            f"{TELEGRAM_API}/sendDocument",
            data={"chat_id": chat_id, "caption": caption},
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


def airtable_get_all(base_id=None, table_id=None):
    base_id = base_id or AIRTABLE_BASE_ID
    table_id = table_id or AIRTABLE_TABLE_ID
    if not (AIRTABLE_TOKEN and base_id and table_id):
        raise RuntimeError("Airtable configuration is incomplete.")
    url = airtable_table_url(base_id, table_id)

    records = []
    offset = None

    while True:
        params = {"pageSize": 100}
        if offset:
            params["offset"] = offset

        response = requests.get(
            url,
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


def airtable_create_record(fields, base_id=None, table_id=None):
    base_id = base_id or AIRTABLE_BASE_ID
    table_id = table_id or AIRTABLE_TABLE_ID
    if not (AIRTABLE_TOKEN and base_id and table_id):
        raise RuntimeError("Airtable configuration is incomplete.")

    response = requests.post(
        airtable_table_url(base_id, table_id),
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


def get_next_record_info():
    records = airtable_get_all()
    next_number = len(records) + 1
    batch_number = ((next_number - 1) // 100) + 1
    return next_number, batch_number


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


def deliver_exports(chat_id, records, batch_label):
    if not records:
        return
    send_document(chat_id, f"GhostKey_{batch_label}.csv", make_csv(records),
                  f"📊 Ghost Key CSV Backup — {batch_label}")
    send_document(chat_id, f"GhostKey_{batch_label}.json", make_json(records),
                  f"📦 Ghost Key JSON Backup — {batch_label}")


def export_records(chat_id, user_id, argument=""):
    try:
        base_id, table_id = admin_storage(user_id)
        if not base_id or not table_id:
            send_message(chat_id, "❌ Your separate Airtable storage is not configured. Ask the owner to add you again.")
            return
        records = airtable_get_all(base_id, table_id)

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


def main_keyboard():
    return {
        "inline_keyboard": [
            [{
                "text": "🔐 Generate Password",
                "callback_data": "generate"
            }],
            [{
                "text": "📊 Export Records",
                "callback_data": "export"
            }]
        ]
    }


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


def generate_and_send(chat_id, user_id):
    pending[user_id] = {"step": "email"}
    send_message(
        chat_id,
        "📧 <b>Enter Email Address</b>\n\n"
        "Send the email address first.\n\n"
        "Send /cancel to cancel."
    )


def save_record(chat_id, user_id):
    data = pending.get(user_id)

    if not data or data.get("step") != "confirm":
        send_message(chat_id, "No record is waiting for confirmation.")
        return

    try:
        with save_lock:
            base_id, table_id = admin_storage(user_id)
            if not base_id or not table_id:
                raise RuntimeError("No Airtable Base is assigned to this admin.")
            records = airtable_get_all(base_id, table_id)
            record_number = len(records) + 1
            batch_number = ((record_number - 1) // 100) + 1

            fields = {
                "Record ID": f"GK-{record_number:06d}",
                "User code": data["user_code"],
                "Email": data["email"],
                "Password": data["password"],
                "Batch": batch_number
            }

            airtable_create_record(fields, base_id, table_id)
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
            base_id, table_id = admin_storage(user_id)
            all_records = airtable_get_all(base_id, table_id)
            batch_records = [
                record for record in all_records
                if record.get("fields", {}).get("Batch") == batch_number
            ]

            deliver_exports(
                chat_id, batch_records, f"Batch_{batch_number:03d}"
            )

            send_message(
                chat_id,
                f"🎉 <b>Batch {batch_number:03d} completed!</b>\n\n"
                "Your CSV and JSON backups have been sent to you."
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
        export_records(chat_id, user_id, argument)
        return

    if text.startswith("/admins"):
        if not is_owner(user_id):
            send_message(chat_id, "⛔ Owner access only.")
            return
        message = "<b>👑 Ghost Key Administrators</b>\n\n"
        message += f"• <code>{OWNER_ID}</code> — Owner (existing Base)\n"
        for row in registry_records():
            fields = row.get("fields", {})
            status = fields.get("Status", "active")
            message += f"• <code>{html.escape(str(fields.get('Telegram ID', '')))}</code> — {html.escape(str(status))}\n"
        send_message(chat_id, message)
        return

    if text.startswith("/addadmin"):
        if not is_owner(user_id):
            send_message(chat_id, "⛔ Owner access only.")
            return
        argument = text.partition(" ")[2].strip()
        if not argument.isdigit():
            send_message(chat_id, "Usage: /addadmin <telegram_id>")
            return
        try:
            base_id = add_admin(int(argument))
            send_message(chat_id, f"✅ Admin <code>{argument}</code> added. Separate Airtable Base created: <code>{base_id}</code>")
        except Exception as exc:
            logger.exception("Add admin failed.")
            send_message(chat_id, f"❌ Could not add admin: {html.escape(str(exc)[:500])}")
        return

    if text.startswith("/removeadmin"):
        if not is_owner(user_id):
            send_message(chat_id, "⛔ Owner access only.")
            return
        argument = text.partition(" ")[2].strip()
        if not argument.isdigit():
            send_message(chat_id, "Usage: /removeadmin <telegram_id>")
            return
        try:
            remove_admin(int(argument))
            send_message(chat_id, f"✅ Admin <code>{argument}</code> deactivated. Their Base and records were not deleted.")
        except Exception as exc:
            logger.exception("Remove admin failed.")
            send_message(chat_id, f"❌ Could not remove admin: {html.escape(str(exc)[:500])}")
        return

    state = pending.get(user_id)

    if not state:
        show_menu(chat_id)
        return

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

    if state["step"] == "user_code":
        if len(text) > 100:
            send_message(
                chat_id,
                "❌ User Code is too long. Try again."
            )
            return

        state["user_code"] = text.strip()
        state["password"] = generate_password()
        state["step"] = "confirm"
        show_record_review(chat_id, state)
        return

    if state["step"] == "confirm":
        send_message(
            chat_id,
            "Please tap Save to Airtable or Cancel."
        )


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
        export_records(chat_id, user_id)


def handle_update(update):
    message = update.get("message")

    if message:
        user_id = message.get("from", {}).get("id")
        chat = message.get("chat", {})
        chat_id = chat.get("id")
        text = (message.get("text") or "").strip()
        caption = (message.get("caption") or "").strip()
        incoming_text = text or caption

        if not user_id or not chat_id:
            return

        if chat.get("type") != "private":
            return

        if not is_admin(user_id):
            access_denied(chat_id)
            return

        forwarded_data, has_record_labels = parse_forwarded_record(
            incoming_text
        )

        if forwarded_data:
            pending[user_id] = {
                "step": "confirm",
                "email": forwarded_data["email"],
                "user_code": forwarded_data["user_code"],
                "password": forwarded_data["password"],
                "source": "forwarded"
            }
            show_record_review(chat_id, pending[user_id])
            return

        if has_record_labels:
            send_message(
                chat_id,
                "❌ I found a Ghost Key record, but couldn't read all fields.\n\n"
                "Please forward the complete review message containing "
                "Generated Password, Email and User Code."
            )
            return

        handle_text(chat_id, user_id, incoming_text)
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


@app.route("/", methods=["GET"])
def home():
    return "Ghost Key is running!", 200


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "bot": "Ghost Key",
        "airtable_configured": check_airtable_config(),
        "admin_registry_configured": bool(ADMIN_REGISTRY_BASE_ID and ADMIN_REGISTRY_TABLE_ID),
        "workspace_configured": bool(AIRTABLE_WORKSPACE_ID),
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

    if not secrets.compare_digest(received_secret, WEBHOOK_SECRET):
        return "Unauthorized", 403

    update = request.get_json(silent=True)

    if not isinstance(update, dict):
        return "Invalid update", 400

    try:
        handle_update(update)
    except Exception:
        logger.exception("Webhook processing error.")

    return "OK", 200


def register_webhook():
    if not all([BOT_TOKEN, PUBLIC_URL, WEBHOOK_SECRET]):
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
