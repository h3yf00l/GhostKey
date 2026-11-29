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
# REGISTER WEBHOOK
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
