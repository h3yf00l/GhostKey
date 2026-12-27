# Ghost Key

Ghost Key is a Telegram password generator and record vault.

## Existing owner storage

Keep the existing `AIRTABLE_BASE_ID` and `AIRTABLE_TABLE_ID` values unchanged. The owner continues using that existing Base and table.

## Multi-admin Airtable setup

Each additional admin receives a separate Airtable Base. The bot creates that Base automatically when the owner runs `/addadmin TELEGRAM_ID`.

Before using multi-admin commands:

1. In Airtable, create a **separate, dedicated Base** named `Ghost Key Admin Registry`. Do not use the owner's existing password Base for this.
2. In that registry Base, create a table named `Admins` with these fields (exact spelling):
   - `Telegram ID` — single line text (primary field is fine)
   - `Base ID` — single line text
   - `Table ID` — single line text
   - `Status` — single line text
3. Add these Render environment variables:
   - `AIRTABLE_WORKSPACE_ID` — the Airtable workspace ID where new admin Bases should be created.
   - `AIRTABLE_ADMIN_REGISTRY_BASE_ID` — ID of the dedicated registry Base.
   - `AIRTABLE_ADMIN_REGISTRY_TABLE_ID` — ID of its Admins table.
4. Ensure the Airtable personal access token has access to the registry Base and the owner Base, and has the `schema.bases:write` scope plus permission to create Bases in the target workspace.

The existing variables remain required:
`AIRTABLE_TOKEN`, `AIRTABLE_BASE_ID`, and `AIRTABLE_TABLE_ID`.

## Owner commands

- `/admins` — list registered admins and their status.
- `/addadmin 123456789` — create a separate Base and register that Telegram user.
- `/removeadmin 123456789` — deactivate the admin. Their Base and data are not deleted.
- `/export` — export the latest batch from the current admin's own Base.
- `/export all` — export all records from the current admin's own Base.
- `/export 2` — export batch 2 from the current admin's own Base.

Only the owner can manage admins. Exports and automatic batch backups are delivered only to the admin whose records are being exported.

## Important

Existing IDs in `ADMIN_IDS` are not automatically assigned new Bases. Use `/addadmin TELEGRAM_ID` for each additional admin so a dedicated Base is created. The owner continues to use the existing Base.

The bot stores passwords as plaintext fields in Airtable. Anyone with access to those Bases can read them; restrict Airtable access accordingly.