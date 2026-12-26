# One device per user — rollout checklist

Status: **candidate, not enabled**. The SQL migration `ateo_device_binding_v1_schema` is already applied to Supabase project `ATEO-BOT-STORE`.

## Security model
- One P-256 Android Keystore key pair per app installation.
- A single-use 90-second challenge is signed with ECDSA-SHA256 over `ATEO-DEVICE-V1\\n<uuid>\\n<nonce>`.
- A valid **user login** claims the first key using the atomic Supabase RPC; subsequent keys are rejected.
- Each user endpoint request must include a *fresh* challenge ID and signature in the `x-ateo-device-*` headers.
- Admin logins are unchanged.
- The enforcement environment variable `ATEO_DEVICE_BINDING_ENABLED` is **false by default**.

## Compatibility gate
**Do not enable** on Render until the Android client actually sends:
1. GET `/api/device/challenge` (while enforcement is enabled);
2. `device_public_key`, `device_challenge_id`, `device_signature` in login JSON;
3. `x-ateo-device-key`, `x-ateo-device-challenge`, `x-ateo-device-signature` on each user authenticated request.

**Critical:** the existing Android candidate only generates the Keystore key and does not yet send these fields. Enabling enforcement now would break its login.

## Production rollout
1. Make a backup of Render service and database; test on staging.
2. Add `cryptography` dependency and deploy code with the flag off.
3. Release a client that implements full request signing, including session refresh and password update.
4. Run two-device, replay, wrong signature, race, permission denial, old-client rejection, and rollback tests.
5. Enable flag explicitly, check metrics and errors, then implement audited admin phone-transfer and session revocation.

**Warning:** This initial server integration does not handle `/api/auth/password/update` (token supplied in request body) or legacy client-specific service endpoints. Those routes must be secured before enabling production enforcement. A server-only change is insufficient.
