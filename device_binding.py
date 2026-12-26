"""Device-bound sessions. Deploy only together with the Supabase migration and APK client."""
import base64
import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from fastapi import HTTPException
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

def _key(encoded):
    if not isinstance(encoded,str) or len(encoded)>256:
        raise HTTPException(400,detail="Invalid device public key")
    try:
        k=serialization.load_der_public_key(base64.b64decode(encoded,validate=True))
    except (ValueError,TypeError,base64.binascii.Error):
        raise HTTPException(400,detail="Invalid device public key")
    if not isinstance(k,ec.EllipticCurvePublicKey) or not isinstance(k.curve,ec.SECP256R1):
        raise HTTPException(400,detail="Unsupported device key")
    return k

def _fingerprint(encoded):
    k=_key(encoded)
    return hashlib.sha256(k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

def _signature(key,challenge_id,nonce,signature):
    if not isinstance(signature,str) or len(signature)>300:
        raise HTTPException(403,detail="Invalid device proof")
    try:
        sig=base64.b64decode(signature,validate=True)
        _key(key).verify(sig,("ATEO-DEVICE-V1\n"+str(challenge_id)+"\n"+nonce).encode("utf-8"),ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature,ValueError,TypeError,base64.binascii.Error):
        raise HTTPException(403,detail="Device proof rejected")

async def make_challenge(sb_request):
    cid=str(uuid.uuid4())
    nonce=secrets.token_urlsafe(32)
    expires=(datetime.now(timezone.utc)+timedelta(seconds=90)).isoformat()
    _,status=await sb_request("POST","/rest/v1/ateo_device_challenges",admin=True,
        body={"id":cid,"nonce":nonce,"expires_at":expires})
    if status not in (200,201,204):
        raise HTTPException(503,detail="Device verification unavailable")
    return {"ok":True,"id":cid,"nonce":nonce}

async def verify_challenge(sb_request,challenge_id,public_key,signature):
    try: cid=str(uuid.UUID(str(challenge_id)))
    except (TypeError,ValueError):
        raise HTTPException(400,detail="Invalid device challenge")
    data,status=await sb_request("GET","/rest/v1/ateo_device_challenges",admin=True,
        params={"id":"eq."+cid,"select":"nonce,expires_at","limit":"1"})
    if status!=200 or not isinstance(data,list) or len(data)!=1:
        raise HTTPException(403,detail="Device challenge unavailable")
    entry=data[0]
    if datetime.fromisoformat(entry["expires_at"].replace("Z","+00:00"))<=datetime.now(timezone.utc):
        raise HTTPException(403,detail="Device challenge expired")
    _signature(public_key,cid,entry["nonce"],signature)
    result,status=await sb_request("POST","/rest/v1/rpc/ateo_consume_device_challenge",
        admin=True,body={"p_id":cid,"p_nonce":entry["nonce"]})
    if status!=200 or result is not True:
        raise HTTPException(403,detail="Device challenge used")
    return _fingerprint(public_key)

async def claim_binding(sb_request,user_id,public_key):
    result,status=await sb_request("POST","/rest/v1/rpc/ateo_bind_device",
        admin=True,body={"p_user_id":str(user_id),"p_key":public_key,
                         "p_fingerprint":_fingerprint(public_key)})
    if status!=200 or result is not True:
        raise HTTPException(403,detail="Account bound to a different device")

async def verify_binding(sb_request,user_id,public_key):
    rows,status=await sb_request("GET","/rest/v1/ateo_device_bindings",admin=True,
       params={"user_id":"eq."+str(user_id),"select":"public_key_b64","limit":"1"})
    if status!=200 or not isinstance(rows,list) or len(rows)!=1:
        raise HTTPException(403,detail="Account has no bound device")
    if not secrets.compare_digest(rows[0]["public_key_b64"],public_key):
        raise HTTPException(403,detail="Account bound to another device")
