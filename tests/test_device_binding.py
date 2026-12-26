"""Local signature tests. Run: python -m unittest discover -s tests."""
import base64
import unittest
import uuid
from fastapi import HTTPException
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from device_binding import _fingerprint, _signature

class DeviceProofTests(unittest.TestCase):
    def setUp(self):
        self.private=ec.generate_private_key(ec.SECP256R1())
        self.pub=base64.b64encode(self.private.public_key().public_bytes(
            serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        self.cid=str(uuid.uuid4())
        self.nonce="test-nonce"
    def sign(self,cid=None,nonce=None):
        msg=("ATEO-DEVICE-V1\n"+(cid or self.cid)+"\n"+(nonce or self.nonce)).encode()
        return base64.b64encode(self.private.sign(msg,ec.ECDSA(hashes.SHA256()))).decode()
    def test_valid_signature(self):
        self.assertIsNone(_signature(self.pub,self.cid,self.nonce,self.sign()))
        self.assertEqual(len(_fingerprint(self.pub)),64)
    def test_signature_wrong_challenge(self):
        with self.assertRaises(HTTPException):
            _signature(self.pub,str(uuid.uuid4()),self.nonce,self.sign())
    def test_signature_wrong_nonce(self):
        with self.assertRaises(HTTPException):
            _signature(self.pub,self.cid,"different",self.sign())
    def test_signature_other_device(self):
        other=ec.generate_private_key(ec.SECP256R1())
        pub=base64.b64encode(other.public_key().public_bytes(
            serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        with self.assertRaises(HTTPException):
            _signature(pub,self.cid,self.nonce,self.sign())
if __name__=="__main__": unittest.main()
