import base64
import datetime as dt
import json
import unittest

from keysquid.sigv4 import AwsCredentials, sign_v4, signed_get_caller_identity

CREDS = AwsCredentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
DATE = dt.datetime(2015, 8, 30, 12, 36, 0, tzinfo=dt.timezone.utc)


class SigV4Test(unittest.TestCase):
    def test_aws_documentation_example(self):
        h = sign_v4(
            "GET",
            "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
            {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
            "",
            "us-east-1",
            "iam",
            CREDS,
            DATE,
        )
        self.assertEqual(
            h["Authorization"],
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
            "SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
        )

    def test_matches_aws_sdk_signer(self):
        # Same vector as sdk/node (expected value from @smithy/signature-v4).
        h = sign_v4(
            "POST",
            "https://sts.us-west-2.amazonaws.com/?x*=1&a=b%20c",
            {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
            "Action=GetCallerIdentity&Version=2011-06-15",
            "us-west-2",
            "sts",
            AwsCredentials(CREDS.access_key_id, CREDS.secret_access_key, "SESSIONTOKEN"),
            DATE,
        )
        self.assertIn("Signature=d6a424fe4038e8e04d670472c0fa9167ecd0bec07cf9083b68876028067a0e3a", h["Authorization"])

    def test_get_caller_identity_payload(self):
        p = signed_get_caller_identity(AwsCredentials("AKIDEXAMPLE", "x", "tok"), "eu-west-1", DATE)
        self.assertEqual(base64.b64decode(p["iamRequestBody"]).decode(), "Action=GetCallerIdentity&Version=2011-06-15")
        self.assertEqual(base64.b64decode(p["iamRequestUrl"]).decode(), "https://sts.eu-west-1.amazonaws.com/")
        h = json.loads(base64.b64decode(p["iamRequestHeaders"]))
        self.assertEqual(h["Host"], "sts.eu-west-1.amazonaws.com")
        self.assertEqual(h["X-Amz-Security-Token"], "tok")
        self.assertIn("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token", h["Authorization"])


if __name__ == "__main__":
    unittest.main()
