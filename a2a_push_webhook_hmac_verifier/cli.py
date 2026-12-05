"""CLI for A2A Push Webhook HMAC Verifier."""
import argparse
import json
from typing import List, Optional
from .core import A2aWebhookVerifier, validate_callback_url


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Sign/verify A2A push webhooks and check callback URLs")
    parser.add_argument("--callback-url", default="https://agent.partner.example/a2a/webhook", help="Callback URL to SSRF-check")
    parser.add_argument("--payload-file", help="Optional JSON payload file to sign and verify")
    parser.add_argument("--secret", default="demo-a2a-secret-key", help="HMAC shared secret")
    args = parser.parse_args(argv)

    url_res = validate_callback_url(args.callback_url)
    if args.payload_file:
        with open(args.payload_file, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    else:
        payload = {"taskId": "task-101", "state": "completed"}

    verifier = A2aWebhookVerifier(keys={"default": args.secret})
    headers, raw_body = verifier.sign_payload(payload, key_id="default")
    verify_res = verifier.verify_request(headers, raw_body)

    print(json.dumps({
        "callbackUrlAllowed": url_res.allowed,
        "callbackReason": url_res.reason_code,
        "signatureVerified": verify_res.valid,
        "verifyReason": verify_res.reason_code,
        "keyId": verify_res.key_id,
    }, indent=2))
    return 0 if (url_res.allowed and verify_res.valid) else 1


if __name__ == "__main__":
    raise SystemExit(main())
