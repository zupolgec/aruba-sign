#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "pyhanko>=0.25,<1",
#   "aiohttp>=3.9",
# ]
# ///
"""End-to-end CSC API v2 interoperability test client using pyHanko CSCSigner.

Connects to a running `aruba-sign csc serve` instance (mock ARSS or live Aruba),
exercises:
  1. POST /csc/v2/info
  2. POST /oauth2/token (optional, when --use-oauth2 is passed)
  3. POST /csc/v2/credentials/list
  4. POST /csc/v2/credentials/info (via pyHanko fetch_certs_in_csc_credential)
  5. POST /csc/v2/credentials/authorize (SCAL2 hash-bound SAD)
  6. POST /csc/v2/signatures/signHash (via pyHanko CSCSigner + async_sign_pdf)
  7. Local PAdES validation with pyHanko's independent validator.

Secrets (Bearer token / client_secret, optional OTP) are read from environment
variables (`ARUBA_CSC_TOKEN`, `ARUBA_CSC_OTP`) rather than argv.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import ssl
import sys
from pathlib import Path
from typing import Any

import aiohttp
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers
from pyhanko.sign.signers.csc_signer import (
    CSCAuthorizationInfo,
    CSCAuthorizationManager,
    CSCServiceSessionInfo,
    CSCSigner,
    fetch_certs_in_csc_credential,
)
from pyhanko.sign.validation import async_validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pyhanko_certvalidator.registry import SimpleCertificateStore


SHA256_OID = "2.16.840.1.101.3.4.2.1"


class ArubaCSCAuthManager(CSCAuthorizationManager):
    """SCAL2 authorization manager calling POST /csc/v2/credentials/authorize."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        csc_session_info: CSCServiceSessionInfo,
        credential_info,
        otp: str | None = None,
        use_v2_fields: bool = True,
    ):
        super().__init__(csc_session_info, credential_info)
        self._session = session
        self._otp = otp
        self._use_v2_fields = use_v2_fields

    async def authorize_signature(
        self, hash_b64s: list[str]
    ) -> CSCAuthorizationInfo:
        url = self.csc_session_info.endpoint_url("credentials/authorize")
        if self._use_v2_fields:
            payload: dict[str, Any] = {
                "credentialID": self.csc_session_info.credential_id,
                "numSignatures": len(hash_b64s),
                "hashes": hash_b64s,
                "hashAlgorithmOID": SHA256_OID,
            }
            if self._otp:
                payload["authData"] = [{"id": "OTP", "value": self._otp}]
        else:
            payload = self.format_csc_auth_request(
                num_signatures=len(hash_b64s),
                otp=self._otp,
                hash_b64s=hash_b64s,
            )

        async with self._session.post(
            url,
            headers=self.auth_headers,
            json=payload,
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
        return self.parse_csc_auth_response(data)


def load_trust_root(pem_path: Path):
    from asn1crypto import pem as asn1_pem
    from asn1crypto import x509 as asn1_x509

    raw = pem_path.read_bytes()
    if asn1_pem.detect(raw):
        _, _, der = asn1_pem.unarmor(raw)
    else:
        der = raw
    return asn1_x509.Certificate.load(der)


async def run(args: argparse.Namespace) -> dict[str, Any]:
    token = os.environ.get(args.token_env, "").strip()
    if not token:
        raise RuntimeError(
            f"Missing bearer token in environment variable {args.token_env}"
        )
    otp = os.environ.get(args.otp_env, "").strip() or None

    ssl_ctx: ssl.SSLContext | bool = True
    if args.tls_ca:
        ssl_ctx = ssl.create_default_context(cafile=str(args.tls_ca))

    connector = aiohttp.TCPConnector(ssl=ssl_ctx)
    base_url = args.url.rstrip("/")

    async with aiohttp.ClientSession(connector=connector) as session:
        # 1. Public discovery: POST /csc/v2/info
        async with session.post(f"{base_url}/csc/v2/info", json={}) as resp:
            resp.raise_for_status()
            info = await resp.json()

        if info.get("specs") != "2.0.0.0":
            raise RuntimeError(f"Unexpected CSC specs version: {info.get('specs')!r}")
        for method in (
            "info",
            "credentials/list",
            "credentials/info",
            "credentials/authorize",
            "signatures/signHash",
        ):
            if method not in info.get("methods", []):
                raise RuntimeError(f"Missing CSC method {method!r} in /info")

        # 2. Optional OAuth2 client_credentials exchange
        bearer = token
        if args.use_oauth2:
            oauth_base = (info.get("oauth2") or base_url).rstrip("/")
            basic = base64.b64encode(
                f"{args.oauth2_client_id}:{token}".encode("utf-8")
            ).decode("ascii")
            async with session.post(
                f"{oauth_base}/oauth2/token",
                data={"grant_type": "client_credentials"},
                headers={"Authorization": f"Basic {basic}"},
            ) as resp:
                resp.raise_for_status()
                tok_data = await resp.json()
            bearer = tok_data["access_token"]

        auth_headers = {"Authorization": f"Bearer {bearer}"}

        # 3. List credentials: POST /csc/v2/credentials/list
        async with session.post(
            f"{base_url}/csc/v2/credentials/list",
            headers=auth_headers,
            json={"onlyValid": True},
        ) as resp:
            resp.raise_for_status()
            cred_list = await resp.json()

        cred_ids = cred_list.get("credentialIDs", [])
        if args.credential not in cred_ids:
            raise RuntimeError(
                f"Credential {args.credential!r} not in credentialIDs {cred_ids!r}"
            )

        # 4. Fetch certificate + chain using pyHanko's CSC helper (v2 endpoint!)
        session_info = CSCServiceSessionInfo(
            service_url=base_url,
            credential_id=args.credential,
            oauth_token=bearer,
            api_ver="v2",
        )
        cred_info = await fetch_certs_in_csc_credential(session, session_info)
        if not cred_info.hash_pinning_required:
            raise RuntimeError("Expected SCAL=2 (hash_pinning_required=True)")

        # 5 & 6. Sign the PDF via pyHanko CSCSigner (authorize -> signHash)
        auth_mgr = ArubaCSCAuthManager(
            session=session,
            csc_session_info=session_info,
            credential_info=cred_info,
            otp=otp,
            use_v2_fields=not args.v1_auth_fields,
        )
        csc_signer = CSCSigner(
            session=session,
            auth_manager=auth_mgr,
            embed_roots=True,
        )

        meta = signers.PdfSignatureMetadata(
            field_name="ArubaCSCSignature",
            md_algorithm="sha256",
            reason="Test PAdES via aruba-sign CSC API v2 bridge",
        )
        in_path = Path(args.input)
        out_path = Path(args.output)
        with in_path.open("rb") as inf, out_path.open("wb") as outf:
            writer = IncrementalPdfFileWriter(inf, strict=False)
            await signers.async_sign_pdf(
                writer,
                meta,
                signer=csc_signer,
                output=outf,
            )

        # 7. Independently validate the signed PDF with pyHanko
        with out_path.open("rb") as sf:
            reader = PdfFileReader(sf, strict=False)
            if len(reader.embedded_signatures) != 1:
                raise RuntimeError(
                    f"Expected 1 signature, found {len(reader.embedded_signatures)}"
                )
            sig = reader.embedded_signatures[0]
            vc = None
            if args.trust_root:
                root_cert = load_trust_root(Path(args.trust_root))
                vc = ValidationContext(
                    trust_roots=[root_cert],
                    allow_fetching=False,
                    revocation_mode="soft-fail",
                )
            status = await async_validate_pdf_signature(sig, signer_validation_context=vc)

        result = {
            "csc_specs": info["specs"],
            "credential_id": args.credential,
            "oauth2_used": bool(args.use_oauth2),
            "chain_len": 1 + len(cred_info.chain),
            "scal2": cred_info.hash_pinning_required,
            "output": str(out_path),
            "pyhanko_validation": {
                "intact": bool(status.intact),
                "valid": bool(status.valid),
                "trusted": bool(status.trusted) if args.trust_root else None,
                "summary": status.summary(),
            },
        }
        if not status.intact or not status.valid:
            raise RuntimeError(f"pyHanko validation failed: {status.pretty_print_details()}")
        if args.trust_root and not status.trusted:
            raise RuntimeError(f"pyHanko trust check failed: {status.pretty_print_details()}")
        return result


def main() -> int:
    p = argparse.ArgumentParser(
        description="Sign and validate a PDF via aruba-sign CSC API v2 using pyHanko CSCSigner."
    )
    p.add_argument("--url", required=True, help="Base URL of aruba-sign csc serve (e.g. http://127.0.0.1:8080)")
    p.add_argument("--credential", required=True, help="CSC credentialID (aruba-sign profile name)")
    p.add_argument("--input", required=True, help="Input PDF path")
    p.add_argument("--output", required=True, help="Output signed PDF path")
    p.add_argument("--token-env", default="ARUBA_CSC_TOKEN", help="Env var holding Bearer token / OAuth2 client_secret")
    p.add_argument("--otp-env", default="ARUBA_CSC_OTP", help="Optional env var holding explicit OTP")
    p.add_argument("--oauth2-client-id", default="aruba-sign", help="OAuth2 client_id")
    p.add_argument("--use-oauth2", action="store_true", help="Authenticate via POST /oauth2/token first")
    p.add_argument("--tls-ca", type=Path, help="CA PEM file for verifying local --tls server")
    p.add_argument("--trust-root", type=Path, help="Signing CA PEM file for pyHanko trusted validation")
    p.add_argument("--v1-auth-fields", action="store_true", help="Send pyHanko default v1 authorize fields (hash/OTP) instead of v2 (hashes/authData)")
    args = p.parse_args()

    res = asyncio.run(run(args))
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
