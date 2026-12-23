#!/usr/bin/env python3
"""Historical Aruba SOAP prototype (NOT the Go CLI).

WARNING: This archived prototype calls pkcs7signV2 and uploads the FULL document
to Aruba. For normal use and hash-only signing (where documents never leave the
device), use the Go CLI `aruba-sign` instead. Secrets stay in this process, never
in diagnostics.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.request
import xml.etree.ElementTree as ET

ITEM = os.environ.get('ARUBA_OP_ITEM', '')
SOAP = 'https://arss.arubapec.it/ArubaSignService/ArubaSignService'
NS = 'http://arubasignservice.arubapec.it/'


def soap_request(operation):
    envelope = ET.Element('{http://schemas.xmlsoap.org/soap/envelope/}Envelope')
    body = ET.SubElement(envelope, '{http://schemas.xmlsoap.org/soap/envelope/}Body')
    body.append(operation)
    req = urllib.request.Request(SOAP, data=ET.tostring(envelope, encoding='utf-8'),
                                 headers={'Content-Type': 'text/xml; charset=utf-8',
                                          'SOAPAction': '""'})
    # Credentials must never be forwarded to a redirect destination.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    with urllib.request.build_opener(NoRedirect).open(req, timeout=60) as response:
        payload = response.read(64_000_001)
    if len(payload) > 64_000_000:
        raise RuntimeError('Risposta Aruba troppo grande.')
    root = ET.fromstring(payload)
    status = next((x.text for x in root.iter() if name(x) == 'status'), None)
    if status != 'OK':
        code = next((x.text or '' for x in root.iter() if name(x) == 'return_code'), '')
        safe_code = code if code.isdigit() and len(code) <= 8 else 'non disponibile'
        raise RuntimeError('Aruba ha rifiutato la richiesta; codice: ' + safe_code +
                           '. Nessun tentativo automatico ripetuto.')
    return root


def name(el):
    return el.tag.rsplit('}', 1)[-1]


def add_identity(parent, tag, user, pwd, otp=None):
    identity = ET.SubElement(parent, tag)
    fields = [('typeHSM', 'cosign'), ('typeOtpAuth', 'firma'),
              ('user', user), ('userPWD', pwd)]
    if otp is not None:
        fields.insert(0, ('otpPwd', otp))
    for key, value in fields:
        ET.SubElement(identity, key).text = value


def op(*args):
    p = subprocess.run(['op', *args], capture_output=True, text=True, timeout=55)
    if p.returncode:
        raise RuntimeError('1Password: operazione non riuscita; nessun segreto mostrato.')
    return p.stdout


def credentials():
    if not ITEM:
        raise RuntimeError('Prototipo storico: impostare ARUBA_OP_ITEM o usare la CLI Go.')
    for account in json.loads(op('account', 'list', '--format=json')):
        aid = account.get('account_uuid') or account.get('shorthand')
        p = subprocess.run(['op', 'item', 'get', ITEM, '--account', aid,
                            '--format=json'], capture_output=True, text=True, timeout=55)
        if p.returncode:
            continue
        item = json.loads(p.stdout)
        fields = item.get('fields', [])
        print('Voce:', item['title'], '| Vault:', item.get('vault', {}).get('name'))
        user = next((f.get('value') for f in fields if f.get('purpose') == 'USERNAME'), None)
        pwd = next((f.get('value') for f in fields if f.get('purpose') == 'PASSWORD'), None)
        otp = any(f.get('type') == 'OTP' and f.get('value') for f in fields)
        print('Username presente:', bool(user), '| Password presente:', bool(pwd),
              '| Generatore OTP presente:', otp)
        if not user or not pwd:
            raise RuntimeError('Mancano campi standard username/password.')
        return aid, user, pwd
    raise RuntimeError('Voce non accessibile negli account configurati.')


def certificate(user, pwd):
    operation = ET.Element('{' + NS + '}listCert')
    add_identity(operation, 'Identity', user, pwd)
    root = soap_request(operation)
    print('Recupero certificato: OK')
    for el in root.iter():
        children = {name(x): x.text for x in el}
        if children.get('id') and children.get('value'):
            return children['id'], base64.b64decode(children['value'], validate=True)
    # Report only a known server error, not arbitrary server text containing personal data.
    descriptions = [x.text or '' for x in root.iter() if name(x) == 'description']
    if 'Domain Not Allowed' in descriptions:
        raise RuntimeError('Il servizio SOAP pubblico rifiuta il dominio firma (Domain Not Allowed).')
    raise RuntimeError('Nessun certificato restituito; serve verificare il protocollo dell’app.')


def sign_request(content, cert_id, user, pwd, otp):
    operation = ET.Element('{' + NS + '}pkcs7signV2')
    request = ET.SubElement(operation, 'SignRequestV2')
    ET.SubElement(request, 'binaryinput').text = base64.b64encode(content).decode('ascii')
    ET.SubElement(request, 'certID').text = cert_id
    add_identity(request, 'identity', user, pwd, otp)
    ET.SubElement(request, 'requiredmark').text = 'false'
    ET.SubElement(request, 'transport').text = 'BYNARYNET'
    ET.SubElement(operation, 'detached').text = 'false'
    ET.SubElement(operation, 'returnder').text = 'true'
    return operation


def verify_signature(signed_bytes, content):
    checked = subprocess.run(['openssl', 'cms', '-verify', '-binary', '-inform', 'DER',
                              '-noverify'], input=signed_bytes, capture_output=True, timeout=30)
    if checked.returncode or checked.stdout != content:
        raise RuntimeError('Verifica crittografica/contenuto fallita; output non salvato.')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--inspect', action='store_true', help='Controlla soltanto i campi 1Password')
    ap.add_argument('--sign-test', action='store_true', help='Firma esclusivamente il testo di prova generato qui')
    ap.add_argument('file', nargs='?', type=Path, help='File da firmare (output: file.p7m)')
    args = ap.parse_args()
    if sum([args.inspect, args.sign_test, args.file is not None]) > 1:
        ap.error('Usare una sola modalità per volta.')
    if args.sign_test:
        source = Path(__file__).resolve().parent / 'test-output' / 'prova-firma-soap.txt'
        signed = source.with_name(source.name + '.p7m')
        content = b'Prova tecnica di firma digitale Aruba SOAP senza Chilkat. Nessun impegno contrattuale.\n'
        if signed.exists() or (source.exists() and source.read_bytes() != content):
            raise RuntimeError('File di prova già presenti: non sovrascrivo.')
        source.parent.mkdir(exist_ok=True)
        if not source.exists():
            source.write_bytes(content)
    elif args.file:
        source = args.file.resolve(strict=True)
        signed = source.with_name(source.name + '.p7m')
        content = source.read_bytes()
        if signed.exists():
            raise RuntimeError('Output già presente: non sovrascrivo.')
    if args.sign_test or args.file:
        if len(content) > 20_000_000:
            raise RuntimeError('Questo prototipo supporta file fino a 20 MB.')
        subprocess.run(['openssl', 'version'], check=True, capture_output=True, timeout=10)
    aid, user, pwd = credentials()
    if args.inspect:
        return
    cert_id, der = certificate(user, pwd)
    print('Certificato pubblico recuperato.')
    if not (args.sign_test or args.file):
        return
    otp = op('item', 'get', ITEM, '--account', aid, '--otp').strip()
    root = soap_request(sign_request(content, cert_id, user, pwd, otp))
    output = next((x.text for x in root.iter() if name(x) == 'binaryoutput'), None)
    if not output:
        raise RuntimeError('Aruba non ha restituito il file firmato.')
    signed_bytes = base64.b64decode(''.join(output.split()), validate=True)
    verify_signature(signed_bytes, content)
    with signed.open('xb') as handle:
        handle.write(signed_bytes)
    print('Firma e contenuto verificati:', signed.resolve())
    print('La verifica non include fiducia della catena, revoca o qualificazione del certificato.')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Do not print library exception bodies: they can contain requests with secrets.
        if isinstance(exc, RuntimeError):
            print(str(exc), file=sys.stderr)
        else:
            print('Operazione interrotta (' + type(exc).__name__ + '); dettagli sensibili omessi.', file=sys.stderr)
        sys.exit(1)
