"""Local test AS: independent RS256/RS384 JAR, ES256 DPoP, mTLS and signed JARM.

Only the explicitly tested profile is implemented. This is a test fixture,
not an authorization server for deployment or a certification suite.
"""
import base64
import hashlib
import hmac
import json
import secrets
import ssl
import sys
import time
from datetime import datetime, timedelta, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, urlencode

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


root = Path(sys.argv[1])
jws_alg = sys.argv[2] if len(sys.argv) > 2 else 'RS256'
authentication = sys.argv[3] if len(sys.argv) > 3 else 'legacy'
require(authentication in ('legacy', 'tls_client_auth', 'public_mtls_refresh'), 'authentication_profile')
public_mtls_refresh = authentication == 'public_mtls_refresh'
# Pin the registration independently of the untrusted JOSE header. RFC 7518
# section 3.3 requires PKCS#1 v1.5 with the corresponding SHA-2 digest.
jws_hash = {'RS256': hashes.SHA256, 'RS384': hashes.SHA384}[jws_alg]
registered_key = serialization.load_pem_public_key((root / 'registered.pem').read_bytes())
require(isinstance(registered_key, rsa.RSAPublicKey) and registered_key.key_size >= 2048,
        'registered_rsa_key')
secret_path = root / 'registered-secret'
registered_secret = secret_path.read_bytes() if secret_path.is_file() else None
ca_key = rsa.generate_private_key(65537, 2048)
server_key = rsa.generate_private_key(65537, 2048)
client_key = rsa.generate_private_key(65537, 2048)
alternate_key = rsa.generate_private_key(65537, 2048)
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Conformance test CA')])


def certificate(name, key, ca=False, issuer_key=None, issuer_name=None):
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(issuer_name or ca_name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if name == 'localhost':
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), False)
    elif not ca:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
    return builder.sign(issuer_key or ca_key, hashes.SHA256())


ca_cert = certificate('Conformance test CA', ca_key, True)
client_cert = certificate('registered-mtls-client', client_key)
# Both certificates are eligible for this client, with the same subject DN.
# A token must still require the particular certificate used at issuance.
alternate_cert = certificate('registered-mtls-client', alternate_key)
certificates = [('ca', ca_cert, ca_key),
                        ('server', certificate('localhost', server_key), server_key),
                        ('client', client_cert, client_key),
                        ('alternate', alternate_cert, alternate_key)]
if authentication == 'tls_client_auth':
    unregistered_key = rsa.generate_private_key(65537, 2048)
    rogue_ca_key = rsa.generate_private_key(65537, 2048)
    rogue_key = rsa.generate_private_key(65537, 2048)
    rogue_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Untrusted test CA')])
    certificates.extend([
        ('unregistered', certificate('unregistered-client', unregistered_key), unregistered_key),
        ('rogue', certificate('registered-mtls-client', rogue_key,
                              issuer_key=rogue_ca_key, issuer_name=rogue_name), rogue_key)])
for name, cert, key in certificates:
    (root / (name + '.pem')).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (root / (name + '-key.pem')).write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

client_der = client_cert.public_bytes(serialization.Encoding.DER)
registered_certificates = {client_der, alternate_cert.public_bytes(serialization.Encoding.DER)}
seen = set()
codes = {}
pushed = {}
refreshes = {}
access_tokens = {}
issuer = None


def verify_client_assertion(params, path, profile, authorization):
    # RFC 7521 section 4.2.1 and RFC 7523 section 3.2 require invalid_client
    # for invalid assertions or competing authentication in this JWT profile.
    # Keep malformed grant/Request Object processing outside this boundary.
    try:
        require(not authorization and 'client_secret' not in params, 'single_client_auth')
        validate_client_assertion(params, path, profile)
    except InvalidSignature as error:
        raise ClientDenied('assertion_signature') from error
    except (ValueError, TypeError, KeyError) as error:
        raise ClientDenied(str(error) or 'assertion_format') from error


def validate_client_assertion(params, path, profile):
    require(params.get('client_assertion_type') ==
            'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', 'assertion_type')
    h, p, s = params['client_assertion'].split('.')
    header, claims = json.loads(unb64(h)), json.loads(unb64(p))
    require(isinstance(header, dict) and isinstance(claims, dict), 'assertion_format')
    symmetric = profile == 'oauth21-hmac'
    issuer_audience = profile in ('oauth21', 'oauth21-hmac')
    require(header.get('alg') == ('HS256' if symmetric else jws_alg), 'assertion_algorithm')
    expected_type = 'client-authentication+jwt' if issuer_audience else 'JWT'
    require(header.get('typ') == expected_type, 'assertion_header_type')
    signed = (h + '.' + p).encode()
    signature = unb64(s)
    if symmetric:
        require(registered_secret is not None and len(registered_secret) >= 32,
                'assertion_registration')
        expected = hmac.digest(registered_secret, signed, 'sha256')
        require(hmac.compare_digest(signature, expected), 'assertion_signature')
    else:
        registered_key.verify(signature, signed, padding.PKCS1v15(), jws_hash())
    require(claims.get('iss') == 'client' and claims.get('sub') == 'client', 'assertion_client')
    expected_audience = issuer if issuer_audience or path == '/par' else issuer + path
    require(claims.get('aud') == expected_audience, 'assertion_audience')
    now = time.time()
    require(now < claims.get('exp', 0) <= now + 305, 'assertion_expiry')
    require(abs(now - claims.get('iat', 0)) < 60, 'assertion_issued_at')
    require(bool(claims.get('jti')) and claims['jti'] not in seen, 'assertion_freshness')
    seen.add(claims['jti'])


def assertion_profile(claims):
    scopes = claims.get('scope', '').split()
    if 'jwt-oauth21-hmac' in scopes:
        return 'oauth21-hmac'
    if 'jwt-oauth21' in scopes:
        return 'oauth21'
    if 'jwt-legacy' in scopes:
        return 'legacy'
    return None


def certificate_confirmation(peer):
    return {'x5t#S256': b64(hashlib.sha256(peer).digest())}


def token_response(claims, cnf=None, peer_certificate=None):
    cnf = cnf or {}
    access = secrets.token_urlsafe(32)
    access_tokens[access] = {'certificate': peer_certificate, 'expires_at': time.time() + 60}
    response = {'access_token': access, 'token_type': 'DPoP' if 'jkt' in cnf else 'Bearer',
                'expires_in': 60, 'scope': claims.get('scope', ''), 'cnf': cnf}
    if 'opaque-cnf' in claims.get('scope', '').split():
        response.pop('cnf')
    if public_mtls_refresh or (assertion_profile(claims) and peer_certificate is None):
        refresh = secrets.token_urlsafe(32)
        refreshes[refresh] = {'claims': claims, 'certificate': peer_certificate}
        response['refresh_token'] = refresh
    return response


def verify_jar(token):
    require(bool(token), 'signed_request_required')
    h, p, s = token.split('.')
    header, claims = json.loads(unb64(h)), json.loads(unb64(p))
    require(header.get('alg') == jws_alg, 'jar_algorithm')
    registered_key.verify(unb64(s), (h + '.' + p).encode(), padding.PKCS1v15(), jws_hash())
    require(claims.get('iss') == 'client' and claims.get('client_id') == 'client', 'jar_issuer')
    require(claims.get('aud') == issuer, 'jar_audience')
    now = time.time()
    require(isinstance(claims.get('exp'), (int, float)) and claims['exp'] > now, 'jar_expired')
    require(claims.get('iat', now + 60) <= now + 5, 'jar_issued_at')
    require(claims.get('nbf', 0) <= now + 5, 'jar_not_before')
    require(bool(claims.get('jti')) and claims['jti'] not in seen, 'jar_replay')
    require(claims.get('response_type') == 'code', 'response_type')
    require(claims.get('redirect_uri') == 'https://app.example.com/callback', 'redirect_uri')
    require(claims.get('code_challenge_method') == 'S256', 'pkce_required')
    seen.add(claims['jti'])
    return claims


def verify_dpop(token, expected_jkt):
    require(bool(token), 'dpop_required')
    h, p, s = token.split('.')
    header, claims = json.loads(unb64(h)), json.loads(unb64(p))
    require(header.get('typ') == 'dpop+jwt' and header.get('alg') == 'ES256', 'dpop_header')
    jwk = header['jwk']
    require(jwk.get('kty') == 'EC' and jwk.get('crv') == 'P-256' and 'd' not in jwk, 'dpop_key')
    thumb = b64(hashlib.sha256(encode({k: jwk[k] for k in ('kty', 'crv', 'x', 'y')})).digest())
    require(thumb == expected_jkt, 'dpop_binding')
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64(jwk['x']), 'big'),
        int.from_bytes(unb64(jwk['y']), 'big'), ec.SECP256R1()).public_key()
    signature = unb64(s)
    require(len(signature) == 64, 'dpop_signature')
    key.verify(utils.encode_dss_signature(int.from_bytes(signature[:32], 'big'),
        int.from_bytes(signature[32:], 'big')), (h + '.' + p).encode(), ec.ECDSA(hashes.SHA256()))
    require(claims.get('htm') == 'POST' and claims.get('htu') == issuer + '/token', 'dpop_target')
    require(abs(time.time() - claims.get('iat', 0)) < 60, 'dpop_time')
    require(bool(claims.get('jti')) and claims['jti'] not in seen, 'dpop_replay')
    seen.add(claims['jti'])


class ResourceDenied(ValueError):
    pass


class ClientDenied(ValueError):
    pass


class GrantDenied(ValueError):
    pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, status, data, location=None, headers=None):
        body = encode(data)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        if urlsplit(self.path).path == '/authorize':
            self.send_header('X-Fixture-Authorization-Method', self.command)
        if location:
            self.send_header('Location', location)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def authenticate_mtls(self, params):
        require(not self.headers.get_all('Authorization') and
                not any(name in params for name in
                        ('client_secret', 'client_assertion', 'client_assertion_type')),
                'single_client_auth')
        if params.get('client_id') != 'client':
            raise ClientDenied('client_id')
        peer = self.connection.getpeercert(binary_form=True)
        if peer is None:
            raise ClientDenied('client_certificate_missing')
        # The TLS library verifies the chain against the configured CA. Register
        # the subject independently, allowing a new certificate for the same DN.
        if x509.load_der_x509_certificate(peer).subject != client_cert.subject:
            raise ClientDenied('client_certificate_subject')
        return peer

    def dispatch(self):
        try:
            path = urlsplit(self.path).path
            query = urlsplit(self.path).query
            if self.command == 'POST':
                require(self.headers.get('Content-Type', '').split(';', 1)[0].lower() ==
                        'application/x-www-form-urlencoded', 'form_content_type')
                size = int(self.headers.get('Content-Length', '0'))
                require(0 < size < 65536, 'body_size')
                query = self.rfile.read(size).decode()
            parsed = parse_qs(query, keep_blank_values=True)
            require(all(len(v) == 1 for v in parsed.values()), 'duplicate_parameter')
            params = {k: v[0] for k, v in parsed.items()}
            authenticated_peer = None
            if public_mtls_refresh and path in ('/par', '/token'):
                return self.respond(404, {'error': 'unknown_endpoint'})
            if public_mtls_refresh and path in ('/mtls/par', '/mtls/token'):
                path = path.removeprefix('/mtls')
                require(self.command == 'POST', 'token_transport')
                require(not self.headers.get_all('Authorization') and
                        not any(name in params for name in
                                ('client_secret', 'client_assertion', 'client_assertion_type')),
                        'public_client_authentication')
                if params.get('client_id') != 'client':
                    raise ClientDenied('client_id')
            if authentication == 'tls_client_auth' and path in ('/par', '/token'):
                require(self.command == 'POST', 'authentication_transport')
                authenticated_peer = self.authenticate_mtls(params)
            if path == '/resource/records':
                require(self.command == 'GET' and not params, 'resource_transport')
                authorization = self.headers.get_all('Authorization') or []
                scheme, _, access = authorization[0].partition(' ') if len(authorization) == 1 else ('', '', '')
                record = access_tokens.get(access) if scheme.lower() == 'bearer' else None
                if record is None:
                    raise ResourceDenied('resource_token')
                if record['expires_at'] <= time.time():
                    raise ResourceDenied('resource_expired')
                if record['certificate'] is None:
                    raise ResourceDenied('resource_unbound')
                # Read the certificate from TLS, never from forwarded headers or cnf.
                peer = self.connection.getpeercert(binary_form=True)
                if peer != record['certificate']:
                    raise ResourceDenied('resource_certificate')
                return self.respond(200, {'resource': 'certificate-bound-content'})
            if path == '/jwks':
                n = server_key.public_key().public_numbers()
                return self.respond(200, {'keys': [{'kty': 'RSA', 'kid': 'as', 'use': 'sig',
                    'alg': jws_alg, 'n': b64(n.n.to_bytes(256, 'big')), 'e': b64(n.e.to_bytes(3, 'big'))}]})
            if path in ('/authorize', '/par'):
                if path == '/authorize':
                    # RFC 9101 sections 5/6.3 and RFC 9126 section 4: the
                    # outer ID must match this fixture's registered client,
                    # also enforced inside every signed Request Object.
                    require(params.get('client_id') == 'client', 'authorization_client_id')
                if 'request_uri' in params:
                    require(params['request_uri'] in pushed, 'par_replay')
                    claims = pushed.pop(params['request_uri'])
                else:
                    claims = verify_jar(params.get('request'))
                if path == '/par':
                    profile = assertion_profile(claims)
                    if profile and authentication == 'legacy':
                        verify_client_assertion(params, path, profile, self.headers.get('Authorization'))
                    if public_mtls_refresh:
                        require(self.connection.getpeercert(binary_form=True) is not None, 'par_certificate')
                    handle = 'urn:strict:par:' + secrets.token_urlsafe(24)
                    pushed[handle] = claims
                    return self.respond(201, {'request_uri': handle, 'expires_in': 60})
                require(claims['exp'] > time.time(), 'jar_expired')
                code = secrets.token_urlsafe(24)
                codes[code] = claims
                response = {'code': code, 'state': claims['state'], 'iss': issuer}
                if claims.get('response_mode') == 'query.jwt':
                    payload = dict(response, aud='client', iat=int(time.time()), exp=int(time.time()) + 60)
                    signing = b64(encode({'alg': jws_alg, 'typ': 'oauth-authz-resp+jwt', 'kid': 'as'})) + '.' + b64(encode(payload))
                    response = {'response': signing + '.' + b64(server_key.sign(signing.encode(), padding.PKCS1v15(), jws_hash()))}
                return self.respond(302, {}, claims['redirect_uri'] + '?' + urlencode(response))
            if path == '/token':
                if params.get('grant_type') == 'refresh_token':
                    credential = params.get('refresh_token')
                    record = refreshes.get(credential)
                    peer = None
                    if public_mtls_refresh:
                        if record is None:
                            raise GrantDenied('refresh_token')
                        peer = self.connection.getpeercert(binary_form=True)
                        if peer is None or peer != record['certificate']:
                            raise GrantDenied('refresh_certificate')
                    else:
                        require(record is not None, 'refresh_token')
                        verify_client_assertion(params, path, assertion_profile(record['claims']),
                                                self.headers.get('Authorization'))
                    del refreshes[credential]
                    cnf = certificate_confirmation(peer) if peer else None
                    return self.respond(200, token_response(record['claims'], cnf, peer))
                if public_mtls_refresh:
                    require(params.get('grant_type') == 'authorization_code', 'grant_type')
                require(params.get('code') in codes, 'invalid_code')
                claims = codes[params['code']]
                require(params.get('client_id') == 'client', 'client_id')
                require(params.get('redirect_uri') == claims['redirect_uri'], 'redirect_uri')
                challenge = b64(hashlib.sha256(params.get('code_verifier', '').encode()).digest())
                require(challenge == claims['code_challenge'], 'pkce_mismatch')
                profile = assertion_profile(claims)
                if profile and authentication == 'legacy':
                    verify_client_assertion(params, path, profile, self.headers.get('Authorization'))
                peer = authenticated_peer
                cnf = certificate_confirmation(peer) if peer else {}
                if claims.get('dpop_jkt'):
                    verify_dpop(self.headers.get('DPoP'), claims['dpop_jkt'])
                    cnf = {'jkt': claims['dpop_jkt']}
                if public_mtls_refresh or 'mtls' in claims.get('scope', '').split():
                    peer = self.connection.getpeercert(binary_form=True)
                    require(peer is not None, 'mtls_certificate')
                    if authentication == 'legacy':
                        require(peer in registered_certificates, 'mtls_certificate')
                    cnf = certificate_confirmation(peer)
                del codes[params['code']]
                return self.respond(200, token_response(claims, cnf, peer))
            if path in (
                '/legacy/introspect', '/oauth21/introspect', '/oauth21-hmac/introspect',
                '/legacy/revoke', '/oauth21/revoke', '/oauth21-hmac/revoke',
            ):
                profile = path.split('/')[1]
                verify_client_assertion(params, path, profile, self.headers.get('Authorization'))
                if path.endswith('/introspect'):
                    return self.respond(200, {'active': params.get('token') in access_tokens})
                access_tokens.pop(params.get('token'), None)
                return self.respond(200, {})
            self.respond(404, {'error': 'unknown_endpoint'})
        except ClientDenied as error:
            self.respond(400, {'error': 'invalid_client', 'reason': str(error)})
        except GrantDenied as error:
            self.respond(400, {'error': 'invalid_grant', 'reason': str(error)})
        except ResourceDenied as error:
            self.respond(401, {'error': 'invalid_token', 'reason': str(error)},
                         headers={'WWW-Authenticate': 'Bearer error="invalid_token"'})
        except Exception as error:
            self.respond(400, {'error': 'invalid_request', 'reason': str(error) or type(error).__name__})


server = HTTPServer(('127.0.0.1', 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(root / 'server.pem', root / 'server-key.pem')
context.load_verify_locations(root / 'ca.pem')
context.verify_mode = ssl.CERT_OPTIONAL
server.socket = context.wrap_socket(server.socket, server_side=True)
issuer = 'https://localhost:' + str(server.server_port)
print(json.dumps({'issuer': issuer}), flush=True)
server.serve_forever()
