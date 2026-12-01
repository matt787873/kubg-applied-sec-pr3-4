import argparse
import getpass
import json
import logging
import secrets
import statistics
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from lab_aes import b64, encode, replace_private, seal, un64, unseal

CURVES = {'p256': ec.SECP256R1, 'p384': ec.SECP384R1}
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def generate(kind):
    if kind in CURVES:
        return ec.generate_private_key(CURVES[kind]())
    return rsa.generate_private_key(public_exponent=65537, key_size=int(kind))


def sign(key, data):
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, PSS, hashes.SHA256())
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    raise ValueError('Unsupported signing key')


def verify(key, signature, data):
    if isinstance(key, rsa.RSAPublicKey):
        key.verify(signature, data, PSS, hashes.SHA256())
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    else:
        raise ValueError('Unsupported verification key')


def hybrid_seal(key, data):
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError('RSA public key of at least 2048 bits required')
    aes = secrets.token_bytes(32)
    return encode({'wrapped': b64(key.encrypt(aes, OAEP)), 'payload': b64(seal(aes, 'hybrid', 'gcm', data))})


def hybrid_open(key, data):
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ValueError('RSA private key of at least 2048 bits required')
    record = json.loads(data)
    aes = key.decrypt(un64(record['wrapped']), OAEP)
    return unseal(lambda _: aes, un64(record['payload']))


def benchmark():
    result = []
    for kind in ('2048', '3072', 'p256', 'p384'):
        start = time.perf_counter()
        key = generate(kind)
        keygen = (time.perf_counter() - start) * 1000
        public = key.public_key()
        for size in (1024, 131072, 1048576):
            data = secrets.token_bytes(size)
            elapsed = []
            for _ in range(7):
                start = time.perf_counter()
                verify(public, sign(key, data), data)
                elapsed.append((time.perf_counter() - start) * 1000)
            result.append({'key': kind, 'bytes': size, 'keygen_ms': round(keygen, 3),
                           'sign_verify_ms': round(statistics.median(elapsed), 3)})
    return result


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='command', required=True)
    gen = commands.add_parser('generate')
    gen.add_argument('kind', choices=('2048', '3072', *CURVES))
    gen.add_argument('private', type=Path)
    gen.add_argument('public', type=Path)
    for name in ('sign', 'verify', 'seal', 'open', 'rsa-seal', 'rsa-open'):
        cmd = commands.add_parser(name)
        for field in ('key', 'data', 'result'):
            cmd.add_argument(field, type=Path)
    commands.add_parser('bench')
    args = parser.parse_args()
    logging.basicConfig(filename='events.log', level=logging.INFO, format='%(asctime)s %(message)s')
    start = time.perf_counter()
    try:
        command = args.command
        if command == 'bench':
            print(json.dumps(benchmark(), indent=2))
        elif command == 'generate':
            if args.private.resolve() == args.public.resolve():
                raise ValueError('Key paths must be distinct')
            password = getpass.getpass('Пароль приватного ключа: ').encode()
            if len(password) < 12:
                raise ValueError('Use a password of at least 12 bytes')
            key = generate(args.kind)
            replace_private(args.private, key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password)))
            replace_private(args.public, key.public_key().public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo))
        else:
            raw = args.key.read_bytes()
            if command in ('sign', 'open', 'rsa-open'):
                key = serialization.load_pem_private_key(raw, getpass.getpass('Пароль: ').encode())
            else:
                key = serialization.load_pem_public_key(raw)
            data = args.data.read_bytes()
            if command == 'verify':
                verify(key, args.result.read_bytes(), data)
                print('Підпис дійсний')
            else:
                if args.result.resolve() in (args.data.resolve(), args.key.resolve()):
                    raise ValueError('Output must differ from input and key')
                if command == 'rsa-seal':
                    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
                        raise ValueError('RSA public key of at least 2048 bits required')
                    result = key.encrypt(data, OAEP)
                elif command == 'rsa-open':
                    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
                        raise ValueError('RSA private key of at least 2048 bits required')
                    result = key.decrypt(data, OAEP)
                else:
                    result = {'sign': sign, 'seal': hybrid_seal, 'open': hybrid_open}[command](key, data)
                replace_private(args.result, result)
                print(f'{command}: {key.key_size} bits, {(time.perf_counter() - start) * 1000:.3f} ms')
    except Exception as exc:
        logging.warning('action=%s result=fail ms=%.3f kind=%s', args.command,
                        (time.perf_counter() - start) * 1000, type(exc).__name__)
        parser.exit(1, f'Помилка: {type(exc).__name__}\n')
    logging.info('action=%s result=ok ms=%.3f', args.command, (time.perf_counter() - start) * 1000)


if __name__ == '__main__':
    main()
