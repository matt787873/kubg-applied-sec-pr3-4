import json
import unittest

from cryptography.exceptions import InvalidSignature

from asymmetric import generate, hybrid_open, hybrid_seal, sign, verify


class AsymmetricTests(unittest.TestCase):
    def test_signatures(self):
        for kind in ('2048', 'p256', 'p384'):
            with self.subTest(kind=kind):
                private = generate(kind)
                signature = sign(private, b'fixture')
                verify(private.public_key(), signature, b'fixture')
                with self.assertRaises(InvalidSignature):
                    verify(private.public_key(), signature, b'other fixture')

    def test_hybrid(self):
        private = generate('2048')
        box = hybrid_seal(private.public_key(), b'local sample')
        self.assertEqual(hybrid_open(private, box), b'local sample')
        with self.assertRaises(ValueError):
            hybrid_open(generate('2048'), box)
        changed = json.loads(box)
        changed['payload'] = 'AA=='
        with self.assertRaises(ValueError):
            hybrid_open(private, json.dumps(changed))
