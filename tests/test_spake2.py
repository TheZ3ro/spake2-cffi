"""Run from the top folder of the project, with the package installed:

    python -m unittest discover -v -s tests
"""
import copy
import hashlib
import os
import pickle
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from reference_spake2 import ReferenceSpake2

from spake2 import Spake2, Spake2_Alice, Spake2_Bob, Spake2Error

CLIENT = b'adb pair client'
SERVER = b'adb pair server'
PASSWORD = bytes([53, 57, 50, 55, 56, 49, 230, 61, 217, 89, 101, 28, 33, 22, 0, 243, 182, 86, 29, 11, 157, 144, 175, 9, 208, 164, 164, 83, 238, 32, 89, 164, 128, 204, 124, 90, 148, 212, 212, 137, 51, 249, 255, 245, 254, 67, 49, 125, 82, 250, 123, 255, 143, 139, 196, 243, 72, 139, 128, 7, 51, 15, 236, 124, 126, 220, 145, 194, 14, 93])


# Known answers for CLIENT, SERVER and PASSWORD when the random bytes of Alice
# are 0, 1, ... 63 and the random bytes of Bob are 64, 65, ... 127.
KAT_ALICE_RANDOM = bytes(range(64))
KAT_BOB_RANDOM = bytes(range(64, 128))
KAT_ALICE_MSG = bytes.fromhex('8e2869ae2f9f59b3e644414a9129646cfd5ef614a18364261c22de4c9abeff81')
KAT_BOB_MSG = bytes.fromhex('1dd81aaefefad6a3d46a7e7b69d93cc8e882cc9c659956b193d68da5bb24e6e9')
KAT_KEY = bytes.fromhex('48fa9d9c0d80c3d18989facc8e62c6494e8ecec33a110445cd9408fdaeb4106a'
                        'fdbbb368f27a3e9d7475f59d27c7a31c5a9e5940a4b87b8357b5a0910de0639c')


def fixed_random_pair(alice_name, bob_name, password, alice_random, bob_random):
    """Run one exchange in which the "random" bytes are the given values."""
    with mock.patch('os.urandom', side_effect=[alice_random, bob_random]):
        alice = Spake2_Alice(alice_name, bob_name)
        bob = Spake2_Bob(bob_name, alice_name)
        amsg = alice.generate_msg(password)
        bmsg = bob.generate_msg(password)
    return amsg, bmsg, alice.process_msg(bmsg), bob.process_msg(amsg)


def pair(password_a=PASSWORD, password_b=PASSWORD):
    alice = Spake2_Alice(CLIENT, SERVER)
    bob = Spake2_Bob(SERVER, CLIENT)
    amsg = alice.generate_msg(password_a)
    bmsg = bob.generate_msg(password_b)
    return alice.process_msg(bmsg), bob.process_msg(amsg), amsg, bmsg


class Spake2Test(unittest.TestCase):
    def test_same_password_same_key(self):
        akey, bkey, amsg, bmsg = pair()
        self.assertEqual(akey, bkey)
        self.assertEqual((len(akey), len(amsg), len(bmsg)), (64, 32, 32))

    def test_known_answer(self):
        amsg, bmsg, akey, bkey = fixed_random_pair(
            CLIENT, SERVER, PASSWORD, KAT_ALICE_RANDOM, KAT_BOB_RANDOM)
        self.assertEqual(amsg, KAT_ALICE_MSG)
        self.assertEqual(bmsg, KAT_BOB_MSG)
        self.assertEqual(akey, KAT_KEY)
        self.assertEqual(bkey, KAT_KEY)

    def test_same_results_as_reference_implementation(self):
        for i in range(24):
            alice_random = hashlib.sha512(b'alice random %d' % i).digest()
            bob_random = hashlib.sha512(b'bob random %d' % i).digest()
            if i == 0:
                alice_random, bob_random = bytes(64), b'\xff' * 64
            # Passwords of many lengths, also longer than one SHA-512 block.
            password = (hashlib.sha512(b'password %d' % i).digest() * 4)[:i * 11]
            alice_name, bob_name = b'alice %d' % i, b'bob' * i

            amsg, bmsg, akey, bkey = fixed_random_pair(
                alice_name, bob_name, password, alice_random, bob_random)

            # The library adds a NUL byte to the names. The reference does not.
            ref_alice = ReferenceSpake2(True, alice_name + b'\0', bob_name + b'\0')
            ref_bob = ReferenceSpake2(False, bob_name + b'\0', alice_name + b'\0')
            self.assertEqual(amsg, ref_alice.generate_msg(password, alice_random))
            self.assertEqual(bmsg, ref_bob.generate_msg(password, bob_random))
            self.assertEqual(akey, ref_alice.process_msg(bmsg))
            self.assertEqual(bkey, ref_bob.process_msg(amsg))
            self.assertEqual(akey, bkey)

    def test_different_password_different_key(self):
        akey, bkey, _, _ = pair(b'123456', b'654321')
        self.assertNotEqual(akey, bkey)

    def test_password_as_list_of_integers(self):
        akey, bkey, _, _ = pair(list(PASSWORD), PASSWORD)
        self.assertEqual(akey, bkey)
        akey, bkey, _, _ = pair(tuple(PASSWORD), PASSWORD)
        self.assertEqual(akey, bkey)

    def test_empty_password(self):
        akey, bkey, _, _ = pair(b'', b'')
        self.assertEqual(akey, bkey)

    def test_messages_are_random_in_one_process(self):
        msgs = {Spake2_Alice(CLIENT, SERVER).generate_msg(PASSWORD) for _ in range(20)}
        self.assertEqual(len(msgs), 20)

    def test_messages_are_random_across_processes(self):
        code = ("from spake2 import Spake2_Alice;"
                "print(Spake2_Alice(b'a', b'b').generate_msg(b'pw').hex())")
        out = {subprocess.check_output([sys.executable, '-c', code]) for _ in range(3)}
        self.assertEqual(len(out), 3)

    def test_state_machine(self):
        alice = Spake2_Alice(CLIENT, SERVER)
        bob = Spake2_Bob(SERVER, CLIENT)
        with self.assertRaises(Spake2Error):
            alice.process_msg(bytes([1] + [0] * 31))
        alice.generate_msg(PASSWORD)
        with self.assertRaises(Spake2Error):
            alice.generate_msg(PASSWORD)
        alice.process_msg(bob.generate_msg(PASSWORD))
        with self.assertRaises(Spake2Error):
            alice.process_msg(bytes([1] + [0] * 31))

    def test_bad_messages(self):
        alice = Spake2_Alice(CLIENT, SERVER)
        alice.generate_msg(PASSWORD)
        # 0x02 followed by zeros is y = 2, which is not on the curve.
        for bad in (b'', bytes(31), bytes(33), bytes([2] + [0] * 31)):
            with self.assertRaises(Spake2Error):
                alice.process_msg(bad)

    def test_nothing_is_printed_on_bad_input(self):
        code = ("from spake2 import Spake2_Alice\n"
                "a = Spake2_Alice(b'a', b'b')\n"
                "for m in (bytes(32), bytes(5), bytes([2] + [0] * 31)):\n"
                "    try: a.process_msg(m)\n"
                "    except Exception: pass\n"
                "a.generate_msg(b'pw')\n"
                "for m in (bytes(5), bytes([2] + [0] * 31)):\n"
                "    try: a.process_msg(m)\n"
                "    except Exception: pass\n")
        self.assertEqual(subprocess.check_output([sys.executable, '-c', code]), b'')

    def test_argument_checks(self):
        with self.assertRaises(ValueError):
            Spake2(7, CLIENT, SERVER)
        with self.assertRaises(TypeError):
            Spake2_Alice('client', SERVER)
        alice = Spake2_Alice(CLIENT, SERVER)
        for bad in ('password', 5, None, ['a']):
            with self.assertRaises(TypeError):
                alice.generate_msg(bad)
        with self.assertRaises(ValueError):
            alice.generate_msg([1, 2, 300])
        alice.generate_msg(bytearray(b'pw'))
        with self.assertRaises(TypeError):
            alice.process_msg('x' * 32)

    def test_no_copy_no_pickle(self):
        alice = Spake2_Alice(CLIENT, SERVER)
        for func in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.assertRaises(TypeError):
                func(alice)


if __name__ == '__main__':
    unittest.main()
