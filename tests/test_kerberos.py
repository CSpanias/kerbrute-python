"""Local Kerberos protocol tests; no domain controller is contacted."""

import datetime
import socket
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

import dns.resolver
from impacket.krb5 import constants
from impacket.krb5.asn1 import (
    AS_REP,
    AS_REQ,
    ETYPE_INFO2,
    EncASRepPart,
    EncryptedData,
    KRB_ERROR,
    METHOD_DATA,
    PA_ENC_TS_ENC,
    seq_set,
)
from impacket.krb5.crypto import InvalidChecksum, _enctype_table
from impacket.krb5.types import KerberosTime, Principal
from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

from kerbrute_python.kerberos import (
    Endpoint,
    KerberosClient,
    KerberosFailure,
    _exchange,
    _read_exact,
    find_controllers,
    parse_controller,
)

REALM = "EXAMPLE.TEST"
SALT = b"EXAMPLE.TESTalice"
PASSWORD = "correct-password"


def principal(value: str) -> Principal:
    return Principal(value, type=constants.PrincipalNameType.NT_PRINCIPAL.value)


def make_error(code: int, data: bytes | None = None) -> bytes:
    message = KRB_ERROR()
    message["pvno"] = 5
    message["msg-type"] = constants.ApplicationTagNumbers.KRB_ERROR.value
    message["stime"] = KerberosTime.to_asn1(datetime.datetime.now(datetime.timezone.utc))
    message["susec"] = 0
    message["error-code"] = code
    message["realm"] = REALM
    seq_set(message, "sname", principal(f"krbtgt/{REALM}").components_to_asn1)
    if data is not None:
        message["e-data"] = data
    return encoder.encode(message)


def make_methods(enctype: int, parameters: bytes | None = None) -> bytes:
    info = ETYPE_INFO2()
    info[0] = noValue
    info[0]["etype"] = enctype
    if enctype != 23:
        info[0]["salt"] = SALT.decode()
    if parameters is not None:
        info[0]["s2kparams"] = parameters
    methods = METHOD_DATA()
    methods[0] = noValue
    methods[0]["padata-type"] = constants.PreAuthenticationDataTypes.PA_ETYPE_INFO2.value
    methods[0]["padata-value"] = encoder.encode(info)
    return encoder.encode(methods)


def make_reply(request, key, username: str = "alice", *, wrong_nonce: bool = False) -> bytes:
    now = datetime.datetime.now(datetime.timezone.utc)
    encrypted = EncASRepPart()
    encrypted["key"]["keytype"] = key.enctype
    encrypted["key"]["keyvalue"] = b"x" * 16
    encrypted["last-req"] = noValue
    encrypted["nonce"] = int(request["req-body"]["nonce"]) + int(wrong_nonce)
    encrypted["flags"] = constants.encodeFlags([])
    encrypted["authtime"] = KerberosTime.to_asn1(now)
    encrypted["endtime"] = KerberosTime.to_asn1(now + datetime.timedelta(hours=1))
    encrypted["srealm"] = REALM
    seq_set(encrypted, "sname", principal(f"krbtgt/{REALM}").components_to_asn1)

    response = AS_REP()
    response["pvno"] = 5
    response["msg-type"] = constants.ApplicationTagNumbers.AS_REP.value
    response["crealm"] = REALM
    seq_set(response, "cname", principal(username).components_to_asn1)
    ticket = response["ticket"]
    ticket["tkt-vno"] = 5
    ticket["realm"] = REALM
    seq_set(ticket, "sname", principal(f"krbtgt/{REALM}").components_to_asn1)
    ticket["enc-part"]["etype"] = 23
    ticket["enc-part"]["cipher"] = b"ticket"
    response["enc-part"]["etype"] = key.enctype
    response["enc-part"]["cipher"] = _enctype_table[key.enctype].encrypt(
        key, 3, encoder.encode(encrypted), None
    )
    return encoder.encode(response)


class MockKDC:
    def __init__(self, enctype: int = 23, parameters: bytes | None = None) -> None:
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(0.1)
        self.endpoint = Endpoint("127.0.0.1", self.socket.getsockname()[1])
        self.stop = threading.Event()
        self.error = None
        self.requests = 0
        self.request_times = []
        self.wrong_nonce = False
        self.enctype = enctype
        self.parameters = parameters
        self.auth_error = None
        self.password = PASSWORD
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(2)
        self.socket.close()
        if self.error:
            raise self.error

    def _serve(self) -> None:
        while not self.stop.is_set():
            try:
                data, peer = self.socket.recvfrom(65535)
            except socket.timeout:
                continue
            try:
                request = decoder.decode(data, asn1Spec=AS_REQ())[0]
                self.requests += 1
                self.request_times.append(time.monotonic())
                name = str(request["req-body"]["cname"]["name-string"][0]).lower()
                if name == "locked":
                    reply = make_error(constants.ErrorCodes.KDC_ERR_CLIENT_REVOKED.value)
                elif name not in ("alice", "nopa"):
                    reply = make_error(constants.ErrorCodes.KDC_ERR_C_PRINCIPAL_UNKNOWN.value)
                elif name == "nopa":
                    cipher = _enctype_table[self.enctype]
                    key = cipher.string_to_key(self.password, (REALM + name).encode(), None)
                    reply = make_reply(request, key, name)
                elif not request["padata"].hasValue():
                    reply = make_error(
                        constants.ErrorCodes.KDC_ERR_PREAUTH_REQUIRED.value,
                        make_methods(self.enctype, self.parameters),
                    )
                else:
                    encrypted = decoder.decode(
                        request["padata"][0]["padata-value"].asOctets(), asn1Spec=EncryptedData()
                    )[0]
                    cipher = _enctype_table[self.enctype]
                    key = cipher.string_to_key(self.password, SALT, self.parameters)
                    try:
                        stamp = cipher.decrypt(key, 1, encrypted["cipher"].asOctets())
                        decoder.decode(stamp, asn1Spec=PA_ENC_TS_ENC())
                    except InvalidChecksum:
                        reply = make_error(constants.ErrorCodes.KDC_ERR_PREAUTH_FAILED.value)
                    else:
                        if self.auth_error is not None:
                            reply = make_error(self.auth_error)
                        else:
                            reply = make_reply(request, key, wrong_nonce=self.wrong_nonce)
                self.socket.sendto(reply, peer)
            except Exception as error:
                self.error = error
                return


class KerberosTests(unittest.TestCase):
    def test_controller_parsing(self) -> None:
        self.assertEqual(parse_controller("example.test:123"), Endpoint("example.test", 123))
        self.assertEqual(parse_controller("[::1]:88"), Endpoint("::1", 88))
        for value in ("host:", "[::1", "host:0", "host:99999"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_controller(value)

    def test_srv_discovery_and_failure(self) -> None:
        records = [
            SimpleNamespace(target="backup.example.test.", port=89, priority=10),
            SimpleNamespace(target="primary.example.test.", port=88, priority=0),
        ]
        with patch("kerbrute_python.kerberos.dns.resolver.resolve", return_value=records):
            self.assertEqual(
                find_controllers("example.test", None),
                [Endpoint("primary.example.test", 88), Endpoint("backup.example.test", 89)],
            )
        with patch("kerbrute_python.kerberos.dns.resolver.resolve", side_effect=dns.resolver.NXDOMAIN):
            with self.assertRaisesRegex(KerberosFailure, "specify --domain-controller"):
                find_controllers("example.test", None)

    def test_enumeration_and_authentication_over_udp(self) -> None:
        with MockKDC() as server:
            client = KerberosClient(REALM, [server.endpoint], 1, False)
            self.assertTrue(client.enumerate("alice").valid)
            self.assertFalse(client.enumerate("missing").valid)
            self.assertFalse(client.login("alice", "wrong").valid)
            self.assertTrue(client.login("alice", PASSWORD).valid)
            with self.assertRaises(KerberosFailure) as error:
                client.enumerate("locked")
            self.assertEqual(error.exception.code, constants.ErrorCodes.KDC_ERR_CLIENT_REVOKED.value)
            server.wrong_nonce = True
            with self.assertRaisesRegex(KerberosFailure, "nonce"):
                client.login("alice", PASSWORD)

    def test_aes_authentication_and_hash_output(self) -> None:
        with MockKDC(18) as server:
            client = KerberosClient(REALM, [server.endpoint], 10, False)
            self.assertFalse(client.login("alice", "wrong").valid)
            self.assertTrue(client.login("alice", PASSWORD).valid)
            self.assertTrue(client.login("nopa", PASSWORD).valid)
            self.assertTrue(client.login("NOPA", PASSWORD).valid)
            wrong_password = client.login("nopa", "wrong")
            self.assertFalse(wrong_password.valid)
            self.assertIn("could not be verified", wrong_password.warning)
            self.assertTrue(client.enumerate("nopa").asrep_hash.startswith(
                "$krb5asrep$18$nopa$EXAMPLE.TEST$"
            ))

    def test_aes_nondefault_string_to_key_parameters(self) -> None:
        with MockKDC(18, (5000).to_bytes(4, "big")) as server:
            client = KerberosClient(REALM, [server.endpoint], 10, False)
            self.assertTrue(client.login("alice", PASSWORD).valid)

    def test_excessive_string_to_key_parameters_are_rejected(self) -> None:
        with MockKDC(18, (1_000_001).to_bytes(4, "big")) as server:
            client = KerberosClient(REALM, [server.endpoint], 1, False)
            with self.assertRaisesRegex(KerberosFailure, "string-to-key"):
                client.login("alice", PASSWORD)

    def test_rc4_hash_and_expired_password(self) -> None:
        with MockKDC() as server:
            client = KerberosClient(REALM, [server.endpoint], 1, True)
            self.assertTrue(client.enumerate("nopa").asrep_hash.startswith(
                "$krb5asrep$23$nopa@EXAMPLE.TEST:"
            ))
            server.auth_error = constants.ErrorCodes.KDC_ERR_KEY_EXPIRED.value
            result = client.login("alice", PASSWORD)
            self.assertTrue(result.valid)
            self.assertIn("expired", result.warning)

    def test_response_too_big_retries_with_tcp(self) -> None:
        client = KerberosClient(REALM, [Endpoint("127.0.0.1", 88)], 1, False)
        responses = [
            make_error(constants.ErrorCodes.KRB_ERR_RESPONSE_TOO_BIG.value),
            make_error(constants.ErrorCodes.KDC_ERR_C_PRINCIPAL_UNKNOWN.value),
        ]
        with patch("kerbrute_python.kerberos._exchange", side_effect=responses) as exchange:
            self.assertFalse(client.enumerate("missing").valid)
        self.assertFalse(exchange.call_args_list[0].args[-1])
        self.assertTrue(exchange.call_args_list[1].args[-1])

    def test_udp_timeout_retries_with_tcp(self) -> None:
        client = KerberosClient(REALM, [Endpoint("127.0.0.1", 88)], 1, False)
        with patch(
            "kerbrute_python.kerberos._exchange",
            side_effect=[
                TimeoutError("UDP timed out"),
                make_error(constants.ErrorCodes.KDC_ERR_C_PRINCIPAL_UNKNOWN.value),
            ],
        ) as exchange:
            self.assertFalse(client.enumerate("missing").valid)
        self.assertFalse(exchange.call_args_list[0].args[-1])
        self.assertTrue(exchange.call_args_list[1].args[-1])

    def test_tcp_receives_fragmented_response(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(2)

            def serve() -> None:
                with listener.accept()[0] as connection:
                    connection.settimeout(2)
                    self.assertEqual(_read_exact(connection, 7), b"\x00\x00\x00\x03req")
                    for part in (b"\x00\x00", b"\x00\x05", b"he", b"llo"):
                        connection.sendall(part)

            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(serve)
                self.assertEqual(
                    _exchange(listener.getsockname(), socket.AF_INET, b"req", 1, True),
                    b"hello",
                )
                future.result(timeout=2)


if __name__ == "__main__":
    unittest.main()
