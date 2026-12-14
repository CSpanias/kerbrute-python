"""Kerberos client for the Kerbrute port, licensed under Apache-2.0."""

import datetime
import secrets
import socket
import struct
from dataclasses import dataclass

import dns.exception
import dns.resolver
from impacket.krb5 import constants
from impacket.krb5.asn1 import (
    AS_REP,
    AS_REQ,
    ETYPE_INFO,
    ETYPE_INFO2,
    EncASRepPart,
    EncryptedData,
    KRB_ERROR,
    METHOD_DATA,
    PA_ENC_TS_ENC,
    seq_set,
    seq_set_iter,
)
from impacket.krb5.crypto import InvalidChecksum, _enctype_table
from impacket.krb5.types import KerberosTime, Principal
from pyasn1.codec.der import decoder, encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type.univ import noValue


class KerberosFailure(Exception):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Result:
    valid: bool
    warning: str | None = None
    asrep_hash: str | None = None


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int


def parse_controller(value: str) -> Endpoint:
    if value.startswith("["):
        host, separator, rest = value[1:].partition("]")
        if not separator or not host or (rest and not rest.startswith(":")):
            raise ValueError("invalid domain controller address")
        port = rest[1:] if rest else "88"
    elif value.count(":") == 1:
        host, port = value.rsplit(":", 1)
    else:
        host, port = value, "88"
    if not host or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("invalid domain controller address or port")
    return Endpoint(host, int(port))


def find_controllers(domain: str, controller: str | None) -> list[Endpoint]:
    if controller:
        return [parse_controller(controller)]
    try:
        records = dns.resolver.resolve(f"_kerberos._udp.{domain}", "SRV")
    except dns.exception.DNSException as error:
        raise KerberosFailure(
            f"could not discover a KDC for {domain}; specify --domain-controller: {error}"
        ) from error
    endpoints = [
        Endpoint(str(record.target).rstrip("."), record.port)
        for record in sorted(records, key=lambda record: record.priority)
        if str(record.target) != "."
    ]
    if not endpoints:
        raise KerberosFailure(f"no KDC found for {domain}; specify --domain-controller")
    return endpoints


def _read_exact(sock: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise OSError("KDC closed the connection before sending a complete response")
        data.extend(chunk)
    return bytes(data)


def _exchange(address: tuple, family: int, request: bytes, timeout: float, tcp: bool) -> bytes:
    kind = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    with socket.socket(family, kind) as sock:
        sock.settimeout(timeout)
        sock.connect(address)
        if tcp:
            sock.sendall(struct.pack("!I", len(request)) + request)
            length = struct.unpack("!I", _read_exact(sock, 4))[0]
            if not 0 < length <= 16 * 1024 * 1024:
                raise OSError(f"invalid KDC response length: {length}")
            return _read_exact(sock, length)
        sock.sendall(request)
        return sock.recv(65535)


def _decode(data: bytes):
    try:
        if data and data[0] == 0x7E:
            message, remaining = decoder.decode(data, asn1Spec=KRB_ERROR())
        elif data and data[0] == 0x6B:
            message, remaining = decoder.decode(data, asn1Spec=AS_REP())
        else:
            raise KerberosFailure("invalid Kerberos response type")
    except PyAsn1Error as error:
        raise KerberosFailure(f"invalid Kerberos response: {error}") from error
    if remaining:
        raise KerberosFailure("trailing bytes in Kerberos response")
    return message


def _error_code(message) -> int | None:
    if isinstance(message, KRB_ERROR):
        return int(message["error-code"])
    return None


class KerberosClient:
    def __init__(self, domain: str, endpoints: list[Endpoint], timeout: float, downgrade: bool):
        self.realm = domain.upper()
        self.timeout = timeout
        self.enctypes = [23] if downgrade else [18, 17, 23]
        self._addresses: list[tuple[int, tuple]] = []
        failures = []
        for endpoint in endpoints:
            try:
                addresses = socket.getaddrinfo(
                    endpoint.host, endpoint.port, type=socket.SOCK_DGRAM
                )
            except OSError as error:
                failures.append(f"{endpoint.host}: {error}")
                continue
            self._addresses.extend((item[0], item[4]) for item in addresses)
        if not self._addresses:
            raise KerberosFailure("could not resolve any KDC: " + "; ".join(failures))

    def _send(self, request: bytes):
        errors = []
        for family, address in self._addresses:
            try:
                try:
                    data = _exchange(address, family, request, self.timeout, False)
                except OSError as udp_error:
                    try:
                        data = _exchange(address, family, request, self.timeout, True)
                    except OSError as tcp_error:
                        raise OSError(f"UDP: {udp_error}; TCP: {tcp_error}") from tcp_error
                response = _decode(data)
                if _error_code(response) == constants.ErrorCodes.KRB_ERR_RESPONSE_TOO_BIG.value:
                    response = _decode(_exchange(address, family, request, self.timeout, True))
                return response
            except OSError as error:
                errors.append(f"{address}: {error}")
        raise KerberosFailure("cannot contact KDC: " + "; ".join(errors))

    def _request(self, username: str, enctypes: list[int], timestamp: bytes | None = None):
        request = AS_REQ()
        request["pvno"] = 5
        request["msg-type"] = constants.ApplicationTagNumbers.AS_REQ.value
        if timestamp is not None:
            request["padata"] = noValue
            request["padata"][0] = noValue
            request["padata"][0]["padata-type"] = (
                constants.PreAuthenticationDataTypes.PA_ENC_TIMESTAMP.value
            )
            request["padata"][0]["padata-value"] = timestamp
        body = seq_set(request, "req-body")
        body["kdc-options"] = constants.encodeFlags(
            [constants.KDCOptions.forwardable.value, constants.KDCOptions.renewable.value]
        )
        client = Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
        server = Principal(
            f"krbtgt/{self.realm}", type=constants.PrincipalNameType.NT_SRV_INST.value
        )
        seq_set(body, "cname", client.components_to_asn1)
        seq_set(body, "sname", server.components_to_asn1)
        body["realm"] = self.realm
        until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
        body["till"] = KerberosTime.to_asn1(until)
        body["rtime"] = KerberosTime.to_asn1(until)
        nonce = secrets.randbits(31)
        body["nonce"] = nonce
        seq_set_iter(body, "etype", enctypes)
        return self._send(encoder.encode(request)), nonce

    def _raise_error(self, message) -> None:
        code = _error_code(message)
        if code is not None:
            try:
                description = constants.ErrorCodes(code).name
            except ValueError:
                description = f"Kerberos error {code}"
            raise KerberosFailure(description, code)

    @staticmethod
    def _hash(message) -> str:
        username = "/".join(str(part) for part in message["cname"]["name-string"])
        realm = str(message["crealm"])
        ciphertext = message["enc-part"]["cipher"].asOctets()
        enctype = int(message["enc-part"]["etype"])
        if enctype == 23 and len(ciphertext) > 16:
            return (
                f"$krb5asrep$23${username}@{realm}:"
                f"{ciphertext[:16].hex()}${ciphertext[16:].hex()}"
            )
        if enctype in (17, 18) and len(ciphertext) > 12:
            return (
                f"$krb5asrep${enctype}${username}${realm}$"
                f"{ciphertext[-12:].hex()}${ciphertext[:-12].hex()}"
            )
        raise KerberosFailure(f"unsupported or invalid AS-REP encryption type: {enctype}")

    def enumerate(self, username: str) -> Result:
        response, _ = self._request(username, self.enctypes)
        code = _error_code(response)
        if code == constants.ErrorCodes.KDC_ERR_PREAUTH_REQUIRED.value:
            return Result(True)
        if code == constants.ErrorCodes.KDC_ERR_C_PRINCIPAL_UNKNOWN.value:
            return Result(False)
        self._raise_error(response)
        return Result(True, asrep_hash=self._hash(response))

    def login(self, username: str, password: str) -> Result:
        response, nonce = self._request(username, self.enctypes)
        code = _error_code(response)
        if code == constants.ErrorCodes.KDC_ERR_C_PRINCIPAL_UNKNOWN.value:
            return Result(False)
        preauthenticated = code == constants.ErrorCodes.KDC_ERR_PREAUTH_REQUIRED.value
        if preauthenticated:
            parameters = self._key_parameters(response, username)
            enctype = next((value for value in self.enctypes if value in parameters), None)
            if enctype is None:
                raise KerberosFailure("KDC did not offer a supported encryption type")
            cipher = _enctype_table[enctype]
            salt, params = parameters[enctype]
            key = cipher.string_to_key(password, salt, params)
            now = datetime.datetime.now(datetime.timezone.utc)
            stamp = PA_ENC_TS_ENC()
            stamp["patimestamp"] = KerberosTime.to_asn1(now)
            stamp["pausec"] = now.microsecond
            encrypted = EncryptedData()
            encrypted["etype"] = enctype
            encrypted["cipher"] = cipher.encrypt(key, 1, encoder.encode(stamp), None)
            response, nonce = self._request(username, [enctype], encoder.encode(encrypted))
            code = _error_code(response)
            if code == constants.ErrorCodes.KDC_ERR_PREAUTH_FAILED.value:
                return Result(False)
            if code == constants.ErrorCodes.KDC_ERR_KEY_EXPIRED.value:
                return Result(True, warning="User's password has expired")
            if code == constants.ErrorCodes.KRB_AP_ERR_SKEW.value:
                return Result(True, warning="Clock skew is too great")
            self._raise_error(response)
        else:
            self._raise_error(response)
            enctype = int(response["enc-part"]["etype"])
            if enctype not in self.enctypes:
                raise KerberosFailure(f"KDC selected an unsupported encryption type: {enctype}")
            cipher = _enctype_table[enctype]
            principal_name = "".join(str(part) for part in response["cname"]["name-string"])
            salt = (str(response["crealm"]) + principal_name).encode("utf-8")
            key = cipher.string_to_key(password, salt, None)
        if int(response["enc-part"]["etype"]) != enctype:
            raise KerberosFailure("KDC returned an unexpected encryption type")
        try:
            plaintext = cipher.decrypt(key, 3, response["enc-part"]["cipher"].asOctets())
        except InvalidChecksum as error:
            if preauthenticated:
                raise KerberosFailure("KDC returned an invalid encrypted AS-REP") from error
            if enctype in (17, 18):
                return Result(
                    False,
                    warning="password could not be verified using the default AES salt",
                )
            return Result(False)
        try:
            ticket, remaining = decoder.decode(plaintext, asn1Spec=EncASRepPart())
            if remaining or int(ticket["nonce"]) != nonce:
                raise KerberosFailure("KDC response nonce does not match the request")
        except PyAsn1Error as error:
            raise KerberosFailure(f"invalid encrypted AS-REP: {error}") from error
        return Result(True)

    def _key_parameters(self, response, username: str) -> dict[int, tuple[bytes, bytes | None]]:
        try:
            methods, remaining = decoder.decode(response["e-data"].asOctets(), asn1Spec=METHOD_DATA())
            if remaining:
                raise KerberosFailure("trailing bytes in KDC encryption data")
            parameters = {}
            priorities = {}
            for method in methods:
                kind = int(method["padata-type"])
                if kind == constants.PreAuthenticationDataTypes.PA_ETYPE_INFO2.value:
                    spec = ETYPE_INFO2()
                    priority = 2
                elif kind == constants.PreAuthenticationDataTypes.PA_ETYPE_INFO.value:
                    spec = ETYPE_INFO()
                    priority = 1
                else:
                    continue
                entries, remaining = decoder.decode(method["padata-value"].asOctets(), asn1Spec=spec)
                if remaining:
                    raise KerberosFailure("trailing bytes in KDC encryption data")
                for entry in entries:
                    enctype = int(entry["etype"])
                    salt = entry["salt"]
                    if priority >= priorities.get(enctype, 0):
                        salt_value = (
                            salt.asOctets() if salt.hasValue()
                            else (self.realm + username).encode("utf-8")
                        )
                        params = None
                        if priority == 2 and entry["s2kparams"].hasValue():
                            params = entry["s2kparams"].asOctets()
                            if enctype in (17, 18) and (
                                len(params) != 4 or not 1 <= int.from_bytes(params, "big") <= 1_000_000
                            ):
                                raise KerberosFailure("invalid or excessive AES string-to-key parameters")
                        parameters[enctype] = (salt_value, params)
                        priorities[enctype] = priority
            return parameters
        except PyAsn1Error as error:
            raise KerberosFailure(f"invalid KDC encryption data: {error}") from error
