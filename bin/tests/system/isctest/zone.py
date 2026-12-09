# Copyright (C) Internet Systems Consortium, Inc. ("ISC")
#
# SPDX-License-Identifier: MPL-2.0
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, you can obtain one at https://mozilla.org/MPL/2.0/.
#
# See the COPYRIGHT file distributed with this work for additional
# information regarding copyright ownership.

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Self, TypeAlias

import base64
import shutil

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from dns.dnssectypes import NSEC3Hash
from dns.rdtypes.ANY.NSEC3 import NSEC3, OPTOUT
from dns.rdtypes.dnskeybase import Flag
from dns.rdtypes.util import Bitmap

import dns.dnssec
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.zone
import dns.zonefile

from .algorithms import (
    ALL_ALGORITHMS_BY_NUM,
    ECDSAP256SHA256,
    ECDSAP384SHA384,
    ED448,
    ED25519,
    Algorithm,
)
from .log import debug
from .run import EnvCmd
from .template import NS1, Nameserver, TemplateEngine, TrustAnchor

KEYDIR = "keys"
DNSKEY_TTL = 3600

PrivateKey: TypeAlias = (
    ec.EllipticCurvePrivateKey
    | ed25519.Ed25519PrivateKey
    | ed448.Ed448PrivateKey
    | rsa.RSAPrivateKey
)


class ZoneKey(ABC):
    """
    Abstract base for a DNSSEC key attached to a Zone.

    Two concrete implementations exist:
      FileZoneKey    — reads a dnssec-keygen-managed key file pair.
      PythonZoneKey  — holds a Python-native (private_key, dnskey_rdata) pair
                       required for dnspython-based operations and signing.

    The interface covers the zone-infrastructure subset: trust anchor
    generation and DS propagation to parent zones.
    """

    @property
    @abstractmethod
    def dnskey(self) -> dns.rrset.RRset:
        """
        The DNSKEY RRset for this key (single-record, with TTL).
        """

    @property
    @abstractmethod
    def private_key(self) -> PrivateKey:
        """
        The dnspython private-key object, for use with dns.dnssec signing.
        """

    def is_ksk(self) -> bool:
        return bool(self.dnskey[0].flags & int(Flag.SEP))

    @abstractmethod
    def write_dsset(
        self,
        target_dir: Path | str,
        dsdigest: dns.dnssec.DSDigest = dns.dnssec.DSDigest.SHA256,
    ) -> None:
        """
        Write or copy dsset-{zone}. into target_dir.

        For FileZoneKey: copies the dsset file produced by dnssec-signzone.
        For PythonZoneKey: derives the DS from the in-memory key and writes it.
        """

    def into_ta(
        self,
        ta_type: str = "static-ds",
        dsdigest: dns.dnssec.DSDigest = dns.dnssec.DSDigest.SHA256,
    ) -> TrustAnchor:
        """
        Build a named.conf trust-anchor stanza from this key.

        ta_type must be one of: static-ds, initial-ds, static-key, initial-key.
        Implemented once here; both subclasses inherit it via self.dnskey.
        """
        dnskey = self.dnskey
        # named on this branch only takes trust anchors as keys.
        ta_type = {"static-ds": "static-key", "initial-ds": "initial-key"}.get(
            ta_type, ta_type
        )
        if ta_type in ["static-ds", "initial-ds"]:
            ds = dns.dnssec.make_ds(dnskey.name, dnskey[0], dsdigest)
            parts = str(ds).split()
            contents = " ".join(parts[:3]) + f' "{parts[3]}"'
        elif ta_type in ["static-key", "initial-key"]:
            parts = str(dnskey).split()
            contents = " ".join(parts[4:7]) + f' "{"".join(parts[7:])}"'
        else:
            raise ValueError(f"invalid trust anchor type: {ta_type!r}")
        return TrustAnchor(str(dnskey.name), ta_type, contents)


class FileZoneKey(ZoneKey):
    """
    A ZoneKey backed by dnssec-keygen-managed key files.

    Reads key material directly from the .key/.private file pair.  Normally
    constructed via FileZoneKey.generate() (or Zone.add_keys());
    isctest.kasp.Key subclasses it to add KASP timing/state operations.
    """

    def __init__(
        self,
        name: str,
        keydir: str | Path | None = None,
        zone: Zone | None = None,
    ) -> None:
        self.name = name
        self.keydir = Path() if keydir is None else Path(keydir)
        self.path = str(self.keydir / name)
        self.privatefile = f"{self.path}.private"
        self.keyfile = f"{self.path}.key"
        self.tag = int(self.name[-5:])
        self.zone = zone

    @property
    def dnskey(self) -> dns.rrset.RRset:
        with open(self.keyfile, "r", encoding="utf-8") as file:
            rrsets = dns.zonefile.read_rrsets(
                file.read(),
                rdclass=None,  # read rdclass from the file
                default_ttl=DNSKEY_TTL,  # use this TTL if not present
            )
        assert len(rrsets) == 1, f"{self.keyfile} has multiple RRsets"
        dnskey_rr = rrsets[0]
        assert len(dnskey_rr) == 1, f"{self.keyfile} has multiple RRs"
        assert (
            dnskey_rr.rdtype == dns.rdatatype.DNSKEY
        ), f"DNSKEY not found in {self.keyfile}"
        return dnskey_rr

    @property
    def private_key(self) -> PrivateKey:
        """
        Read the .private file and build the corresponding cryptography
        private-key object, dispatching on the DNSKEY algorithm.

        Supports the RSA, ECDSA and EdDSA families; other algorithms raise
        NotImplementedError.
        """
        alg = ALL_ALGORITHMS_BY_NUM[self.dnskey[0].algorithm]

        fields = {}
        with open(self.privatefile, "r", encoding="utf-8") as file:
            for line in file:
                name, sep, value = line.partition(":")
                if sep:
                    fields[name.strip()] = value.strip()

        def field(name: str) -> bytes:
            return base64.b64decode(fields[name])

        if "Modulus" in fields:  # RSA family, including the private-OID variants
            public = rsa.RSAPublicNumbers(
                int.from_bytes(field("PublicExponent"), "big"),
                int.from_bytes(field("Modulus"), "big"),
            )
            return rsa.RSAPrivateNumbers(
                p=int.from_bytes(field("Prime1"), "big"),
                q=int.from_bytes(field("Prime2"), "big"),
                d=int.from_bytes(field("PrivateExponent"), "big"),
                dmp1=int.from_bytes(field("Exponent1"), "big"),
                dmq1=int.from_bytes(field("Exponent2"), "big"),
                iqmp=int.from_bytes(field("Coefficient"), "big"),
                public_numbers=public,
            ).private_key()

        secret = field("PrivateKey")
        if alg == ECDSAP256SHA256:
            return ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1())
        if alg == ECDSAP384SHA384:
            return ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP384R1())
        if alg == ED25519:
            return ed25519.Ed25519PrivateKey.from_private_bytes(secret)
        if alg == ED448:
            return ed448.Ed448PrivateKey.from_private_bytes(secret)
        raise NotImplementedError(f"dnskey algorithm {alg.name} not implemented")

    def write_dsset(
        self,
        target_dir: Path | str,
        dsdigest: dns.dnssec.DSDigest = dns.dnssec.DSDigest.SHA256,
    ) -> None:
        """
        Copy the dnssec-signzone-produced dsset-{zone}. into target_dir.

        dsdigest is accepted for interface compatibility but ignored: the dsset
        file is produced by dnssec-signzone (SHA-256). This copy overwrites any
        existing dsset file, so a zone must not mix FileZoneKey and
        PythonZoneKey KSKs (PythonZoneKey appends to the same file);
        Zone.copy_dssets enforces this.
        """
        assert self.zone is not None, "write_dsset requires a zone-attached key"
        src = self.zone.directory / f"dsset-{self.zone.name}."
        dst = Path(target_dir) / src.name
        if src.resolve() == dst.resolve():
            debug(f"{self.zone.name}: dsset already in {target_dir}")
            return
        shutil.copy(src, dst)
        debug(f"{self.zone.name}: dsset copied to {target_dir}")

    @staticmethod
    def generate(
        zone: Zone,
        params: str = "",
        alg: Algorithm | None = None,
    ) -> FileZoneKey:
        """
        Generate a DNSSEC key via dnssec-keygen for zone and return it.

        Runs dnssec-keygen in zone.directory/keys/, stores the key there, and
        returns the resulting FileZoneKey.  Pass params="-f KSK" to generate a
        Key Signing Key; omit it (or pass "") for a Zone Signing Key.
        """
        debug(f"{zone.name}: generating key using dnssec-keygen")
        keydir = zone.directory / KEYDIR
        keydir.mkdir(exist_ok=True)
        if alg is None:
            alg = Algorithm.default()
        keygen = EnvCmd(
            "KEYGEN", f"-q -a {alg.number} -b {alg.bits} -K {KEYDIR} -L {DNSKEY_TTL}"
        )
        key_name = keygen(f"{params} {zone.name}", cwd=zone.directory).out.strip()
        return FileZoneKey(key_name, keydir=keydir, zone=zone)


class PythonZoneKey(ZoneKey):
    """
    A ZoneKey holding a Python-native keypair.

    Construct via PythonZoneKey.generate() to create fresh key
    material, or instantiate directly when you already have a private key and
    dnskey rdata (e.g. when loading a saved PEM).

    Attach to a Zone via zone.keys = [key] so that Zone.copy_dssets() can
    generate the dsset-* file for the parent zone and Zone.trust_anchors() can
    produce the correct trust anchor stanzas.

    Zone.sign() raises TypeError if self.keys contains a PythonZoneKey,
    because dnssec-signzone cannot use in-memory keys.  Sign the zone
    with dns.dnssec.sign_zone() directly instead.

    The raw private key object is available as .private_key for callers that
    need it (e.g. to write a PEM file for a custom authoritative server).
    Use write_private_key_pem() as a convenience for the common case.
    """

    def __init__(
        self,
        zone: Zone,
        private_key,
        dnskey_rdata,
        ttl: int = DNSKEY_TTL,
    ) -> None:
        self.zone = zone
        self._private_key = private_key
        self._dnskey_rdata = dnskey_rdata
        self.ttl = ttl

    @property
    def private_key(self) -> PrivateKey:
        return self._private_key

    @property
    def dnskey(self) -> dns.rrset.RRset:
        rrset = dns.rrset.RRset(
            self.zone.dname, dns.rdataclass.IN, dns.rdatatype.DNSKEY
        )
        rrset.update_ttl(self.ttl)
        rrset.add(self._dnskey_rdata)
        return rrset

    def write_dsset(
        self,
        target_dir: Path | str,
        dsdigest: dns.dnssec.DSDigest = dns.dnssec.DSDigest.SHA256,
    ) -> None:
        target = Path(target_dir)
        target.mkdir(parents=True, exist_ok=True)
        ds = dns.dnssec.make_ds(self.zone.dname, self._dnskey_rdata, dsdigest)
        text = (
            f"{self.zone.name}. {self.ttl} IN DS"
            f" {ds.key_tag} {ds.algorithm} {ds.digest_type}"
            f" {ds.digest.hex().upper()}\n"
        )
        with (target / f"dsset-{self.zone.name}.").open("a") as f:
            f.write(text)

    def write_private_key_pem(self, path: Path | str) -> None:
        """
        Write the private key to path in PKCS8 PEM format (no encryption).
        """
        Path(path).write_bytes(
            self.private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    @staticmethod
    def generate(
        zone: Zone,
        flags: int = int(Flag.ZONE | Flag.SEP),
        alg: Algorithm | None = None,
        ttl: int = DNSKEY_TTL,
    ) -> PythonZoneKey:
        """
        Generate a Python-native DNSSEC keypair for the given algorithm.

        Unlike FileZoneKey.generate(), this does not invoke
        dnssec-keygen and produces no on-disk key files.  The returned
        PythonZoneKey is suitable for use with dns.dnssec.sign(),
        dns.dnssec.sign_zone(), and dns.dnssec.make_ds().

        The algorithm-to-key-type mapping is:
          ECDSAP256SHA256 -> EC P-256
          ECDSAP384SHA384 -> EC P-384
          ED25519         -> Ed25519
          ED448           -> Ed448
          RSASHA1/256/512 -> RSA (key size from alg.bits)

        Args:
            zone:  The Zone to generate the keypair for.
            flags: DNSKEY flags bitmask; defaults to ZONE|SEP (KSK).
            alg:   Algorithm to use; defaults to Algorithm.default().
            ttl:   TTL for the DNSKEY RRset (default DNSKEY_TTL).
        """
        if alg is None:
            alg = Algorithm.default()
        _generators: dict[str, Callable[[], PrivateKey]] = {
            "ECDSAP256SHA256": lambda: ec.generate_private_key(ec.SECP256R1()),
            "ECDSAP384SHA384": lambda: ec.generate_private_key(ec.SECP384R1()),
            "ED25519": ed25519.Ed25519PrivateKey.generate,
            "ED448": ed448.Ed448PrivateKey.generate,
            "RSASHA1": lambda: rsa.generate_private_key(65537, alg.bits),
            "RSASHA256": lambda: rsa.generate_private_key(65537, alg.bits),
            "RSASHA512": lambda: rsa.generate_private_key(65537, alg.bits),
        }
        gen = _generators.get(alg.name)
        if gen is None:
            raise ValueError(
                f"unsupported algorithm for Python-native key generation: {alg.name!r}"
            )
        private_key = gen()
        dnskey_rdata = dns.dnssec.make_dnskey(
            private_key.public_key(),
            dns.dnssec.Algorithm(alg.number),
            flags=flags,
        )
        return PythonZoneKey(zone, private_key, dnskey_rdata, ttl)


@dataclass(frozen=True)
class Nsec3Params:
    """
    The NSEC3 hash parameters of a zone, with the salt as hex text.
    """

    salt: str = ""
    iterations: int = 0
    optout: bool = False

    @classmethod
    def from_zone(cls, zone: dns.zone.Zone) -> Self:
        """
        The parameters a signed zone uses, read from its NSEC3PARAM record
        and, for opt-out, from the NSEC3 record of its apex.
        """
        assert zone.origin
        nsec3param = zone.get_rdataset(zone.origin, dns.rdatatype.NSEC3PARAM)
        assert nsec3param
        assert nsec3param[0].algorithm == NSEC3Hash.SHA1
        params = cls(salt=nsec3param[0].salt.hex(), iterations=nsec3param[0].iterations)
        apex_nsec3 = zone.get_rdataset(
            params.owner(zone.origin, origin=zone.origin), dns.rdatatype.NSEC3
        )
        assert apex_nsec3
        return replace(params, optout=bool(apex_nsec3[0].flags & OPTOUT))

    def signzone_args(self) -> str:
        """
        The dnssec-signzone options that sign a zone with these parameters.
        """
        args = f"-3 {self.salt or '-'} -H {self.iterations}"
        return f"{args} -A" if self.optout else args

    def hash(self, name: dns.name.Name | str, offset: int = 0) -> str:
        """
        The NSEC3 hash of name, as base32hex text.  A nonzero offset gives
        the hash that many steps after it in hash order, or before it when
        negative, wrapping around.
        """
        nsec3_hash = dns.dnssec.nsec3_hash(
            name, self.salt, self.iterations, NSEC3Hash.SHA1
        )
        if not offset:
            return nsec3_hash
        digest = base64.b32hexdecode(nsec3_hash)
        digest_value = int.from_bytes(digest)
        hash_space = 2 ** (8 * len(digest))
        shifted_value = (digest_value + offset) % hash_space
        shifted_digest = shifted_value.to_bytes(len(digest))
        return base64.b32hexencode(shifted_digest).decode()

    def owner(
        self, name: dns.name.Name | str, *, origin: dns.name.Name, offset: int = 0
    ) -> dns.name.Name:
        """
        The owner name of the NSEC3 record for name in the zone at origin:
        hash(name, offset) as a label below origin.
        """
        return dns.name.from_text(self.hash(name, offset), origin=origin)

    def rdata(
        self,
        *,
        next_name: dns.name.Name | str,
        types: Iterable[dns.rdatatype.RdataType],
        offset: int = 0,
        optout: bool = False,
    ) -> NSEC3:
        """
        The RDATA of an NSEC3 record with these parameters, whose next
        hashed owner name is hash(next_name, offset) and whose bitmap lists
        types.  optout sets the Opt-Out flag of the record.
        """
        return NSEC3(
            dns.rdataclass.IN,
            dns.rdatatype.NSEC3,
            NSEC3Hash.SHA1,
            OPTOUT if optout else 0,
            self.iterations,
            bytes.fromhex(self.salt),
            base64.b32hexdecode(self.hash(next_name, offset)),
            Bitmap.from_rdtypes(list(types)).windows,
        )


class Zone:
    """
    Zone providing zone file setup and signing operations.

    This is the operational counterpart to isctest.template.Zone, which is a
    plain data container for template rendering. Use isctest.template.zones()
    to convert a list of Zone instances into template data.

    The normal entrypoint is configure(), which runs the full setup once.
    The individual steps (copy_dssets, add_keys, render, sign) are public so
    that tests needing finer-grained control can drive them directly, but they
    are order-dependent and write to the same on-disk locations as configure().
    Pick one or the other for a given Zone: calling a step method and
    configure() on the same Zone leaves the zone directory in an inconsistent
    state.
    """

    def __init__(
        self,
        name: str | dns.name.Name,
        ns: Nameserver | None = None,
        signed: bool = False,
        subdir: str | None = "zones",
        filepath_unsigned: Path | str | None = None,
        filepath_signed: Path | str | None = None,
        zone_type: str = "primary",
        options: list[str] | None = None,
    ) -> None:
        self.dname: dns.name.Name = (
            dns.name.from_text(name) if isinstance(name, str) else name
        )
        raw = self.dname.to_text()
        self.name: str = raw if raw == "." else raw.rstrip(".")
        self.basename: str = "root" if self.dname == dns.name.root else self.name
        self.ns = ns
        self.signed = signed
        self.subdir = subdir
        self.type = zone_type
        self.options: list[str] = list(options or [])
        self._configured = False

        prefix = f"{subdir}/" if subdir else ""
        self.filepath_unsigned: Path = Path(
            filepath_unsigned or f"{prefix}{self.basename}.db"
        )
        self.filepath_signed: Path = Path(
            filepath_signed or f"{prefix}{self.basename}.db.signed"
        )

        self.delegations: list[Zone] = []
        self.keys: list[ZoneKey] = []

    @property
    def filepath(self) -> Path:
        """
        Actual zone file — filepath_signed if signed, filepath_unsigned otherwise.
        """
        return self.filepath_signed if self.signed else self.filepath_unsigned

    @property
    def directory(self) -> Path:
        """
        Directory the zone's files are rooted in, relative to the test directory.
        """
        return Path(self.ns.name) if self.ns else Path(".")

    @property
    def path_unsigned(self) -> Path:
        """
        Path of the unsigned zone file, relative to the test directory.
        """
        return self.directory / self.filepath_unsigned

    @property
    def path_signed(self) -> Path:
        """
        Path of the signed zone file, relative to the test directory.
        """
        return self.directory / self.filepath_signed

    def add_keys(self, ksk: bool = True, zsk: bool = True) -> None:
        """
        Generate KSK and/or ZSK via dnssec-keygen and append to self.keys.
        """
        if ksk:
            self.keys.append(FileZoneKey.generate(self, "-f KSK"))
        if zsk:
            self.keys.append(FileZoneKey.generate(self))

    def copy_dssets(self) -> None:
        """
        Write dsset-* files for each signed delegation into self.directory.
        """
        for zone in self.delegations:
            ksks = [k for k in zone.keys if k.is_ksk()]
            has_file = any(isinstance(k, FileZoneKey) for k in ksks)
            has_python = any(isinstance(k, PythonZoneKey) for k in ksks)
            if has_file and has_python:
                raise TypeError(
                    f"{zone.name}: cannot mix FileZoneKey and PythonZoneKey KSKs; "
                    "dsset writing is order-dependent (FileZoneKey overwrites, "
                    "PythonZoneKey appends)"
                )
            if ksks:
                for key in ksks:
                    key.write_dsset(self.directory)
            else:
                debug(f"{zone.name}: delegation is insecure (no KSK)")

    def render(self, template: str | None = None) -> None:
        """
        Render the unsigned zone file from a jinja2 template.
        """
        debug(f"{self.name}: rendering zone file")
        templates = TemplateEngine(".")
        output = self.path_unsigned
        output.parent.mkdir(exist_ok=True)

        if template is None:
            local = f"{output}.j2.manual"
            common = "_common/zones/template.db.j2.manual"
            template = local if Path(local).is_file() else common

        data = {
            "zone": self,
            "ns": self.ns,
            "delegations": self.delegations,
        }
        templates.render(str(output), data, template=template)

    def sign(self, params: str = "", nsec3: Nsec3Params | None = None) -> None:
        """
        Sign the rendered zone file via dnssec-signzone, with NSEC3 using the
        given parameters if nsec3 is set.

        Requires self.signed == True.  Raises TypeError if self.keys contains
        any PythonZoneKey — dnssec-signzone cannot use in-memory keys; use
        dns.dnssec.sign_zone() directly for Python-native signing.
        """
        assert self.signed, f"{self.name}: zone is not configured for signing"
        python_keys = [k for k in self.keys if isinstance(k, PythonZoneKey)]
        if python_keys:
            raise TypeError(
                f"{self.name}: Zone.sign() invokes dnssec-signzone which requires "
                "file-backed keys; use dns.dnssec.sign_zone() for Python-native keys"
            )
        debug(f"{self.name}: signing zone")
        if nsec3:
            params = f"{nsec3.signzone_args()} {params}".strip()
        signer = EnvCmd("SIGNER", f"-S -g -K {KEYDIR} {params}")
        signer(
            f"-P -x -O full -o {self.name}"
            f" -f {self.filepath_signed} {self.filepath_unsigned}",
            cwd=self.directory,
        )

    def configure(
        self,
        template: str | None = None,
        sign_params: str = "",
        csk: bool = False,
        nsec3: Nsec3Params | None = None,
    ) -> None:
        """
        Perform full zone setup: copy DS sets, generate keys, render, sign.

        With csk=True, a single SEP-flagged key is generated instead of the
        KSK+ZSK pair and the zone is signed with dnssec-signzone -z, making
        that key a CSK signing everything.

        With nsec3, the zone is signed with NSEC3 using those parameters
        instead of NSEC.

        This is the standard single-call entrypoint and may be called only once
        per Zone. Use the individual step methods directly only when a test
        needs finer-grained control, and do not mix them with configure() on the
        same Zone (see the class docstring).
        """
        assert not self._configured, f"{self.name}: configure() already called"
        assert (
            self.signed or not csk
        ), f"{self.name}: refusing to generate a CSK for an unsigned zone"
        assert (
            self.signed or not nsec3
        ), f"{self.name}: refusing NSEC3 parameters for an unsigned zone"
        self._configured = True
        self.copy_dssets()
        if self.signed:
            self.add_keys(ksk=True, zsk=not csk)
        self.render(template)
        if self.signed:
            if csk:
                sign_params = f"-z {sign_params}".strip()
            self.sign(sign_params, nsec3=nsec3)

    def trust_anchors(self, ta_type: str = "static-ds") -> list[TrustAnchor]:
        """
        Return a trust-anchor stanza for every KSK in zone.keys.
        """
        ksks = [k for k in self.keys if k.is_ksk()]
        assert ksks, f"{self.name}: no KSK in zone.keys"
        return [k.into_ta(ta_type) for k in ksks]


def configure_root(
    delegations: list[Zone],
    ns: Nameserver = NS1,
    signed: bool = True,
) -> Zone:
    zone = Zone(".", ns, signed=signed)
    zone.delegations = delegations
    zone.configure(template="_common/zones/root.db.j2.manual")
    return zone
