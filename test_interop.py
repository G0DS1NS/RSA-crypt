import ctypes as c
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RSA_BYTES = 384


def check(condition):
    if not condition:
        raise AssertionError("RSA interoperability check failed")


def run(*command):
    subprocess.run(command, check=True, cwd=ROOT)


def tlv(tag, value):
    size = len(value)
    if size < 128:
        length = bytes([size])
    else:
        encoded = size.to_bytes((size.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(encoded)]) + encoded
    return bytes([tag]) + length + value


def der_int(n):
    content = n.to_bytes(n.bit_length() // 8 + 1, "big")
    return tlv(2, content)


def export_der(lib, key):
    p = c.create_string_buffer(RSA_BYTES // 2)
    q = c.create_string_buffer(RSA_BYTES // 2)
    check(lib.rsa_export_private(key, p, q) == 0)
    p = int.from_bytes(p.raw, "big")
    q = int.from_bytes(q.raw, "big")
    e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    fields = (0, p * q, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))
    return tlv(0x30, b"".join(der_int(n) for n in fields))


def test(lib, tmp, usage):
    key = c.c_void_p()
    check(lib.rsa_generate(c.byref(key), usage) == 0)
    try:
        private = tmp / "key.der"
        public = tmp / "pub.pem"
        private.write_bytes(export_der(lib, key))
        run("openssl", "pkey", "-inform", "DER", "-in", private, "-check", "-noout")
        run("openssl", "pkey", "-inform", "DER", "-in", private, "-pubout", "-out", public)
        data = bytes(range(256)) + b"\x00\xff"
        message, opened, encoded = (tmp / name for name in ("message", "opened", "encoded"))
        message.write_bytes(data)
        out = c.create_string_buffer(RSA_BYTES)
        if usage == 1:
            oaep = ("-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
                    "-pkeyopt", "rsa_mgf1_md:sha256")
            check(lib.rsa_encrypt(key, data, len(data), out) == 0)
            encoded.write_bytes(out.raw)
            run("openssl", "pkeyutl", "-decrypt", "-inkey", private, "-keyform", "DER",
                "-in", encoded, "-out", opened, *oaep)
            check(opened.read_bytes() == data)
            run("openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", public,
                "-in", message, "-out", encoded, *oaep)
            plaintext = c.create_string_buffer(RSA_BYTES - 66)
            length = c.c_size_t()
            check(lib.rsa_decrypt(key, encoded.read_bytes(), RSA_BYTES,
                                   plaintext, c.byref(length)) == 0)
            check(plaintext.raw[:length.value] == data)
        else:
            pss = ("-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32",
                   "-sigopt", "rsa_mgf1_md:sha256")
            check(lib.rsa_sign(key, data, len(data), out) == 0)
            encoded.write_bytes(out.raw)
            run("openssl", "dgst", "-sha256", "-verify", public,
                "-signature", encoded, *pss, message)
            run("openssl", "dgst", "-sha256", "-sign", private, "-keyform", "DER",
                "-out", encoded, *pss, message)
            check(lib.rsa_verify(key, data, len(data), encoded.read_bytes(), RSA_BYTES) == 0)
    finally:
        lib.rsa_free(key)


def main():
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        library = tmp / "rsa.so"
        run(*shlex.split(os.environ.get("CC", "cc")), "-O2", "-std=c11", "-shared", "-fPIC",
            "-o", library, "rsa.c", "rsa_math.c", "sha256.c")
        lib = c.CDLL(str(library))
        ptr, size = c.c_void_p, c.c_size_t
        lib.rsa_generate.argtypes = (c.POINTER(ptr), c.c_int)
        lib.rsa_export_private.argtypes = (ptr, ptr, ptr)
        lib.rsa_encrypt.argtypes = (ptr, ptr, size, ptr)
        lib.rsa_decrypt.argtypes = (ptr, ptr, size, ptr, c.POINTER(size))
        lib.rsa_sign.argtypes = (ptr, ptr, size, ptr)
        lib.rsa_verify.argtypes = (ptr, ptr, size, ptr, size)
        lib.rsa_free.argtypes = (ptr,)
        lib.rsa_free.restype = None
        test(lib, tmp, 1)
        test(lib, tmp, 2)
        print("OpenSSL interoperability passed in both directions")


if __name__ == "__main__":
    main()
