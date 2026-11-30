"""Known-answer vectors from the published standards (hex strings, whitespace ignored)."""

from __future__ import annotations


def h(text: str) -> bytes:
    return bytes.fromhex("".join(text.split()))


# RFC 6229 section 2, key 0x0102030405 (40 bits): keystream at the given offsets.
RC4_40BIT_KEY = h("0102030405")
RC4_40BIT_STREAM = {
    0: h("b2 39 63 05 f0 3d c0 27 cc c3 52 4a 0a 11 18 a8"),
    16: h("69 82 94 4f 18 fc 82 d5 89 c4 03 a4 7a 0d 09 19"),
    240: h("28 cb 11 32 c9 6c e2 86 42 1d ca ad b8 b6 9e ae"),
    256: h("1c fc f6 2b 03 ed db 64 1d 77 df cf 7f 8d 8c 93"),
    496: h("42 b7 d0 cd d9 18 a8 a3 3d d5 17 81 c8 1f 40 41"),
    512: h("64 59 84 44 32 a7 da 92 3c fb 3e b4 98 06 61 f6"),
    752: h("ec 10 32 7b de 2b ee fd 18 f9 27 76 80 45 7e 22"),
    768: h("eb 62 63 8d 4f 0b a1 fe 9f ca 20 e0 5b f8 ff 2b"),
    1008: h("45 12 90 48 e6 a0 ed 0b 56 b4 90 33 8f 07 8d a5"),
    1024: h("30 ab bc c7 c2 0b 01 60 9f 23 ee 2d 5f 6b b7 df"),
    1520: h("32 94 f7 44 d8 f9 79 05 07 e7 0f 62 e5 bb ce ea"),
    1536: h("d8 72 9d b4 18 82 25 9b ee 4f 82 53 25 f5 a1 30"),
    2032: h("1e b1 4a 0c 13 b3 bf 47 fa 2a 0b a9 3a d4 5b 8b"),
    2048: h("cc 58 2f 8b a9 f2 65 e2 b1 be 91 12 e9 75 d2 d7"),
    3056: h("f2 e3 0f 9b d1 02 ec bf 75 aa ad e9 bc 35 c4 3c"),
    3072: h("ec 0e 11 c4 79 dc 32 9d c8 da 79 68 fe 96 56 81"),
    4080: h("06 83 26 a2 11 84 16 d2 1f 9d 04 b2 cd 1c a0 50"),
    4096: h("ff 25 b5 89 95 99 67 07 e5 1f bd f0 8b 34 d8 75"),
}
# RFC 6229: first 16 keystream bytes for the other key lengths of the first key set, and the 40-bit key
# of the second set.
RC4_FIRST_BLOCK = [
    (h("01020304050607"), h("29 3f 02 d4 7f 37 c9 b6 33 f2 af 52 85 fe b4 6b")),
    (h("0102030405060708"), h("97 ab 8a 1b f0 af b9 61 32 f2 f6 72 58 da 15 a8")),
    (h("0102030405060708090a"), h("ed e3 b0 46 43 e5 86 cc 90 7d c2 18 51 70 99 02")),
    (h("0102030405060708090a0b0c0d0e0f10"), h("9a c7 cc 9a 60 9d 1e f7 b2 93 28 99 cd e4 1b 97")),
    (h("0102030405060708090a0b0c0d0e0f101112131415161718"), h("05 95 e5 7f e5 f0 bb 3c 70 6e da c8 a4 b2 db 11")),
    (h("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
     h("ea a6 bd 25 88 0b f9 3d 3f 5d 1e 4c a2 61 1d 91")),
    (h("833222772a"), h("80 ad 97 bd c9 73 df 8a 2e 87 9e 92 a4 97 ef da")),
]

# FIPS-197 Appendix B (cipher example) and Appendix C (example vectors).
AES_APPENDIX_B = (h("2b7e151628aed2a6abf7158809cf4f3c"), h("3243f6a8885a308d313198a2e0370734"),
                  h("3925841d02dc09fbdc118597196a0b32"))
AES_APPENDIX_C_PLAINTEXT = h("00112233445566778899aabbccddeeff")
AES_APPENDIX_C = [
    (h("000102030405060708090a0b0c0d0e0f"), h("69c4e0d86a7b0430d8cdb78070b4c55a")),
    (h("000102030405060708090a0b0c0d0e0f1011121314151617"), h("dda97ca4864cdfe06eaf70a0ec0d7191")),
    (h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), h("8ea2b7ca516745bfeafc49904b496089")),
]
# FIPS-197 Appendix A: round key 1 and the last round key of each expansion example.
AES_KEY_EXPANSION = [
    (h("2b7e151628aed2a6abf7158809cf4f3c"), 10, h("a0fafe1788542cb123a339392a6c7605"),
     h("d014f9a8c9ee2589e13f0cc8b6630ca6")),
    (h("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"), 12, None, h("e98ba06f448c773c8ecc720401002202")),
    (h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"), 14, None,
     h("fe4890d1e6188d0b046df344706c631e")),
]

# NIST SP 800-38A appendix F: CBC (F.2) and CTR (F.5).
SP800_38A_PLAINTEXT = h("""6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
                           30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710""")
SP800_38A_IV = h("000102030405060708090a0b0c0d0e0f")
SP800_38A_CBC = [
    (h("2b7e151628aed2a6abf7158809cf4f3c"),
     h("""7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2
          73bed6b8e3c1743b7116e69e22229516 3ff1caa1681fac09120eca307586e1a7""")),
    (h("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
     h("""4f021db243bc633d7178183a9fa071e8 b4d9ada9ad7dedf4e5e738763f69145a
          571b242012fb7ae07fa9baac3df102e0 08b0e27988598881d920a9e64f5615cd""")),
    (h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
     h("""f58c4c04d6e5f1ba779eabfb5f7bfbd6 9cfc4e967edb808d679f777bc6702c7d
          39f23369a9d9bacfa530e26304231461 b2eb05e2c39be9fcda6c19078c6a9d1b""")),
]
SP800_38A_CTR_BLOCK = h("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
SP800_38A_CTR = [
    (h("2b7e151628aed2a6abf7158809cf4f3c"),
     h("""874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff
          5ae4df3edbd5d35e5b4f09020db03eab 1e031dda2fbe03d1792170a0f3009cee""")),
    (h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
     h("""601ec313775789a5b7a7f504bbf3d228 f443e3ca4d62b59aca84e990cacaf5c5
          2b0930daa23de94ce87017ba2d84988d dfc9c58db67aada613c2dd08457941a6""")),
]

# RFC 8439.
CHACHA_KEY = bytes(range(32))
CHACHA_BLOCK_2_3_2 = (CHACHA_KEY, h("000000090000004a00000000"), 1, h("""
    10 f1 e7 e4 d1 3b 59 15 50 0f dd 1f a3 20 71 c4 c7 d1 f4 c7 33 c0 68 03 04 22 aa 9a c3 d4 6c 4e
    d2 82 64 46 07 9f aa 09 14 c2 d7 05 d9 8b 02 a2 b5 12 9c d1 de 16 4e b9 cb d0 83 e8 a2 50 3c 4e"""))
CHACHA_SUNSCREEN = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
                    b"future, sunscreen would be it.")
CHACHA_2_4_2 = (CHACHA_KEY, h("000000000000004a00000000"), 1, CHACHA_SUNSCREEN, h("""
    6e 2e 35 9a 25 68 f9 80 41 ba 07 28 dd 0d 69 81 e9 7e 7a ec 1d 43 60 c2 0a 27 af cc fd 9f ae 0b
    f9 1b 65 c5 52 47 33 ab 8f 59 3d ab cd 62 b3 57 16 39 d6 24 e6 51 52 ab 8f 53 0c 35 9f 08 61 d8
    07 ca 0d bf 50 0d 6a 61 56 a3 8e 08 8a 22 b6 5e 52 bc 51 4d 16 cc f8 06 81 8c e9 1a b7 79 37 36
    5a f9 0b bf 74 a3 5b e6 b4 0b 8e ed f2 78 5e 42 87 4d"""))
CHACHA_A1 = [  # appendix A.1: keystream blocks for the all-zero key and nonce
    (0, h("""76 b8 e0 ad a0 f1 3d 90 40 5d 6a e5 53 86 bd 28 bd d2 19 b8 a0 8d ed 1a a8 36 ef cc 8b 77 0d c7
             da 41 59 7c 51 57 48 8d 77 24 e0 3f b8 d8 4a 37 6a 43 b8 f4 15 18 a1 1c c3 87 b6 69 b2 ee 65 86""")),
    (1, h("""9f 07 e7 be 55 51 38 7a 98 ba 97 7c 73 2d 08 0d cb 0f 29 a0 48 e3 65 69 12 c6 53 3e 32 ee 7a ed
             29 b7 21 76 9c e6 4e 43 d5 71 33 b0 74 d8 39 d5 31 ed 1f 28 51 0a fb 45 ac e1 0a 1f 4b 79 4d 6f""")),
]
CHACHA_A2_PLAINTEXT = (
    b"Any submission to the IETF intended by the Contributor for publication as all or part of an IETF "
    b"Internet-Draft or RFC and any statement made within the context of an IETF activity is considered an "
    b"\"IETF Contribution\". Such statements include oral statements in IETF sessions, as well as written and "
    b"electronic communications made at any time or place, which are addressed to"
)
CHACHA_A2 = (bytes(31) + b"\x01", h("000000000000000000000002"), 1, CHACHA_A2_PLAINTEXT, h("""
    a3 fb f0 7d f3 fa 2f de 4f 37 6c a2 3e 82 73 70 41 60 5d 9f 4f 4f 57 bd 8c ff 2c 1d 4b 79 55 ec
    2a 97 94 8b d3 72 29 15 c8 f3 d3 37 f7 d3 70 05 0e 9e 96 d6 47 b7 c3 9f 56 e0 31 ca 5e b6 25 0d
    40 42 e0 27 85 ec ec fa 4b 4b b5 e8 ea d0 44 0e 20 b6 e8 db 09 d8 81 a7 c6 13 2f 42 0e 52 79 50
    42 bd fa 77 73 d8 a9 05 14 47 b3 29 1c e1 41 1c 68 04 65 55 2a a6 c4 05 b7 76 4d 5e 87 be a8 5a
    d0 0f 84 49 ed 8f 72 d0 d6 62 ab 05 26 91 ca 66 42 4b c8 6d 2d f8 0e a4 1f 43 ab f9 37 d3 25 9d
    c4 b2 d0 df b4 8a 6c 91 39 dd d7 f7 69 66 e9 28 e6 35 55 3b a7 6c 5c 87 9d 7b 35 d4 9e b2 e6 2b
    08 71 cd ac 63 89 39 e2 5e 8a 1e 0e f9 d5 28 0f a8 ca 32 8b 35 1c 3c 76 59 89 cb cf 3d aa 8b 6c
    cc 3a af 9f 39 79 c9 2b 37 20 fc 88 dc 95 ed 84 a1 be 05 9c 64 99 b9 fd a2 36 e7 e8 18 b0 4b 0b
    c3 9c 1e 87 6b 19 3b fe 55 69 75 3f 88 12 8c c0 8a aa 9b 63 d1 a1 6f 80 ef 25 54 d7 18 9c 41 1f
    58 69 ca 52 c5 b8 3f a3 6f f2 16 b9 c1 d3 00 62 be bc fd 2d c5 bc e0 91 19 34 fd a7 9a 86 f6 e6
    98 ce d7 59 c3 ff 9b 64 77 33 8f 3d a4 f9 cd 85 14 ea 99 82 cc af b3 41 b2 38 4d d9 02 f3 d1 ab
    7a c6 1d d2 9c 6f 21 ba 5b 86 2f 37 30 e3 7c fd c4 fd 80 6c 22 f2 21"""))

# TEA / XTEA, big-endian words (Bouncy Castle TEATest / XTEATest).
TEA_BE = [
    (h("00000000000000000000000000000000"), h("0000000000000000"), h("41ea3a0a94baa940")),
    (h("00000000000000000000000000000000"), h("0102030405060708"), h("6a2f9cf3fccf3c55")),
    (h("0123456712345678234567893456789A"), h("0000000000000000"), h("34e943b0900f5dcb")),
    (h("0123456712345678234567893456789A"), h("0102030405060708"), h("773dc179878a81c0")),
]
XTEA_BE = [
    (h("00000000000000000000000000000000"), h("0000000000000000"), h("dee9d4d8f7131ed9")),
    (h("00000000000000000000000000000000"), h("0102030405060708"), h("065c1b8975c6a816")),
    (h("0123456712345678234567893456789A"), h("0000000000000000"), h("1ff9a0261ac64264")),
    (h("0123456712345678234567893456789A"), h("0102030405060708"), h("8c67155b2ef91ead")),
]
# TEA / XTEA, little-endian words (Linux crypto/testmgr.h tea/xtea templates).
_LINUX_KEYS = [bytes(16), h("0965431166443925513a16100a08126e"), h("4d763217053f752c5d0416361572632f")]
_LINUX_PLAIN = [
    bytes(8),
    h("6c6f6e6765725f74 6573745f76656374"),
    h("5465612069732067 6f6f6420666f7220 796f752121212072 65616c6c79212121"),
]
TEA_LE = list(zip(_LINUX_KEYS, _LINUX_PLAIN, [
    h("0a3aea4140a9ba94"),
    h("be7abb81952d1f1e dd89a1250421df95"),
    h("e04d5d3cb78c3647 94189591a9fc49f8 44d12dc299b8082a 078973c24592c690"),
]))
XTEA_LE = list(zip(_LINUX_KEYS, _LINUX_PLAIN, [
    h("d8d4e9ded91e13f7"),
    h("3eceae226056a89d 774dd4b48724e39a"),
    h("99819f5d6f4b313a 86ff6fd0e3877007 4db8cff39950b3d4 73a2fac916595d81"),
]))

# RFC 4648 section 10.
BASE64_RFC4648 = [(b"", b""), (b"f", b"Zg=="), (b"fo", b"Zm8="), (b"foo", b"Zm9v"), (b"foob", b"Zm9vYg=="),
                  (b"fooba", b"Zm9vYmE="), (b"foobar", b"Zm9vYmFy")]
BASE32_RFC4648 = [(b"", b""), (b"f", b"MY======"), (b"fo", b"MZXQ===="), (b"foo", b"MZXW6==="),
                  (b"foob", b"MZXW6YQ="), (b"fooba", b"MZXW6YTB"), (b"foobar", b"MZXW6YTBOI======")]
BASE32HEX_RFC4648 = [(b"", b""), (b"f", b"CO======"), (b"fo", b"CPNG===="), (b"foo", b"CPNMU==="),
                     (b"foob", b"CPNMUOG="), (b"fooba", b"CPNMUOJ1"), (b"foobar", b"CPNMUOJ1E8======")]
BASE16_RFC4648 = [(b"", b""), (b"f", b"66"), (b"fo", b"666F"), (b"foo", b"666F6F"), (b"foob", b"666F6F62"),
                  (b"fooba", b"666F6F6261"), (b"foobar", b"666F6F626172")]
