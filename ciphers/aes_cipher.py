"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة AES-128 (Advanced Encryption Standard)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
المكتبة المستخدمة: PyCryptodome (Crypto.Cipher.AES)
-----------------------------------------------------------------------------
ما درسناه:
- كتلة 128-bit (16 بايت) ومفتاح 128-bit.
- مصفوفة الحالة (State): 4×4 بايت.
- العمليات الأربع لكل جولة:
   ① SubBytes    — استبدال كل بايت باستخدام S-Box.
   ② ShiftRows   — إزاحة صفوف مصفوفة الحالة.
   ③ MixColumns  — ضرب أعمدة المصفوفة (ما عدا الجولة الأخيرة).
   ④ AddRoundKey — XOR مع مفتاح الجولة.
- توسيع المفاتيح (Key Expansion): 44 كلمة (Word) لـ 10 جولات + الجولة 0.
- الجولة الأخيرة (10): بدون MixColumns.
=============================================================================
"""

import os
import base64

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def _prepare_key(password: str) -> bytes:
    """
    تحضير مفتاح AES-128 بحجم 16 بايت (128-bit) من كلمة المرور.
    نأخذ أول 16 بايت ونكمل بمسافات إن كانت أقصر.
    """
    key_bytes = password.encode('utf-8')[:16]
    return key_bytes.ljust(16, b'\x00')


def encrypt(text: str, password: str) -> str:
    """
    تشفير النص بـ AES-128-CBC
    --------------------------
    1. تحضير المفتاح (16 بايت).
    2. توليد IV عشوائي (16 بايت).
    3. تعبئة النص بـ PKCS7.
    4. التشفير بـ AES-CBC.
    5. إخراج IV + Ciphertext مُرمَّزاً بـ Base64.
    """
    if not password:
        raise ValueError("كلمة المرور مطلوبة لشفرة AES.")

    key = _prepare_key(password)
    iv  = os.urandom(16)

    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded = pad(text.encode('utf-8'), AES.block_size)
    ciphertext = cipher.encrypt(padded)

    return base64.b64encode(iv + ciphertext).decode('utf-8')


def decrypt(text: str, password: str) -> str:
    """
    فك تشفير AES-128-CBC
    ---------------------
    1. فك ترميز Base64.
    2. استخراج IV (أول 16 بايت) والنص المشفر.
    3. فك التشفير وإزالة التعبئة.
    """
    if not password:
        raise ValueError("كلمة المرور مطلوبة لفك تشفير AES.")
    try:
        raw = base64.b64decode(text.strip().encode('utf-8'))
        iv  = raw[:16]
        ct  = raw[16:]
        key = _prepare_key(password)

        cipher    = AES.new(key, AES.MODE_CBC, iv)
        padded_pt = cipher.decrypt(ct)
        return unpad(padded_pt, AES.block_size).decode('utf-8')
    except Exception:
        raise ValueError("فشل فك تشفير AES: كلمة المرور غير صحيحة أو البيانات تالفة.")


def get_state_matrix(data: bytes) -> list[list[str]]:
    """
    بناء مصفوفة الحالة State (4×4) من أول 16 بايت.
    ترتيب AES: عمودياً (column-major).
    """
    state = [['00'] * 4 for _ in range(4)]
    for i in range(min(len(data), 16)):
        row = i % 4
        col = i // 4
        state[row][col] = f"{data[i]:02X}"
    return state


def get_steps(text: str, password: str, is_decrypt: bool = False) -> str:
    """
    شرح خطوات AES-128 التعليمية كما درسناها
    """
    key = _prepare_key(password)
    key_hex = key.hex().upper()

    # بناء مصفوفة مفتاح 4×4 للعرض
    key_matrix = [[key_hex[i*8 + j*2: i*8 + j*2 + 2] for j in range(4)] for i in range(4)]

    lines = [
        "═" * 60,
        "  AES-128 (Advanced Encryption Standard) — ما درسناه",
        "═" * 60,
        f"  المفتاح (16 بايت / 128-bit):",
        f"  {key_hex[:32]}",
        "─" * 60,
        "  مصفوفة المفتاح (4×4):",
    ]
    for row in key_matrix:
        lines.append("    [ " + "  ".join(row) + " ]")

    lines += [
        "─" * 60,
        "  مصفوفة الحالة (State Matrix 4×4):",
        "  تُملأ بأحرف النص عمودياً (column by column):",
    ]

    if text:
        text_bytes = text.encode('utf-8')[:16]
        state = get_state_matrix(text_bytes)
        for row in state:
            lines.append("    [ " + "  ".join(row) + " ]")

    lines += [
        "─" * 60,
        "  توسيع المفاتيح (Key Expansion):",
        "  المفتاح الأصلي (W0..W3) → 44 كلمة (Word) لـ 11 مفتاح جولة",
        "  كل كلمة = 4 بايت  |  كل مفتاح جولة = 4 كلمات = 128-bit",
        "─" * 60,
        "  هيكل جولات AES-128 (10 جولات):",
        "  الجولة 0:  AddRoundKey فقط (XOR بالمفتاح الأصلي)",
        "  الجولات 1-9: ① SubBytes → ② ShiftRows → ③ MixColumns → ④ AddRoundKey",
        "  الجولة 10:  ① SubBytes → ② ShiftRows → ④ AddRoundKey  (بدون MixColumns)",
        "─" * 60,
        "  شرح العمليات الأربع:",
        "  ① SubBytes:   استبدال كل بايت بقيمته في جدول S-Box (16×16)",
        "  ② ShiftRows:  إزاحة الصفوف:  صف0 لا إزاحة | صف1 ← 1 | صف2 ← 2 | صف3 ← 3",
        "  ③ MixColumns: ضرب كل عمود بمصفوفة ثابتة في حقل GF(2⁸)",
        "  ④ AddRoundKey: XOR بيتي مع مفتاح الجولة المقابل",
        "─" * 60,
        f"  العملية: {'فك تشفير (CBC)' if is_decrypt else 'تشفير (CBC)'}",
        f"  حجم المفتاح: 128-bit  |  حجم الكتلة: 128-bit",
        f"  نمط التشغيل: CBC  |  التعبئة: PKCS7",
        f"  الناتج: Base64(IV[16] + Ciphertext)",
        "═" * 60,
    ]
    return '\n'.join(lines)
