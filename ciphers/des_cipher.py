"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة DES (Data Encryption Standard)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
المكتبة المستخدمة: PyCryptodome (Crypto.Cipher.DES)
-----------------------------------------------------------------------------
ما درسناه:
- كتلة 64-bit ومفتاح 64-bit (8 بايت فعلياً 56-bit بعد حذف بتات التحقق).
- نمط CBC (Cipher Block Chaining) مع ناقل تهيئة IV عشوائي.
- التعبئة: PKCS7 لجعل طول النص مضاعفاً للكتلة.
- بنية Feistel: IP → 16 جولة → IP^-1.
- كل جولة: Expansion E (32→48 bit) → XOR بمفتاح الجولة → S-Boxes → P-Box.
=============================================================================
"""

import os
import base64

from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad


def _prepare_key(password: str) -> bytes:
    """
    تحضير مفتاح DES بحجم 8 بايت (64-bit) من كلمة المرور.
    نأخذ أول 8 بايت ونكمل بمسافات إن كانت أقصر.
    """
    key_bytes = password.encode('utf-8')[:8]
    return key_bytes.ljust(8, b' ')


def encrypt(text: str, password: str) -> str:
    """
    تشفير النص بـ DES-CBC
    ---------------------
    1. تحضير المفتاح (8 بايت).
    2. توليد IV عشوائي (8 بايت).
    3. تعبئة النص بـ PKCS7 ليكون مضاعفاً لـ 8 بايت.
    4. التشفير بـ DES-CBC.
    5. إخراج IV + Ciphertext مُرمَّزاً بـ Base64.
    """
    if not password:
        raise ValueError("كلمة المرور مطلوبة لشفرة DES.")

    key = _prepare_key(password)
    iv  = os.urandom(8)

    cipher = DES.new(key, DES.MODE_CBC, iv)
    padded = pad(text.encode('utf-8'), DES.block_size)
    ciphertext = cipher.encrypt(padded)

    return base64.b64encode(iv + ciphertext).decode('utf-8')


def decrypt(text: str, password: str) -> str:
    """
    فك تشفير DES-CBC
    ----------------
    1. فك ترميز Base64.
    2. استخراج IV (أول 8 بايت) والنص المشفر.
    3. فك التشفير وإزالة التعبئة.
    """
    if not password:
        raise ValueError("كلمة المرور مطلوبة لفك تشفير DES.")
    try:
        raw  = base64.b64decode(text.strip().encode('utf-8'))
        iv   = raw[:8]
        ct   = raw[8:]
        key  = _prepare_key(password)

        cipher    = DES.new(key, DES.MODE_CBC, iv)
        padded_pt = cipher.decrypt(ct)
        return unpad(padded_pt, DES.block_size).decode('utf-8')
    except Exception:
        raise ValueError("فشل فك تشفير DES: كلمة المرور غير صحيحة أو البيانات تالفة.")


def get_steps(text: str, password: str, is_decrypt: bool = False) -> str:
    """
    شرح خطوات DES التعليمية كما درسناها
    """
    key = _prepare_key(password)
    key_hex = key.hex().upper()
    key_bin = bin(int(key_hex, 16))[2:].zfill(64)

    lines = [
        "═" * 60,
        "  DES (Data Encryption Standard) — ما درسناه",
        "═" * 60,
        f"  المفتاح (hex):    {key_hex}",
        f"  المفتاح (binary): {key_bin[:32]}",
        f"                    {key_bin[32:]}",
        "─" * 60,
        "  بنية DES الداخلية:",
        "  ① IP (Initial Permutation)  — تبديل أولي للكتلة 64-bit",
        "     → تنتج L₀ (32-bit الأيسر) و R₀ (32-bit الأيمن)",
        "─" * 60,
        "  ② توليد مفاتيح الجولات (Key Schedule):",
        "     PC-1 → 56-bit فعلية → ينقسم إلى C₀ (28-bit) + D₀ (28-bit)",
        "     16 جولة: Left Shift (1 أو 2 موضع) → PC-2 → 48-bit لكل جولة",
        "─" * 60,
        "  ③ دورة Feistel (تتكرر 16 مرة):",
        "     R_{i-1} →  E (Expansion 32→48 bit)",
        "              →  XOR بمفتاح الجولة K_i (48-bit)",
        "              →  8 S-Boxes (48→32 bit)  ← القلب الأساسي لـ DES",
        "              →  P-Box (Permutation 32-bit)",
        "              →  XOR مع L_{i-1}  =  R_i",
        "     L_i = R_{i-1}",
        "─" * 60,
        "  ④ بعد الجولة 16: تبديل النصفين → IP⁻¹ → نص مشفر 64-bit",
        "─" * 60,
        f"  العملية: {'فك تشفير' if is_decrypt else 'تشفير'}",
        f"  نمط التشغيل: CBC (Cipher Block Chaining)",
        f"  IV: عشوائي 8 بايت (64-bit)",
        f"  التعبئة: PKCS7",
        f"  الناتج: Base64(IV + Ciphertext)",
        "═" * 60,
    ]
    if not is_decrypt and text:
        text_bytes = text.encode('utf-8')[:8]
        hex_str = text_bytes.hex().upper()
        bin_str = bin(int(hex_str.ljust(16, '0'), 16))[2:].zfill(64)
        lines += [
            f"  أول 8 بايت من النص (hex):    {hex_str.ljust(16)}",
            f"  أول 8 بايت من النص (binary): {bin_str[:32]}",
            f"                                {bin_str[32:]}",
            "═" * 60,
        ]
    return '\n'.join(lines)
